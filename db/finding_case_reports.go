package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 根因组统一报告状态。取值有限，和成员 finding 的处置状态分开保存。
const (
	FindingCaseReportDraft     = "draft"
	FindingCaseReportInReview  = "in_review"
	FindingCaseReportCompleted = "completed"
)

var (
	// ErrFindingCaseNotFound 表示根因组不存在。
	ErrFindingCaseNotFound = errors.New("根因组不存在")
	// ErrFindingCaseReportConflict 表示统一报告的乐观版本校验失败，未覆盖内容。
	ErrFindingCaseReportConflict = errors.New("根因组统一报告版本冲突")
	// ErrFindingCaseCrossTask 表示操作跨越了任务边界。
	ErrFindingCaseCrossTask = errors.New("根因组操作不能跨任务")
	// ErrFindingCaseMergeBlocked 表示目标发现已被人工移出并阻止自动归并。
	ErrFindingCaseMergeBlocked = errors.New("发现已被人工移出并阻止自动归并")
	// ErrFindingCaseNoSharedRootCause 表示待合并发现之间没有共享根因证据。
	ErrFindingCaseNoSharedRootCause = errors.New("待合并发现缺少共享根因证据")
)

// ValidFindingCaseReportStatus reports whether status is one of the persisted
// unified-report states.
func ValidFindingCaseReportStatus(status string) bool {
	switch status {
	case FindingCaseReportDraft, FindingCaseReportInReview, FindingCaseReportCompleted:
		return true
	}
	return false
}

// FindingCaseReport is the unified report and review state for one root-cause
// case. Original findings keep their own report and evidence rows untouched.
type FindingCaseReport struct {
	CaseID     int64     `json:"case_id"`
	TaskID     int64     `json:"task_id"`
	Report     string    `json:"report"`
	Version    int64     `json:"version"`
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
	Operator   string    `json:"operator"`
	Reason     string    `json:"reason"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// FindingCaseReportUpdate is one optimistic-lock write to a case report.
// ExpectedVersion=0 means no unified report exists yet. Nil fields keep the
// stored value; a non-nil Report/Conclusion replaces it.
type FindingCaseReportUpdate struct {
	ExpectedVersion int64
	Report          *string
	Status          string
	Conclusion      *string
	Operator        string
	Reason          string
}

// FindingCaseReviewUpdate records a review-state change and conclusion. It
// never changes member finding status, reports or evidence.
type FindingCaseReviewUpdate struct {
	Status     string
	Conclusion string
	Operator   string
	Reason     string
}

const findingCaseReportCols = `case_id, task_id, report, version, status, conclusion, operator, reason, created_at, updated_at`

func scanFindingCaseReport(sc interface{ Scan(...any) error }) (*FindingCaseReport, error) {
	var r FindingCaseReport
	if err := sc.Scan(&r.CaseID, &r.TaskID, &r.Report, &r.Version, &r.Status, &r.Conclusion,
		&r.Operator, &r.Reason, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	return &r, nil
}

// GetFindingCaseReport returns the current unified report for a case, or nil
// when no report row exists yet.
func (d *DB) GetFindingCaseReport(caseID int64) (*FindingCaseReport, error) {
	if caseID <= 0 {
		return nil, fmt.Errorf("case_id 必须为正数")
	}
	report, err := scanFindingCaseReport(d.QueryRow(`SELECT `+findingCaseReportCols+`
FROM finding_case_reports WHERE case_id=$1`, caseID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return report, err
}

// UpdateFindingCaseReport writes the unified report (and optionally status) with
// optimistic version checking. A stale ExpectedVersion returns an error wrapping
// ErrFindingCaseReportConflict and leaves the stored row unchanged.
func (d *DB) UpdateFindingCaseReport(caseID int64, in FindingCaseReportUpdate) (*FindingCaseReport, error) {
	if caseID <= 0 {
		return nil, fmt.Errorf("case_id 必须为正数")
	}
	if in.Status != "" && !ValidFindingCaseReportStatus(in.Status) {
		return nil, fmt.Errorf("统一报告 status 只能是 draft、in_review 或 completed")
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	taskID, err := lockFindingCaseTx(tx, caseID)
	if err != nil {
		return nil, err
	}
	current, err := scanFindingCaseReport(tx.QueryRow(`SELECT `+findingCaseReportCols+`
FROM finding_case_reports WHERE case_id=$1 FOR UPDATE`, caseID))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	found := err == nil
	currentVersion := int64(0)
	if found {
		currentVersion = current.Version
	}
	if in.ExpectedVersion != currentVersion {
		return nil, fmt.Errorf("%w：当前版本 %d，请求版本 %d", ErrFindingCaseReportConflict, currentVersion, in.ExpectedVersion)
	}
	report := ""
	status := FindingCaseReportDraft
	conclusion := ""
	operator := "console"
	reason := strings.TrimSpace(in.Reason)
	if found {
		report = current.Report
		status = current.Status
		conclusion = current.Conclusion
		if strings.TrimSpace(current.Operator) != "" {
			operator = current.Operator
		}
	}
	if in.Report != nil {
		report = *in.Report
	}
	if in.Status != "" {
		status = in.Status
	}
	if in.Conclusion != nil {
		conclusion = *in.Conclusion
	}
	if strings.TrimSpace(in.Operator) != "" {
		operator = strings.TrimSpace(in.Operator)
	}
	nextVersion := currentVersion + 1
	var saved *FindingCaseReport
	if found {
		saved, err = scanFindingCaseReport(tx.QueryRow(`UPDATE finding_case_reports
SET report=$2, version=$3, status=$4, conclusion=$5, operator=$6, reason=$7, updated_at=now()
WHERE case_id=$1
RETURNING `+findingCaseReportCols, caseID, report, nextVersion, status, conclusion, operator, reason))
	} else {
		saved, err = scanFindingCaseReport(tx.QueryRow(`INSERT INTO finding_case_reports
(case_id, task_id, report, version, status, conclusion, operator, reason)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING `+findingCaseReportCols, caseID, taskID, report, nextVersion, status, conclusion, operator, reason))
	}
	if err != nil {
		return nil, err
	}
	summary := fmt.Sprintf("更新根因组 #%d 统一报告到 v%d（状态：%s，操作者：%s）", caseID, saved.Version, saved.Status, operator)
	if reason != "" {
		summary += "；原因：" + truncateFindingCaseAudit(reason)
	}
	if _, err := insertFindingCaseAuditTx(context.Background(), tx, taskID, operator, summary, map[string]any{
		"action": "report_update", "case_id": caseID, "version": saved.Version,
		"status": saved.Status, "operator": operator, "reason": reason,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

// UpdateFindingCaseReview records the review status and conclusion summary without
// touching any member finding. The report row is created with an empty report when
// no unified report has been written yet.
func (d *DB) UpdateFindingCaseReview(caseID int64, in FindingCaseReviewUpdate) (*FindingCaseReport, error) {
	if caseID <= 0 {
		return nil, fmt.Errorf("case_id 必须为正数")
	}
	if in.Status == "" {
		in.Status = FindingCaseReportCompleted
	}
	if !ValidFindingCaseReportStatus(in.Status) {
		return nil, fmt.Errorf("复核 status 只能是 draft、in_review 或 completed")
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	taskID, err := lockFindingCaseTx(tx, caseID)
	if err != nil {
		return nil, err
	}
	current, err := scanFindingCaseReport(tx.QueryRow(`SELECT `+findingCaseReportCols+`
FROM finding_case_reports WHERE case_id=$1 FOR UPDATE`, caseID))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	found := err == nil
	report := ""
	conclusion := strings.TrimSpace(in.Conclusion)
	operator := "console"
	reason := strings.TrimSpace(in.Reason)
	currentVersion := int64(0)
	if found {
		currentVersion = current.Version
		report = current.Report
		if strings.TrimSpace(current.Operator) != "" {
			operator = current.Operator
		}
		if conclusion == "" {
			conclusion = current.Conclusion
		}
	}
	if strings.TrimSpace(in.Operator) != "" {
		operator = strings.TrimSpace(in.Operator)
	}
	nextVersion := currentVersion + 1
	var saved *FindingCaseReport
	if found {
		saved, err = scanFindingCaseReport(tx.QueryRow(`UPDATE finding_case_reports
SET version=$2, status=$3, conclusion=$4, operator=$5, reason=$6, updated_at=now()
WHERE case_id=$1
RETURNING `+findingCaseReportCols, caseID, nextVersion, in.Status, conclusion, operator, reason))
	} else {
		saved, err = scanFindingCaseReport(tx.QueryRow(`INSERT INTO finding_case_reports
(case_id, task_id, report, version, status, conclusion, operator, reason)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING `+findingCaseReportCols, caseID, taskID, report, nextVersion, in.Status, conclusion, operator, reason))
	}
	if err != nil {
		return nil, err
	}
	summary := fmt.Sprintf("更新根因组 #%d 复核状态为 %s（操作者：%s）", caseID, saved.Status, operator)
	if reason != "" {
		summary += "；说明：" + truncateFindingCaseAudit(reason)
	}
	if _, err := insertFindingCaseAuditTx(context.Background(), tx, taskID, operator, summary, map[string]any{
		"action": "review", "case_id": caseID, "version": saved.Version,
		"status": saved.Status, "operator": operator, "reason": reason,
		"conclusion": conclusion,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

// lockFindingCaseTx locks the case row and returns its task id, rejecting a
// missing case with ErrFindingCaseNotFound.
func lockFindingCaseTx(tx *sql.Tx, caseID int64) (int64, error) {
	var taskID int64
	err := tx.QueryRow(`SELECT task_id FROM finding_cases WHERE id=$1 FOR UPDATE`, caseID).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w：#%d", ErrFindingCaseNotFound, caseID)
	}
	if err != nil {
		return 0, err
	}
	return taskID, nil
}

func truncateFindingCaseAudit(s string) string {
	const limit = 300
	runes := []rune(strings.TrimSpace(s))
	if len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return string(runes)
}

// insertFindingCaseAuditTx appends one task-level audit activity for a finding
// case operation. Callers pass only ids/action/operator/reason metadata, never
// finding evidence.
func insertFindingCaseAuditTx(ctx context.Context, tx *sql.Tx, taskID int64, operator, summary string, metadata map[string]any) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	var expID int64
	err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(operator) == "" {
		operator = "console"
	}
	meta := metadata
	if meta == nil {
		meta = map[string]any{}
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO activity(exploration_id, worker, kind, summary, metadata)
VALUES($1,$2,$3,$4,$5) RETURNING id`, expID, utf8Clean(operator), "finding_case",
		utf8Clean(summary), string(jsonbClean(raw))).Scan(&id)
	return id, err
}
