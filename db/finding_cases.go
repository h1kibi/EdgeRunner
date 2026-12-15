package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FindingCase groups findings that were produced by the same root cause. The
// group is a presentation/reporting object: every member keeps its own finding
// row, evidence, traffic bindings, reproduction and disposition. Removing a
// member only clears findings.case_id and never deletes evidence.
type FindingCase struct {
	ID            int64              `json:"id"`
	TaskID        int64              `json:"task_id"`
	RootCauseKey  string             `json:"root_cause_key"`
	VulnClass     string             `json:"vulnclass"`
	CreatedAt     time.Time          `json:"created_at"`
	UpdatedAt     time.Time          `json:"updated_at"`
	Findings      []*DBFinding       `json:"findings,omitempty"`
	Report        *FindingCaseReport `json:"report,omitempty"`
	ReportVersion int64              `json:"report_version,omitempty"`
	ReportStatus  string             `json:"report_status,omitempty"`
}

// FindingRootCauseKey derives a stable, human-readable key from the fields that
// identify a root cause without using model prose as the primary identity:
// vulnerability class + entry point method/path + affected asset ids. If no
// entry point exists, the normalized summary is used as a fallback so distinct
// findings do not collapse merely because they share a class.
func FindingRootCauseKey(in RecordFindingInput, reproduction Reproduction) string {
	vuln := normalizeCaseToken(in.VulnClass)
	if vuln == "" {
		vuln = "unknown"
	}
	entry := ""
	if len(reproduction.Steps) > 0 && strings.TrimSpace(reproduction.EntryPoint) != "" {
		entry = reproduction.EntryPoint
	}
	if entry == "" && in.Reproduction != nil {
		entry = in.Reproduction.EntryPoint
	}
	method, path := caseEntry(entry)
	parts := []string{vuln, method, path}
	if len(in.AssetIDs) > 0 {
		ids := append([]int64(nil), in.AssetIDs...)
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		seen := map[int64]bool{}
		var vals []string
		for _, id := range ids {
			if id > 0 && !seen[id] {
				seen[id] = true
				vals = append(vals, strconv.FormatInt(id, 10))
			}
		}
		parts = append(parts, "assets="+strings.Join(vals, ","))
	}
	if path == "" {
		fallback := normalizeCaseToken(in.Summary)
		if fallback == "" {
			fallback = normalizeCaseToken(in.Name)
		}
		parts = append(parts, "summary="+fallback)
	}
	key := strings.Join(parts, "|")
	if len(key) > 512 {
		sum := sha256.Sum256([]byte(key))
		key = key[:420] + "|sha256=" + hex.EncodeToString(sum[:8])
	}
	return key
}

func caseEntry(raw string) (string, string) {
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(raw), "\n", 2)[0])
	method := "GET"
	if fields := strings.Fields(line); len(fields) >= 2 && isHTTPMethod(fields[0]) {
		method = strings.ToUpper(fields[0])
		line = fields[1]
	} else if len(fields) == 1 && strings.HasPrefix(fields[0], "/") {
		line = fields[0]
	}
	if i := strings.IndexAny(line, "?#"); i >= 0 {
		line = line[:i]
	}
	if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
		if parsed, err := url.Parse(line); err == nil {
			line = parsed.EscapedPath()
			if line == "" {
				line = "/"
			}
		}
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "/") {
		return method, ""
	}
	return method, strings.ToLower(strings.TrimRight(line, "/"))
}

func isHTTPMethod(s string) bool {
	switch strings.ToUpper(s) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT":
		return true
	}
	return false
}

func normalizeCaseToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Join(strings.Fields(s), " ")
	return s
}

// FindingRootCauseKeyForFinding derives the same root-cause key used at record
// time from a persisted finding row.
func FindingRootCauseKeyForFinding(f *DBFinding) string {
	if f == nil {
		return ""
	}
	rep := f.Reproduction
	in := RecordFindingInput{
		VulnClass: f.VulnClass, Name: f.Name, Summary: f.Summary,
		AssetIDs: f.AssetIDs, Reproduction: &rep,
	}
	return FindingRootCauseKey(in, rep)
}

// FindingRootCauseEntryPointKey returns the normalized "METHOD path" entry for
// candidate matching, or "" when the finding has no usable entry point.
func FindingRootCauseEntryPointKey(rep Reproduction) string {
	method, path := caseEntry(rep.EntryPoint)
	if path == "" {
		return ""
	}
	return method + " " + path
}

// assignFindingCaseTx creates or reuses the root-cause case and attaches the
// finding. Called inside RecordFindingTx's evidence transaction.
func assignFindingCaseTx(ctx context.Context, tx *sql.Tx, taskID, findingID int64, in RecordFindingInput, reproduction Reproduction) (int64, error) {
	if taskID <= 0 || findingID <= 0 {
		return 0, nil
	}
	var blocked bool
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(case_merge_blocked, false) FROM findings WHERE id=$1`, findingID).Scan(&blocked)
	if err != nil {
		return 0, err
	}
	if blocked {
		return 0, nil
	}
	key := FindingRootCauseKey(in, reproduction)
	var caseID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO finding_cases(task_id, root_cause_key, vulnclass)
VALUES($1,$2,$3)
ON CONFLICT (task_id, root_cause_key) DO UPDATE
SET updated_at=now(), vulnclass=EXCLUDED.vulnclass
RETURNING id`, taskID, key, strings.TrimSpace(in.VulnClass)).Scan(&caseID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET case_id=$1 WHERE id=$2 AND NOT COALESCE(case_merge_blocked, false)`, caseID, findingID); err != nil {
		return 0, err
	}
	return caseID, nil
}

// ListFindingCases returns cases for one task with their member findings.
func (d *DB) ListFindingCases(taskID int64) ([]FindingCase, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task_id 必须为正数")
	}
	rows, err := d.Query(`SELECT id, task_id, root_cause_key, vulnclass, created_at, updated_at
FROM finding_cases WHERE task_id=$1 ORDER BY updated_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingCase
	byID := map[int64]int{}
	for rows.Next() {
		var c FindingCase
		if err := rows.Scan(&c.ID, &c.TaskID, &c.RootCauseKey, &c.VulnClass, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		byID[c.ID] = len(out)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	frows, err := d.Query(`SELECT `+findingSelectCols+`
FROM findings f LEFT JOIN tasks t ON f.task_id=t.id
WHERE f.case_id = ANY($1) ORDER BY f.created_at DESC, f.id DESC`, caseIDs(out))
	if err != nil {
		return nil, err
	}
	defer frows.Close()
	findings, err := scanFindings(frows)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		if f.CaseID == nil {
			continue
		}
		if idx, ok := byID[*f.CaseID]; ok {
			out[idx].Findings = append(out[idx].Findings, f)
		}
	}
	if err := d.attachFindingCaseReports(out); err != nil {
		return nil, err
	}
	return out, nil
}

func caseIDs(cases []FindingCase) []int64 {
	ids := make([]int64, 0, len(cases))
	for _, c := range cases {
		ids = append(ids, c.ID)
	}
	return ids
}

func (d *DB) attachFindingCaseReports(cases []FindingCase) error {
	if len(cases) == 0 {
		return nil
	}
	byID := make(map[int64]int, len(cases))
	for i := range cases {
		byID[cases[i].ID] = i
	}
	rows, err := d.Query(`SELECT `+findingCaseReportCols+`
FROM finding_case_reports WHERE case_id = ANY($1)`, caseIDs(cases))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		report, err := scanFindingCaseReport(rows)
		if err != nil {
			return err
		}
		if idx, ok := byID[report.CaseID]; ok {
			cases[idx].Report = report
			cases[idx].ReportVersion = report.Version
			cases[idx].ReportStatus = report.Status
		}
	}
	return rows.Err()
}

// GetFindingCase returns one root-cause case with its members and current
// unified report, or nil when the case does not exist.
func (d *DB) GetFindingCase(caseID int64) (*FindingCase, error) {
	if caseID <= 0 {
		return nil, fmt.Errorf("case_id 必须为正数")
	}
	var c FindingCase
	err := d.QueryRow(`SELECT id, task_id, root_cause_key, vulnclass, created_at, updated_at
FROM finding_cases WHERE id=$1`, caseID).Scan(&c.ID, &c.TaskID, &c.RootCauseKey, &c.VulnClass, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT `+findingSelectCols+`
FROM findings f LEFT JOIN tasks t ON f.task_id=t.id
WHERE f.case_id=$1 ORDER BY f.created_at DESC, f.id DESC`, caseID)
	if err != nil {
		return nil, err
	}
	findings, err := scanFindings(rows)
	rows.Close()
	if err != nil {
		return nil, err
	}
	c.Findings = findings
	report, err := d.GetFindingCaseReport(caseID)
	if err != nil {
		return nil, err
	}
	c.Report = report
	if report != nil {
		c.ReportVersion = report.Version
		c.ReportStatus = report.Status
	}
	return &c, nil
}

// ListTaskFindings returns a bounded set of findings owned by one task, used by
// duplicate search and merge validation. Rows of other tasks are never included.
func (d *DB) ListTaskFindings(taskID int64, limit int) ([]*DBFinding, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task_id 必须为正数")
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	rows, err := d.Query(`SELECT `+findingSelectCols+`
FROM findings f LEFT JOIN tasks t ON f.task_id=t.id
WHERE f.task_id=$1 ORDER BY f.created_at DESC, f.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

func findingCaseAuditArgs(audit []string) (operator, reason string) {
	operator = "console"
	if len(audit) > 0 {
		if value := strings.TrimSpace(audit[0]); value != "" {
			operator = value
		}
	}
	if len(audit) > 1 {
		reason = strings.TrimSpace(audit[1])
	}
	return operator, reason
}

// RemoveFindingFromCase detaches one finding from its root-cause case while
// preserving the finding and all of its evidence. The removal sets
// case_merge_blocked so automatic grouping/backfill never reattaches it.
// Optional audit arguments are operator and reason (default operator console).
func (d *DB) RemoveFindingFromCase(findingID int64, audit ...string) error {
	if findingID <= 0 {
		return fmt.Errorf("finding_id 必须为正数")
	}
	operator, reason := findingCaseAuditArgs(audit)
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var taskID, caseID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT task_id, case_id FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&taskID, &caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w：finding_id=%d", ErrFindingNotFound, findingID)
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET case_id=NULL, case_merge_blocked=true WHERE id=$1`, findingID); err != nil {
		return err
	}
	if caseID.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_cases SET updated_at=now() WHERE id=$1`, caseID.Int64); err != nil {
			return err
		}
	}
	caseValue := int64(0)
	if caseID.Valid {
		caseValue = caseID.Int64
	}
	summary := fmt.Sprintf("将发现 #%d 移出根因组 #%d（操作者：%s）", findingID, caseValue, operator)
	if reason != "" {
		summary += "；原因：" + truncateFindingCaseAudit(reason)
	}
	if taskID.Valid {
		if _, err := insertFindingCaseAuditTx(ctx, tx, taskID.Int64, operator, summary, map[string]any{
			"action": "remove", "finding_id": findingID, "case_id": caseValue,
			"operator": operator, "reason": reason,
		}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AddFindingToCase attaches a finding to a case in the same task. An explicit
// manual add clears case_merge_blocked so later automatic grouping is allowed
// again. Optional audit arguments are operator and reason (default console).
func (d *DB) AddFindingToCase(caseID, findingID int64, audit ...string) error {
	if caseID <= 0 || findingID <= 0 {
		return fmt.Errorf("case_id 和 finding_id 必须为正数")
	}
	operator, reason := findingCaseAuditArgs(audit)
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var caseTaskID int64
	err = tx.QueryRowContext(ctx, `SELECT task_id FROM finding_cases WHERE id=$1 FOR UPDATE`, caseID).Scan(&caseTaskID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w：case_id=%d", ErrFindingCaseNotFound, caseID)
	}
	if err != nil {
		return err
	}
	var findingTaskID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&findingTaskID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w：finding_id=%d", ErrFindingNotFound, findingID)
	}
	if err != nil {
		return err
	}
	if !findingTaskID.Valid || findingTaskID.Int64 != caseTaskID {
		return fmt.Errorf("%w：finding_id=%d，case_id=%d", ErrFindingCaseCrossTask, findingID, caseID)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET case_id=$1, case_merge_blocked=false WHERE id=$2`, caseID, findingID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_cases SET updated_at=now() WHERE id=$1`, caseID); err != nil {
		return err
	}
	summary := fmt.Sprintf("将发现 #%d 加入根因组 #%d（操作者：%s）", findingID, caseID, operator)
	if reason != "" {
		summary += "；原因：" + truncateFindingCaseAudit(reason)
	}
	if _, err := insertFindingCaseAuditTx(ctx, tx, caseTaskID, operator, summary, map[string]any{
		"action": "add", "finding_id": findingID, "case_id": caseID,
		"operator": operator, "reason": reason,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// BackfillFindingCases assigns cases to historical findings that predate
// finding_cases. It reads the persisted reproduction and asset ids, so it does
// not invent an entry point. Findings without a task or without any usable
// root-cause signal are left ungrouped. Findings blocked by a manual removal are
// skipped until a human explicitly adds them to a case.
func (d *DB) BackfillFindingCases(ctx context.Context, limit int) (int, error) {
	if limit <= 0 || limit > 20000 {
		limit = 5000
	}
	type row struct {
		id, taskID int64
		vulnClass  string
		name       string
		summary    string
		assetsJSON string
		repJSON    string
	}
	var rowsData []row
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, task_id, COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,''),
       COALESCE(asset_ids,'[]')::text, COALESCE(reproduction,'{}')::text
FROM findings
WHERE task_id IS NOT NULL AND case_id IS NULL AND NOT COALESCE(case_merge_blocked, false)
ORDER BY id
LIMIT $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item row
			if err := rows.Scan(&item.id, &item.taskID, &item.vulnClass, &item.name, &item.summary, &item.assetsJSON, &item.repJSON); err != nil {
				return err
			}
			rowsData = append(rowsData, item)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	assigned := 0
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		for _, item := range rowsData {
			var assets []int64
			_ = json.Unmarshal([]byte(item.assetsJSON), &assets)
			var rep Reproduction
			_ = json.Unmarshal([]byte(item.repJSON), &rep)
			input := RecordFindingInput{
				TaskID: item.taskID, VulnClass: item.vulnClass, Name: item.name,
				Summary: item.summary, AssetIDs: assets, Reproduction: &rep,
			}
			if _, err := assignFindingCaseTx(ctx, tx, item.taskID, item.id, input, rep); err != nil {
				return err
			}
			assigned++
		}
		return nil
	})
	return assigned, err
}
