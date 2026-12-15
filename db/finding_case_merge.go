package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// FindingCaseMergeInput asks to merge findings into a target case (or a new case
// keyed by RootCauseKey). All findings and the case must belong to TaskID.
type FindingCaseMergeInput struct {
	TaskID       int64
	CaseID       int64
	RootCauseKey string
	FindingIDs   []int64
	Operator     string
	Reason       string
}

// FindingCaseMergeResult reports the target case, affected finding ids and the
// audit activity id written with the merge.
type FindingCaseMergeResult struct {
	CaseID          int64   `json:"case_id"`
	RootCauseKey    string  `json:"root_cause_key"`
	FindingIDs      []int64 `json:"finding_ids"`
	Moved           int     `json:"moved"`
	AuditActivityID int64   `json:"audit_activity_id,omitempty"`
}

type findingCaseSignal struct {
	id         int64
	taskID     int64
	caseID     int64
	blocked    bool
	vulnClass  string
	key        string
	entryPoint string
	assets     map[int64]struct{}
}

func buildFindingCaseSignal(findingID, taskID int64, caseID sql.NullInt64, blocked bool, vulnClass, name, summary, assetsJSON, repJSON string) findingCaseSignal {
	var assets []int64
	_ = json.Unmarshal([]byte(assetsJSON), &assets)
	var rep Reproduction
	_ = json.Unmarshal([]byte(repJSON), &rep)
	in := RecordFindingInput{
		TaskID: taskID, VulnClass: vulnClass, Name: name, Summary: summary,
		AssetIDs: assets, Reproduction: &rep,
	}
	signal := findingCaseSignal{
		id: findingID, taskID: taskID, blocked: blocked,
		vulnClass:  normalizeCaseToken(vulnClass),
		key:        FindingRootCauseKey(in, rep),
		entryPoint: FindingRootCauseEntryPointKey(rep),
		assets:     make(map[int64]struct{}, len(assets)),
	}
	if caseID.Valid {
		signal.caseID = caseID.Int64
	}
	for _, id := range assets {
		if id > 0 {
			signal.assets[id] = struct{}{}
		}
	}
	return signal
}

func findingCaseSignalsShareRootCause(a, b findingCaseSignal) bool {
	if a.key != "" && a.key == b.key {
		return true
	}
	if a.vulnClass == "" || a.vulnClass != b.vulnClass {
		return false
	}
	if a.entryPoint != "" && a.entryPoint == b.entryPoint {
		return true
	}
	for id := range a.assets {
		if _, ok := b.assets[id]; ok {
			return true
		}
	}
	return false
}

// MergeFindingsIntoCase attaches the given findings to a target root-cause case
// without deleting findings or touching their evidence/report. It refuses
// cross-task targets, manually blocked findings and merges with no shared
// root-cause evidence.
func (d *DB) MergeFindingsIntoCase(ctx context.Context, in FindingCaseMergeInput) (*FindingCaseMergeResult, error) {
	if in.TaskID <= 0 {
		return nil, fmt.Errorf("task_id 必须为正数")
	}
	ids := dedupePositiveIDs(in.FindingIDs)
	if len(ids) == 0 {
		return nil, fmt.Errorf("finding_ids 至少包含一个正整数")
	}
	operator := strings.TrimSpace(in.Operator)
	if operator == "" {
		operator = "agent"
	}
	reason := strings.TrimSpace(in.Reason)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var caseID int64
	var targetKey string
	switch {
	case in.CaseID > 0:
		var caseTaskID int64
		err = tx.QueryRowContext(ctx, `SELECT task_id, root_cause_key FROM finding_cases WHERE id=$1 FOR UPDATE`, in.CaseID).
			Scan(&caseTaskID, &targetKey)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w：#%d", ErrFindingCaseNotFound, in.CaseID)
		}
		if err != nil {
			return nil, err
		}
		if caseTaskID != in.TaskID {
			return nil, fmt.Errorf("%w：case_id=%d，task_id=%d", ErrFindingCaseCrossTask, in.CaseID, in.TaskID)
		}
		caseID = in.CaseID
	case strings.TrimSpace(in.RootCauseKey) != "":
		targetKey = strings.TrimSpace(in.RootCauseKey)
		err = tx.QueryRowContext(ctx, `SELECT id FROM finding_cases WHERE task_id=$1 AND root_cause_key=$2`, in.TaskID, targetKey).Scan(&caseID)
		if errors.Is(err, sql.ErrNoRows) {
			var vulnClass string
			_ = tx.QueryRowContext(ctx, `SELECT COALESCE(vulnclass,'') FROM findings WHERE id=$1`, ids[0]).Scan(&vulnClass)
			err = tx.QueryRowContext(ctx, `INSERT INTO finding_cases(task_id, root_cause_key, vulnclass)
VALUES($1,$2,$3)
ON CONFLICT (task_id, root_cause_key) DO UPDATE SET updated_at=now()
RETURNING id`, in.TaskID, targetKey, vulnClass).Scan(&caseID)
		}
		if err != nil {
			return nil, err
		}
		var lockedTaskID int64
		if err := tx.QueryRowContext(ctx, `SELECT task_id, root_cause_key FROM finding_cases WHERE id=$1 FOR UPDATE`, caseID).
			Scan(&lockedTaskID, &targetKey); err != nil {
			return nil, err
		}
		if lockedTaskID != in.TaskID {
			return nil, fmt.Errorf("%w：case_id=%d，task_id=%d", ErrFindingCaseCrossTask, caseID, in.TaskID)
		}
	default:
		return nil, fmt.Errorf("必须指定 case_id 或 root_cause_key")
	}

	// Load and lock the requested findings so a concurrent removal cannot flip
	// case_merge_blocked between validation and update.
	rows, err := tx.QueryContext(ctx, `SELECT id, task_id, case_id, COALESCE(case_merge_blocked,false),
       COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,''),
       COALESCE(asset_ids,'[]')::text, COALESCE(reproduction,'{}')::text
FROM findings WHERE id = ANY($1::bigint[]) FOR UPDATE`, ids)
	if err != nil {
		return nil, err
	}
	signals := make(map[int64]findingCaseSignal, len(ids))
	for rows.Next() {
		var id int64
		var taskID sql.NullInt64
		var currentCase sql.NullInt64
		var blocked bool
		var vulnClass, name, summary, assetsJSON, repJSON string
		if err := rows.Scan(&id, &taskID, &currentCase, &blocked, &vulnClass, &name, &summary, &assetsJSON, &repJSON); err != nil {
			rows.Close()
			return nil, err
		}
		if !taskID.Valid || taskID.Int64 != in.TaskID {
			rows.Close()
			return nil, fmt.Errorf("%w：finding_id=%d 不属于任务 #%d", ErrFindingCaseCrossTask, id, in.TaskID)
		}
		if blocked {
			rows.Close()
			return nil, fmt.Errorf("%w：finding_id=%d 已被人工移出根因组，需人工重新加入或显式解除抑制后再合并", ErrFindingCaseMergeBlocked, id)
		}
		signals[id] = buildFindingCaseSignal(id, taskID.Int64, currentCase, blocked, vulnClass, name, summary, assetsJSON, repJSON)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var missing []int64
	for _, id := range ids {
		if _, ok := signals[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		sort.Slice(missing, func(i, j int) bool { return missing[i] < missing[j] })
		parts := make([]string, len(missing))
		for i, id := range missing {
			parts[i] = strconv.FormatInt(id, 10)
		}
		return nil, fmt.Errorf("%w：finding_id=%s 不存在或不属于任务 #%d", ErrFindingNotFound, strings.Join(parts, ","), in.TaskID)
	}

	memberSignals, err := loadFindingCaseSignalsTx(ctx, tx, in.TaskID, caseID)
	if err != nil {
		return nil, err
	}
	var refs []findingCaseSignal
	refs = append(refs, memberSignals...)
	if len(refs) == 0 {
		// A new or empty target case anchors on a finding whose key equals the
		// target key; every other finding must share root-cause evidence with it.
		for _, id := range ids {
			if signals[id].key == targetKey {
				refs = append(refs, signals[id])
				break
			}
		}
	}
	for _, id := range ids {
		candidate := signals[id]
		if candidate.key == targetKey {
			continue
		}
		shared := false
		for _, ref := range refs {
			if ref.id != id && findingCaseSignalsShareRootCause(candidate, ref) {
				shared = true
				break
			}
		}
		if !shared {
			return nil, fmt.Errorf("%w：finding_id=%d 与根因组 #%d 缺少共享根因证据", ErrFindingCaseNoSharedRootCause, id, caseID)
		}
	}

	moved := 0
	for _, id := range ids {
		if signals[id].caseID != caseID {
			moved++
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET case_id=$1, case_merge_blocked=false
WHERE id = ANY($2::bigint[]) AND task_id=$3`, caseID, ids, in.TaskID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_cases SET updated_at=now() WHERE id=$1`, caseID); err != nil {
		return nil, err
	}
	idStrings := make([]string, len(ids))
	for i, id := range ids {
		idStrings[i] = strconv.FormatInt(id, 10)
	}
	summary := fmt.Sprintf("将发现 #%s 合并到根因组 #%d（操作者：%s）", strings.Join(idStrings, "、"), caseID, operator)
	if reason != "" {
		summary += "；原因：" + truncateFindingCaseAudit(reason)
	}
	auditID, err := insertFindingCaseAuditTx(ctx, tx, in.TaskID, operator, summary, map[string]any{
		"action": "merge", "case_id": caseID, "finding_ids": ids,
		"operator": operator, "reason": reason,
	})
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &FindingCaseMergeResult{
		CaseID: caseID, RootCauseKey: targetKey, FindingIDs: ids,
		Moved: moved, AuditActivityID: auditID,
	}, nil
}

func loadFindingCaseSignalsTx(ctx context.Context, tx *sql.Tx, taskID, caseID int64) ([]findingCaseSignal, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, task_id, case_id, COALESCE(case_merge_blocked,false),
       COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,''),
       COALESCE(asset_ids,'[]')::text, COALESCE(reproduction,'{}')::text
FROM findings WHERE task_id=$1 AND case_id=$2`, taskID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []findingCaseSignal
	for rows.Next() {
		var id int64
		var rowTask sql.NullInt64
		var currentCase sql.NullInt64
		var blocked bool
		var vulnClass, name, summary, assetsJSON, repJSON string
		if err := rows.Scan(&id, &rowTask, &currentCase, &blocked, &vulnClass, &name, &summary, &assetsJSON, &repJSON); err != nil {
			return nil, err
		}
		if !rowTask.Valid {
			continue
		}
		out = append(out, buildFindingCaseSignal(id, rowTask.Int64, currentCase, blocked, vulnClass, name, summary, assetsJSON, repJSON))
	}
	return out, rows.Err()
}

func dedupePositiveIDs(ids []int64) []int64 {
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
