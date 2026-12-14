package db

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
)

// ListTaskAuthorizedCIDRs 返回任务预授权的内网范围。
func (s *DB) ListTaskAuthorizedCIDRs(taskID int64) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0)
	if s == nil || taskID <= 0 {
		return out, nil
	}
	rows, err := s.DB.Query(`SELECT cidr::text FROM task_authorized_cidrs WHERE task_id=$1 ORDER BY cidr`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		_, network, err := net.ParseCIDR(strings.TrimSpace(text))
		if err != nil {
			continue
		}
		out = append(out, network)
	}
	return out, rows.Err()
}

// SetTaskAuthorizedCIDRs 整体替换任务预授权范围；先全部校验，非法 CIDR 不落库。
// Programmatic callers use the system operator; the HTTP API records the person
// and reason through SetTaskAuthorizedCIDRsWithChange.
func (s *DB) SetTaskAuthorizedCIDRs(taskID int64, cidrs []string) error {
	return s.SetTaskAuthorizedCIDRsWithChange(taskID, cidrs, "system", "程序化更新预授权内网范围")
}

// SetTaskAuthorizedCIDRsWithChange replaces the envelope and records one audit
// row when the value actually changes. An empty reason is rejected because a
// scope change without a stated cause cannot be reviewed.
func (s *DB) SetTaskAuthorizedCIDRsWithChange(taskID int64, cidrs []string, operator, reason string) error {
	if s == nil {
		return fmt.Errorf("task authorized CIDR store unavailable")
	}
	operator = strings.TrimSpace(operator)
	if operator == "" {
		operator = "console"
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return fmt.Errorf("变更预授权范围必须填写原因")
	}
	normalized, err := NormalizeAuthorizedCIDRs(cidrs)
	if err != nil {
		return err
	}
	sort.Strings(normalized)

	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	// Serialize concurrent envelope edits on the task row so the before/after
	// snapshot and the audit row cannot interleave.
	var lockedTask int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&lockedTask); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT cidr::text FROM task_authorized_cidrs WHERE task_id=$1 ORDER BY cidr`, taskID)
	if err != nil {
		return err
	}
	var before []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			rows.Close()
			return err
		}
		before = append(before, text)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if slices.Equal(before, normalized) {
		return tx.Commit()
	}
	if _, err := tx.Exec(`DELETE FROM task_authorized_cidrs WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, cidr := range normalized {
		if _, err := tx.Exec(`INSERT INTO task_authorized_cidrs(task_id, cidr) VALUES($1, $2::cidr)`, taskID, cidr); err != nil {
			return err
		}
	}
	// An explicit envelope may lift (or re-enter) read-only mode. Recompute from
	// the persisted engagement, company and program scope inside the same tx so
	// the guard reload cannot observe the CIDR change with the old policy.
	var engagement string
	var companyID *int64
	var profileRaw []byte
	if err := tx.QueryRow(`SELECT engagement_type, company_id, program_profile FROM tasks WHERE id=$1 FOR UPDATE`,
		taskID).Scan(&engagement, &companyID, &profileRaw); err != nil {
		return err
	}
	var profile ProgramProfile
	if len(profileRaw) > 0 {
		if err := json.Unmarshal(profileRaw, &profile); err != nil {
			return err
		}
	}
	var companyIDs []int64
	if companyID != nil {
		companyIDs = []int64{*companyID}
	}
	readOnly, readOnlyReason := TaskReadOnly(EngagementType(engagement), companyIDs, normalized, profile)
	if _, err := tx.Exec(`UPDATE tasks SET read_only=$2, read_only_reason=$3 WHERE id=$1`,
		taskID, readOnly, readOnlyReason); err != nil {
		return err
	}
	if before == nil {
		before = []string{}
	}
	after := append([]string{}, normalized...)
	beforeJSON, err := json.Marshal(before)
	if err != nil {
		return err
	}
	afterJSON, err := json.Marshal(after)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO task_policy_changes(task_id, kind, operator, reason, before, after)
VALUES($1, 'authorized_cidrs', $2, $3, $4::jsonb, $5::jsonb)`,
		taskID, operator, reason, string(beforeJSON), string(afterJSON)); err != nil {
		return err
	}
	return tx.Commit()
}
