package db

import (
	"fmt"
	"net"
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
func (s *DB) SetTaskAuthorizedCIDRs(taskID int64, cidrs []string) error {
	if s == nil {
		return fmt.Errorf("task authorized CIDR store unavailable")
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
	if _, err := tx.Exec(`DELETE FROM task_authorized_cidrs WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, cidr := range normalized {
		if _, err := tx.Exec(`INSERT INTO task_authorized_cidrs(task_id, cidr) VALUES($1, $2::cidr)`, taskID, cidr); err != nil {
			return err
		}
	}
	return tx.Commit()
}
