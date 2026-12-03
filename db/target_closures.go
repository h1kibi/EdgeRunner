package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TargetClosure records that a task has closed work on one target host.
type TargetClosure struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	TargetKey string    `json:"target_key"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

// CloseTarget idempotently closes one target; closing it again replaces the reason.
func (s *ExplorationStore) CloseTarget(taskID int64, key, reason string) error {
	if s == nil {
		return errors.New("target closure store unavailable")
	}
	key = strings.TrimSpace(key)
	if taskID <= 0 || key == "" {
		return fmt.Errorf("target closure requires task and target_key")
	}
	_, err := s.db.Exec(`
INSERT INTO target_closures(task_id, target_key, reason)
VALUES ($1, $2, $3)
ON CONFLICT (task_id, target_key) DO UPDATE SET reason = EXCLUDED.reason`,
		taskID, key, strings.TrimSpace(reason))
	return err
}

// ReopenTarget removes a closure; reopening an open target is a no-op.
func (s *ExplorationStore) ReopenTarget(taskID int64, key string) error {
	if s == nil {
		return errors.New("target closure store unavailable")
	}
	key = strings.TrimSpace(key)
	if taskID <= 0 || key == "" {
		return fmt.Errorf("target closure requires task and target_key")
	}
	_, err := s.db.Exec(`DELETE FROM target_closures WHERE task_id=$1 AND target_key=$2`, taskID, key)
	return err
}

// TargetClosed reports whether a target is closed and why.
func (s *ExplorationStore) TargetClosed(taskID int64, key string) (bool, string, error) {
	if s == nil {
		return false, "", errors.New("target closure store unavailable")
	}
	key = strings.TrimSpace(key)
	if taskID <= 0 || key == "" {
		return false, "", nil
	}
	var reason string
	err := s.db.QueryRow(`SELECT reason FROM target_closures WHERE task_id=$1 AND target_key=$2`,
		taskID, key).Scan(&reason)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return true, reason, nil
}

// ListClosedTargets returns the task's closed targets, newest first.
func (s *ExplorationStore) ListClosedTargets(taskID int64) ([]TargetClosure, error) {
	if s == nil || taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT id, task_id, target_key, reason, created_at
  FROM target_closures
 WHERE task_id=$1
 ORDER BY created_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetClosure
	for rows.Next() {
		var c TargetClosure
		if err := rows.Scan(&c.ID, &c.TaskID, &c.TargetKey, &c.Reason, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
