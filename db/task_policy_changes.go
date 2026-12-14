package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// TaskPolicyChange records one operator change to a task's authorization
// boundary. Before/after hold the old and new value for the changed kind.
type TaskPolicyChange struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Kind      string    `json:"kind"`
	Operator  string    `json:"operator"`
	Reason    string    `json:"reason"`
	Before    []string  `json:"before"`
	After     []string  `json:"after"`
	CreatedAt time.Time `json:"created_at"`
}

func decodePolicyValues(raw []byte) []string {
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return []string{}
	}
	if values == nil {
		return []string{}
	}
	return values
}

// policyChangeQueryer is the subset of *sql.DB and *sql.Tx the audit append
// needs, so a caller can write the record inside its own transaction.
type policyChangeQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// RecordTaskPolicyChange appends one auditable authorization-boundary change.
// Callers supply the operator, the reason, and the before/after values; this
// method keeps the shared validation (non-empty kind/reason, non-nil lists).
func (s *DB) RecordTaskPolicyChange(taskID int64, kind, operator, reason string, before, after []string) (TaskPolicyChange, error) {
	if s == nil || taskID <= 0 {
		return TaskPolicyChange{}, errors.New("policy change requires a task id")
	}
	return recordTaskPolicyChange(s, taskID, kind, operator, reason, before, after)
}

func recordTaskPolicyChange(q policyChangeQueryer, taskID int64, kind, operator, reason string, before, after []string) (TaskPolicyChange, error) {
	kind = strings.TrimSpace(kind)
	operator = strings.TrimSpace(operator)
	reason = strings.TrimSpace(reason)
	if kind == "" {
		return TaskPolicyChange{}, errors.New("policy change requires a kind")
	}
	if reason == "" {
		return TaskPolicyChange{}, errors.New("policy change requires a reason")
	}
	if operator == "" {
		operator = "console"
	}
	if before == nil {
		before = []string{}
	}
	if after == nil {
		after = []string{}
	}
	beforeJSON, err := json.Marshal(before)
	if err != nil {
		return TaskPolicyChange{}, err
	}
	afterJSON, err := json.Marshal(after)
	if err != nil {
		return TaskPolicyChange{}, err
	}
	var change TaskPolicyChange
	var rawBefore, rawAfter []byte
	err = q.QueryRow(`INSERT INTO task_policy_changes(task_id, kind, operator, reason, before, after)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb)
RETURNING id, task_id, kind, operator, reason, before, after, created_at`,
		taskID, kind, operator, reason, string(beforeJSON), string(afterJSON)).
		Scan(&change.ID, &change.TaskID, &change.Kind, &change.Operator, &change.Reason,
			&rawBefore, &rawAfter, &change.CreatedAt)
	if err != nil {
		return TaskPolicyChange{}, err
	}
	change.Before = decodePolicyValues(rawBefore)
	change.After = decodePolicyValues(rawAfter)
	return change, nil
}

// ListTaskPolicyChanges returns newest-first change records for one task.
func (s *DB) ListTaskPolicyChanges(taskID int64, limit int) ([]TaskPolicyChange, error) {
	out := []TaskPolicyChange{}
	if s == nil || taskID <= 0 {
		return out, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.DB.Query(`SELECT id, task_id, kind, operator, reason, before, after, created_at
FROM task_policy_changes WHERE task_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var change TaskPolicyChange
		var before, after []byte
		if err := rows.Scan(&change.ID, &change.TaskID, &change.Kind, &change.Operator, &change.Reason,
			&before, &after, &change.CreatedAt); err != nil {
			return nil, err
		}
		change.Before = decodePolicyValues(before)
		change.After = decodePolicyValues(after)
		out = append(out, change)
	}
	return out, rows.Err()
}

// LatestTaskPolicyChange returns the newest change of one kind, or nil.
func (s *DB) LatestTaskPolicyChange(taskID int64, kind string) (*TaskPolicyChange, error) {
	if s == nil || taskID <= 0 || kind == "" {
		return nil, nil
	}
	var change TaskPolicyChange
	var before, after []byte
	err := s.DB.QueryRow(`SELECT id, task_id, kind, operator, reason, before, after, created_at
FROM task_policy_changes WHERE task_id=$1 AND kind=$2 ORDER BY created_at DESC, id DESC LIMIT 1`,
		taskID, kind).Scan(&change.ID, &change.TaskID, &change.Kind, &change.Operator, &change.Reason,
		&before, &after, &change.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	change.Before = decodePolicyValues(before)
	change.After = decodePolicyValues(after)
	return &change, nil
}
