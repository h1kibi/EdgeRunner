package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// EmergencyStop is the durable execution latch for one task. The matching
// operator/reason audit trail lives in task_policy_changes; keeping the latch in
// its own row means a failed audit append cannot silently drop the stop across a
// restart.
type EmergencyStop struct {
	TaskID    int64
	Operator  string
	Reason    string
	StoppedAt time.Time
}

// PersistEmergencyStop installs or refreshes the durable latch. It must succeed
// before the caller may claim that the stop survives a restart.
func (d *DB) PersistEmergencyStop(taskID int64, operator, reason string) error {
	if d == nil || taskID <= 0 {
		return errors.New("emergency stop requires a task id")
	}
	operator = strings.TrimSpace(operator)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return errors.New("emergency stop requires a reason")
	}
	_, err := d.Exec(`INSERT INTO task_emergency_stops(task_id, operator, reason)
VALUES($1,$2,$3)
ON CONFLICT (task_id) DO UPDATE SET
 operator=EXCLUDED.operator,
 reason=EXCLUDED.reason,
 stopped_at=now()`, taskID, operator, reason)
	return err
}

// GetEmergencyStop returns the durable latch, or nil when the task is not
// stopped. A read error must be treated as unknown, not as "not stopped".
func (d *DB) GetEmergencyStop(taskID int64) (*EmergencyStop, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	var stop EmergencyStop
	err := d.QueryRow(`SELECT task_id, operator, reason, stopped_at
FROM task_emergency_stops WHERE task_id=$1`, taskID).
		Scan(&stop.TaskID, &stop.Operator, &stop.Reason, &stop.StoppedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &stop, nil
}

// ClearEmergencyStop removes the durable latch and appends the clear audit
// record in one transaction. They must commit together: a clear record without
// the delete lets a restart read the clear as authoritative even though the
// latch removal failed, and a delete without the record hides who cleared the
// stop. On failure nothing is committed, so the task stays stopped.
func (d *DB) ClearEmergencyStop(taskID int64, kind, operator, reason string, before, after []string) (TaskPolicyChange, error) {
	if d == nil || taskID <= 0 {
		return TaskPolicyChange{}, errors.New("emergency stop requires a task id")
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskPolicyChange{}, err
	}
	defer func() { _ = tx.Rollback() }()
	// Delete first: a failed delete aborts before any clear audit row exists.
	if _, err := tx.Exec(`DELETE FROM task_emergency_stops WHERE task_id=$1`, taskID); err != nil {
		return TaskPolicyChange{}, err
	}
	change, err := recordTaskPolicyChange(tx, taskID, kind, operator, reason, before, after)
	if err != nil {
		return TaskPolicyChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskPolicyChange{}, err
	}
	return change, nil
}
