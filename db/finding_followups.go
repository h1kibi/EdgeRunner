package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Finding followup states. queued means an intent was created; deferred means a
// gate refused it (route limit, open-intent cap); failed means intent creation
// failed after the row was reserved; done is reserved for a completed chain.
const (
	FindingFollowupQueued   = "queued"
	FindingFollowupDeferred = "deferred"
	FindingFollowupFailed   = "failed"
	FindingFollowupDone     = "done"
)

// FindingFollowup is one condition-triggered next step for a confirmed finding.
// (finding_id, kind) is unique: the database enforces the one-shot rule.
type FindingFollowup struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	FindingID int64     `json:"finding_id"`
	RouteID   int64     `json:"route_id"`
	Kind      string    `json:"kind"`
	State     string    `json:"state"`
	IntentID  int64     `json:"intent_id,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const findingFollowupCols = `id, task_id, finding_id, route_id, kind, state,
 COALESCE(intent_id, 0), COALESCE(reason, ''), created_at, updated_at`

func scanFindingFollowup(sc interface{ Scan(...any) error }) (*FindingFollowup, error) {
	var f FindingFollowup
	if err := sc.Scan(&f.ID, &f.TaskID, &f.FindingID, &f.RouteID, &f.Kind, &f.State,
		&f.IntentID, &f.Reason, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	return &f, nil
}

// CreateFindingFollowup reserves one followup slot. inserted=false means another
// writer already owns this (finding_id, kind); the caller must not create an
// intent in that case.
func (s *ExplorationStore) CreateFindingFollowup(f FindingFollowup) (id int64, inserted bool, err error) {
	err = s.db.QueryRow(`INSERT INTO finding_followups(task_id, finding_id, route_id, kind, state, intent_id, reason)
VALUES($1,$2,$3,$4,$5,NULLIF($6,0),$7)
ON CONFLICT (finding_id, kind) DO NOTHING
RETURNING id`, f.TaskID, f.FindingID, f.RouteID, f.Kind, f.State, f.IntentID, f.Reason).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// UpdateFindingFollowupResult records the outcome of the reserved followup.
func (s *ExplorationStore) UpdateFindingFollowupResult(id int64, state string, intentID int64, reason string) error {
	res, err := s.db.Exec(`UPDATE finding_followups
SET state=$2, intent_id=NULLIF($3,0), reason=$4
WHERE id=$1`, id, state, intentID, reason)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("finding followup %d not found", id)
	}
	return nil
}

// FindingFollowupFor returns the existing row for one (finding, kind), or nil.
func (s *ExplorationStore) FindingFollowupFor(findingID int64, kind string) (*FindingFollowup, error) {
	f, err := scanFindingFollowup(s.db.QueryRow(`SELECT `+findingFollowupCols+`
FROM finding_followups WHERE finding_id=$1 AND kind=$2`, findingID, kind))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return f, err
}

// FindingFollowups lists every followup attached to one finding, newest first.
func (s *ExplorationStore) FindingFollowups(findingID int64) ([]FindingFollowup, error) {
	return s.db.FindingFollowups(findingID)
}

// FindingFollowups lists every followup attached to one finding, newest first.
func (d *DB) FindingFollowups(findingID int64) ([]FindingFollowup, error) {
	rows, err := d.Query(`SELECT `+findingFollowupCols+`
FROM finding_followups WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingFollowup{}
	for rows.Next() {
		f, err := scanFindingFollowup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

// AutoContinuationCounts counts the queued/done automatic follow-up intents per
// route. A missing finding_followups table (legacy or hand-restored database)
// reads as an empty map instead of failing the caller.
func (s *ExplorationStore) AutoContinuationCounts(routeIDs []int64) (map[int64]int, error) {
	out := map[int64]int{}
	if s == nil || len(routeIDs) == 0 {
		return out, nil
	}
	var exists bool
	if err := s.db.QueryRow(`SELECT to_regclass('finding_followups') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT route_id, COUNT(*)
FROM finding_followups
WHERE route_id = ANY($1::bigint[]) AND state IN ($2, $3)
GROUP BY route_id`, routeIDs, FindingFollowupQueued, FindingFollowupDone)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var routeID int64
		var n int
		if err := rows.Scan(&routeID, &n); err != nil {
			return nil, err
		}
		out[routeID] = n
	}
	return out, rows.Err()
}

// RouteAutoFollowupStreak counts how many of the route's most recent three
// intents were auto-followup intents. A third consecutive followup means the
// route hit its automatic continuation limit.
func (s *ExplorationStore) RouteAutoFollowupStreak(routeID int64) (int, error) {
	if routeID <= 0 {
		return 0, nil
	}
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*)
FROM (
    SELECT id FROM exploration_nodes
    WHERE exploration_id=$1 AND kind='intent' AND payload->>'route_id'=$2
    ORDER BY id DESC LIMIT 3
) recent
JOIN finding_followups f ON f.intent_id = recent.id`,
		s.expID, strconv.FormatInt(routeID, 10)).Scan(&n)
	return n, err
}

// TaskFollowupGate reports whether automatic continuation is allowed for the
// task, and why not when it is refused. A missing row means the task was
// deleted; an archived row means archive/delete is in progress.
func (s *ExplorationStore) TaskFollowupGate(taskID int64) (bool, string, error) {
	if taskID <= 0 {
		return false, "缺少任务上下文", nil
	}
	var status string
	var paused, deleted, archived bool
	err := s.db.QueryRow(`SELECT status, paused, deleted_at IS NOT NULL, archived_at IS NOT NULL
FROM tasks WHERE id=$1`, taskID).Scan(&status, &paused, &deleted, &archived)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "任务不存在或已删除", nil
	}
	if err != nil {
		return false, "", err
	}
	switch {
	case deleted:
		return false, "任务已删除", nil
	case archived:
		return false, "任务正在归档或删除", nil
	case paused:
		return false, "任务已暂停", nil
	case IsTerminal(status):
		return false, fmt.Sprintf("任务已结束（%s）", status), nil
	}
	return true, "", nil
}
