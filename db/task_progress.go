package db

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Progress events that reset the terminal/stall clock. Ordinary observations and
// new assets are deliberately absent.
var trustedProgressEvents = []string{
	"validated_weakness", "credential_obtained", "auth_ok", "privilege_change",
	"lateral_progress", "objective_milestone", "finding_written", "cleanup_completed",
}

// TaskProgressEvent is one trusted progress source in the recent window.
type TaskProgressEvent struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Ref     string    `json:"ref"`
	Summary string    `json:"summary"`
}

// ProviderHealth is one LLM profile's circuit-breaker snapshot.
type ProviderHealth struct {
	ProfileID int64      `json:"profile_id"`
	Name      string     `json:"name"`
	Model     string     `json:"model"`
	Fails     int        `json:"fails"`
	Trips     int        `json:"trips"`
	OpenUntil *time.Time `json:"open_until,omitempty"`
	LastError string     `json:"last_error,omitempty"`
}

// TaskProgressSummary answers whether a task is still producing trusted value.
type TaskProgressSummary struct {
	LastTrustedProgressAt *time.Time `json:"last_trusted_progress_at,omitempty"`
	LastProgressEvent     string     `json:"last_progress_event,omitempty"`
	StalledMinutes        int        `json:"stalled_minutes"`
	PostProgressTokens    int64      `json:"post_progress_tokens"`
	PostProgressWorkerMS  int64      `json:"post_progress_worker_ms"`
	// Intent phase timings cannot be split at an arbitrary timestamp, so the
	// worker-time value is the task's total active_ms once progress exists.
	PostProgressWorkerMSApproximate bool                `json:"post_progress_worker_ms_approximate"`
	RetryWaitMS                     int64               `json:"retry_wait_ms"`
	RecentProgressEvents            []TaskProgressEvent `json:"recent_progress_events"`
	ProviderHealth                  []ProviderHealth    `json:"provider_health"`
}

const progressEventLimit = 10

// TaskProgressSummary reads the task's trusted progress sources, post-progress
// spend, retry wait, and provider health. Bounded queries only; errors propagate.
func (d *DB) TaskProgressSummary(taskID int64) (TaskProgressSummary, error) {
	summary := TaskProgressSummary{
		RecentProgressEvents: []TaskProgressEvent{},
		ProviderHealth:       []ProviderHealth{},
	}
	if d == nil || taskID <= 0 {
		return summary, errors.New("task progress requires a task id")
	}
	var explorationID int64
	var createdAt time.Time
	if err := d.QueryRow(`SELECT exploration_id, created_at FROM tasks WHERE id=$1`, taskID).
		Scan(&explorationID, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return summary, fmt.Errorf("task %d not found", taskID)
		}
		return summary, err
	}

	events := make([]TaskProgressEvent, 0, progressEventLimit)
	factRows, err := d.Query(`SELECT id, created_at, payload->>'progress_event',
COALESCE(payload->>'summary','')
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND COALESCE(payload->>'progress_event','') = ANY($2::text[])
ORDER BY created_at DESC, id DESC LIMIT $3`, explorationID, trustedProgressEvents, progressEventLimit)
	if err != nil {
		return summary, err
	}
	for factRows.Next() {
		var id int64
		var at time.Time
		var progressEvent, text string
		if err := factRows.Scan(&id, &at, &progressEvent, &text); err != nil {
			factRows.Close()
			return summary, err
		}
		events = append(events, TaskProgressEvent{
			At: at, Kind: "progress_event", Ref: fmt.Sprintf("node:%d", id), Summary: text,
		})
	}
	if err := factRows.Close(); err != nil {
		return summary, err
	}

	findingRows, err := d.Query(`SELECT id, created_at, summary FROM findings
WHERE task_id=$1 AND status NOT IN ('false_positive','duplicate','ignored','risk_accepted')
ORDER BY created_at DESC, id DESC LIMIT $2`, taskID, progressEventLimit)
	if err != nil {
		return summary, err
	}
	for findingRows.Next() {
		var id int64
		var at time.Time
		var text string
		if err := findingRows.Scan(&id, &at, &text); err != nil {
			findingRows.Close()
			return summary, err
		}
		events = append(events, TaskProgressEvent{
			At: at, Kind: "finding", Ref: fmt.Sprintf("finding:%d", id), Summary: text,
		})
	}
	if err := findingRows.Close(); err != nil {
		return summary, err
	}

	if exists, err := d.relationExists("capability_ledger"); err != nil {
		return summary, err
	} else if exists {
		rows, err := d.Query(`SELECT id, last_verified_at, capability, subject
FROM capability_ledger WHERE task_id=$1 AND last_verified_at IS NOT NULL
ORDER BY last_verified_at DESC, id DESC LIMIT $2`, taskID, progressEventLimit)
		if err != nil {
			return summary, err
		}
		for rows.Next() {
			var id int64
			var at time.Time
			var capability, subject string
			if err := rows.Scan(&id, &at, &capability, &subject); err != nil {
				rows.Close()
				return summary, err
			}
			events = append(events, TaskProgressEvent{
				At: at, Kind: "capability", Ref: fmt.Sprintf("capability:%d", id),
				Summary: capability + " " + subject,
			})
		}
		if err := rows.Close(); err != nil {
			return summary, err
		}
	}

	if exists, err := d.relationExists("coverage_ledger"); err != nil {
		return summary, err
	} else if exists {
		rows, err := d.Query(`SELECT id, last_attempt_at, surface, hypothesis
FROM coverage_ledger WHERE task_id=$1 AND status='verified' AND last_attempt_at IS NOT NULL
ORDER BY last_attempt_at DESC, id DESC LIMIT $2`, taskID, progressEventLimit)
		if err != nil {
			return summary, err
		}
		for rows.Next() {
			var id int64
			var at time.Time
			var surface, hypothesis string
			if err := rows.Scan(&id, &at, &surface, &hypothesis); err != nil {
				rows.Close()
				return summary, err
			}
			events = append(events, TaskProgressEvent{
				At: at, Kind: "coverage", Ref: fmt.Sprintf("coverage:%d", id),
				Summary: surface + " " + hypothesis,
			})
		}
		if err := rows.Close(); err != nil {
			return summary, err
		}
	}

	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].At.Equal(events[j].At) {
			return events[i].At.After(events[j].At)
		}
		return events[i].Ref > events[j].Ref
	})
	if len(events) > progressEventLimit {
		events = events[:progressEventLimit]
	}
	summary.RecentProgressEvents = events
	last := createdAt
	if len(events) > 0 {
		value := events[0].At
		summary.LastTrustedProgressAt = &value
		summary.LastProgressEvent = events[0].Kind
		last = value
	}
	now := time.Now().UTC()
	stalled := int(now.Sub(last).Minutes())
	if stalled < 0 {
		stalled = 0
	}
	if stalled > 525600 { // one year; keeps a damaged timestamp from poisoning the view
		stalled = 525600
	}
	summary.StalledMinutes = stalled

	if err := d.QueryRow(`SELECT COALESCE(SUM(
 COALESCE(input_tokens,0)+COALESCE(output_tokens,0)+COALESCE(cache_read_tokens,0)+COALESCE(cache_write_tokens,0)
),0) FROM activity WHERE exploration_id=$1 AND kind='result' AND created_at > $2`,
		explorationID, last).Scan(&summary.PostProgressTokens); err != nil {
		return summary, err
	}
	if err := d.QueryRow(`SELECT COALESCE(SUM(active_ms),0) FROM intent_phase_timing
WHERE exploration_id=$1`, explorationID).Scan(&summary.PostProgressWorkerMS); err != nil {
		return summary, err
	}
	summary.PostProgressWorkerMSApproximate = summary.LastTrustedProgressAt != nil
	if err := d.QueryRow(`SELECT COALESCE(SUM(retry_wait_ms + CASE
 WHEN current_phase='retry_wait' AND phase_started_at IS NOT NULL
 THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now()-phase_started_at))*1000)::bigint)
 ELSE 0 END),0) FROM intent_phase_timing WHERE exploration_id=$1`,
		explorationID).Scan(&summary.RetryWaitMS); err != nil {
		return summary, err
	}
	summary.ProviderHealth, err = d.listProviderHealth(10)
	if err != nil {
		return summary, err
	}
	return summary, nil
}

func (d *DB) relationExists(name string) (bool, error) {
	var exists bool
	if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, name).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func (d *DB) listProviderHealth(limit int) ([]ProviderHealth, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	if exists, err := d.relationExists("llm_profile_health"); err != nil {
		return nil, err
	} else if !exists {
		return []ProviderHealth{}, nil
	}
	rows, err := d.Query(`SELECT h.profile_id, p.name, p.model, h.fails, h.trips,
 h.open_until, COALESCE(h.last_error,'')
FROM llm_profile_health h JOIN llm_profiles p ON p.id=h.profile_id
WHERE (h.open_until IS NOT NULL AND h.open_until > now()) OR h.fails > 0
ORDER BY (h.open_until IS NOT NULL AND h.open_until > now()) DESC,
         h.open_until DESC NULLS LAST, h.fails DESC, h.profile_id
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProviderHealth, 0, limit)
	for rows.Next() {
		var item ProviderHealth
		var openUntil sql.NullTime
		if err := rows.Scan(&item.ProfileID, &item.Name, &item.Model,
			&item.Fails, &item.Trips, &openUntil, &item.LastError); err != nil {
			return nil, err
		}
		if openUntil.Valid {
			value := openUntil.Time
			item.OpenUntil = &value
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
