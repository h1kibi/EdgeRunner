package db

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"
)

// Intent phase buckets. They are mutually exclusive: at most one is open at a
// time, so summing them never counts the same wall-clock second twice.
const (
	IntentPhaseQueued    = "queued"
	IntentPhasePaused    = "paused"
	IntentPhaseRetryWait = "retry_wait"
	IntentPhaseActive    = "active"
	IntentPhaseSettling  = "settling"
)

// IntentPhaseTiming is the five-segment timing of one intent plus its wall clock.
// Segmentable is false for historical intents that predate transition recording.
type IntentPhaseTiming struct {
	IntentID     int64  `json:"intent_id"`
	QueuedMS     int64  `json:"queued_ms"`
	PausedMS     int64  `json:"paused_ms"`
	RetryWaitMS  int64  `json:"retry_wait_ms"`
	ActiveMS     int64  `json:"active_ms"`
	SettlingMS   int64  `json:"settling_ms"`
	WallMS       int64  `json:"wall_ms"`
	CurrentPhase string `json:"current_phase,omitempty"`
	Segmentable  bool   `json:"segmentable"`
}

// IntentPhaseForState maps an intent lifecycle state onto its timing bucket.
// Terminal states end the wall clock instead of opening a bucket.
func IntentPhaseForState(state string) string {
	switch state {
	case "open":
		return IntentPhaseQueued
	case "running":
		return IntentPhaseActive
	case "paused":
		return IntentPhasePaused
	case "blocked":
		return IntentPhaseRetryWait
	default:
		return ""
	}
}

func (s *ExplorationStore) noteIntentPhase(intentID int64, state string) {
	if intentID <= 0 {
		return
	}
	if err := s.transitionIntentPhase(intentID, IntentPhaseForState(state), time.Now()); err != nil {
		log.Printf("[timing] intent %d phase %q update failed: %v", intentID, state, err)
	}
}

func (s *ExplorationStore) noteIntentPhaseBulk(ids []int64, state string) {
	phase := IntentPhaseForState(state)
	for _, id := range ids {
		if err := s.transitionIntentPhase(id, phase, time.Now()); err != nil {
			log.Printf("[timing] intent %d phase %q update failed: %v", id, state, err)
		}
	}
}

// transitionIntentPhase closes the currently open bucket (if the phase changes)
// and opens the next one in the same transaction, so concurrent claim/pause
// transitions cannot double-count an interval.
func (s *ExplorationStore) transitionIntentPhase(intentID int64, next string, now time.Time) error {
	if intentID <= 0 {
		return nil
	}
	switch next {
	case "", IntentPhaseQueued, IntentPhasePaused, IntentPhaseRetryWait, IntentPhaseActive, IntentPhaseSettling:
	default:
		return fmt.Errorf("unknown intent phase %q", next)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO intent_phase_timing(exploration_id, intent_id)
VALUES ($1,$2) ON CONFLICT (intent_id) DO NOTHING`, s.expID, intentID); err != nil {
		return err
	}
	var current string
	var phaseStart sql.NullTime
	if err := tx.QueryRow(`SELECT current_phase, phase_started_at
FROM intent_phase_timing WHERE intent_id=$1 FOR UPDATE`, intentID).Scan(&current, &phaseStart); err != nil {
		return err
	}
	// Repeating the same phase is a no-op: the open interval keeps running.
	if current == next && next != "" {
		return tx.Commit()
	}
	var delta int64
	if current != "" && phaseStart.Valid {
		delta = now.Sub(phaseStart.Time).Milliseconds()
		if delta < 0 {
			delta = 0
		}
	}
	if next == IntentPhaseSettling && current == "" {
		return tx.Commit()
	}
	_, err = tx.Exec(`UPDATE intent_phase_timing SET
 queued_ms    = queued_ms    + CASE WHEN $2=$3 THEN $4 ELSE 0 END,
 paused_ms    = paused_ms    + CASE WHEN $2=$5 THEN $4 ELSE 0 END,
 retry_wait_ms= retry_wait_ms+ CASE WHEN $2=$6 THEN $4 ELSE 0 END,
 active_ms    = active_ms    + CASE WHEN $2=$7 THEN $4 ELSE 0 END,
 settling_ms  = settling_ms  + CASE WHEN $2=$8 THEN $4 ELSE 0 END,
 wall_started_at = COALESCE(wall_started_at, $9),
 wall_ended_at = CASE WHEN $10='' THEN $9 ELSE NULL END,
 current_phase = $10::text,
 phase_started_at = CASE WHEN $10='' THEN NULL ELSE $9 END,
 updated_at = now()
WHERE intent_id=$1`,
		intentID, current, IntentPhaseQueued, delta,
		IntentPhasePaused, IntentPhaseRetryWait, IntentPhaseActive, IntentPhaseSettling,
		now, next)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// MarkIntentSettling opens the settlement bucket once a worker run has returned
// and the engine is about to persist the terminal state. It is a no-op when the
// intent already terminated or never entered the timing table.
func (s *ExplorationStore) MarkIntentSettling(intentID int64) error {
	if intentID <= 0 {
		return nil
	}
	var current string
	err := s.db.QueryRow(`SELECT current_phase FROM intent_phase_timing WHERE intent_id=$1 AND exploration_id=$2`, intentID, s.expID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if current == "" || current == IntentPhaseSettling {
		return nil
	}
	return s.transitionIntentPhase(intentID, IntentPhaseSettling, time.Now())
}

// IntentTiming returns the persisted buckets plus the still-open interval, so a
// live running intent reports what it has spent so far without writing.
func (s *ExplorationStore) IntentTiming(intentID int64) (IntentPhaseTiming, error) {
	var t IntentPhaseTiming
	var current string
	var phaseStart, wallStart, wallEnd sql.NullTime
	err := s.db.QueryRow(`SELECT intent_id, queued_ms, paused_ms, retry_wait_ms, active_ms,
 settling_ms, current_phase, phase_started_at, wall_started_at, wall_ended_at
FROM intent_phase_timing WHERE intent_id=$1 AND exploration_id=$2`, intentID, s.expID).
		Scan(&t.IntentID, &t.QueuedMS, &t.PausedMS, &t.RetryWaitMS, &t.ActiveMS,
			&t.SettlingMS, &current, &phaseStart, &wallStart, &wallEnd)
	if errors.Is(err, sql.ErrNoRows) {
		return IntentPhaseTiming{IntentID: intentID}, nil
	}
	if err != nil {
		return IntentPhaseTiming{}, err
	}
	t.Segmentable = true
	t.CurrentPhase = current
	now := time.Now()
	if current != "" && phaseStart.Valid {
		delta := now.Sub(phaseStart.Time).Milliseconds()
		if delta < 0 {
			delta = 0
		}
		switch current {
		case IntentPhaseQueued:
			t.QueuedMS += delta
		case IntentPhasePaused:
			t.PausedMS += delta
		case IntentPhaseRetryWait:
			t.RetryWaitMS += delta
		case IntentPhaseActive:
			t.ActiveMS += delta
		case IntentPhaseSettling:
			t.SettlingMS += delta
		}
	}
	if wallStart.Valid {
		end := now
		if wallEnd.Valid {
			end = wallEnd.Time
		}
		t.WallMS = end.Sub(wallStart.Time).Milliseconds()
		if t.WallMS < 0 {
			t.WallMS = 0
		}
	}
	return t, nil
}
