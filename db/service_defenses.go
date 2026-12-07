package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const (
	ServiceWAFUnknown     = "unknown"
	ServiceWAFDetected    = "detected"
	ServiceWAFNotDetected = "not_detected"

	ServiceBlockClear       = "clear"
	ServiceBlockChallenge   = "challenge"
	ServiceBlockRateLimited = "rate_limited"
	ServiceBlockBlocked     = "blocked"

	ServiceConfidenceLow    = "low"
	ServiceConfidenceMedium = "medium"
	ServiceConfidenceHigh   = "high"
)

// ServiceDefense is one task's observed protection state for a stable target key.
type ServiceDefense struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	Target      string          `json:"target"`
	WAFState    string          `json:"waf_state"`
	BlockState  string          `json:"block_state"`
	Confidence  string          `json:"confidence"`
	EvidenceRef string          `json:"evidence_ref"`
	Details     json.RawMessage `json:"details"`
	FirstSeen   time.Time       `json:"first_seen"`
	LastSeen    time.Time       `json:"last_seen"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// ServiceDefenseUpdate is the full state written for one (task,target) row.
// Empty WAFState/BlockState/Confidence fall back to safe defaults on insert and
// keep the existing value on conflict, so a failed preflight cannot downgrade a
// previously detected WAF.
type ServiceDefenseUpdate struct {
	TaskID      int64
	Target      string
	WAFState    string
	BlockState  string
	Confidence  string
	EvidenceRef string
	Details     map[string]any
	LastSeen    time.Time
}

// GetServiceDefense returns nil,nil when the task has no record for target.
func (d *DB) GetServiceDefense(taskID int64, target string) (*ServiceDefense, error) {
	if d == nil || taskID <= 0 || target == "" {
		return nil, nil
	}
	row := d.QueryRow(`SELECT id,task_id,target,waf_state,block_state,confidence,evidence_ref,details,first_seen,last_seen,updated_at
FROM task_service_defenses WHERE task_id=$1 AND target=$2`, taskID, target)
	return scanServiceDefense(row)
}

// UpsertServiceDefense writes the current observation. It preserves first_seen,
// never downgrades a detected WAF back to unknown, merges detail keys, and keeps
// the previous evidence reference when the incoming one is empty.
func (d *DB) UpsertServiceDefense(update ServiceDefenseUpdate) (*ServiceDefense, error) {
	if d == nil {
		return nil, errors.New("database unavailable")
	}
	if update.TaskID <= 0 || update.Target == "" {
		return nil, errors.New("task and target are required")
	}
	waf := update.WAFState
	if waf == "" {
		waf = ServiceWAFUnknown
	}
	block := update.BlockState
	if block == "" {
		block = ServiceBlockClear
	}
	confidence := update.Confidence
	if confidence == "" {
		confidence = ServiceConfidenceLow
	}
	lastSeen := update.LastSeen
	if lastSeen.IsZero() {
		lastSeen = time.Now().UTC()
	}
	details := update.Details
	if details == nil {
		details = map[string]any{}
	}
	rawDetails, err := json.Marshal(details)
	if err != nil {
		return nil, err
	}
	row := d.QueryRow(`INSERT INTO task_service_defenses (task_id,target,waf_state,block_state,confidence,evidence_ref,details,first_seen,last_seen,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$8,now())
ON CONFLICT (task_id,target) DO UPDATE SET
  waf_state = CASE
                WHEN EXCLUDED.waf_state='unknown' AND task_service_defenses.waf_state<>'unknown'
                THEN task_service_defenses.waf_state
                ELSE EXCLUDED.waf_state
              END,
  block_state = EXCLUDED.block_state,
  confidence = EXCLUDED.confidence,
  evidence_ref = CASE WHEN EXCLUDED.evidence_ref='' THEN task_service_defenses.evidence_ref ELSE EXCLUDED.evidence_ref END,
  details = task_service_defenses.details || EXCLUDED.details,
  last_seen = EXCLUDED.last_seen,
  updated_at = now()
RETURNING id,task_id,target,waf_state,block_state,confidence,evidence_ref,details,first_seen,last_seen,updated_at`,
		update.TaskID, update.Target, waf, block, confidence, update.EvidenceRef, string(rawDetails), lastSeen)
	return scanServiceDefense(row)
}

// ListServiceDefenses returns the task's most recently observed protections.
func (d *DB) ListServiceDefenses(taskID int64) ([]ServiceDefense, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT id,task_id,target,waf_state,block_state,confidence,evidence_ref,details,first_seen,last_seen,updated_at
FROM task_service_defenses WHERE task_id=$1 ORDER BY last_seen DESC,id DESC LIMIT 100`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ServiceDefense, 0, 8)
	for rows.Next() {
		item, err := scanServiceDefense(rows)
		if err != nil {
			return nil, err
		}
		if item != nil {
			out = append(out, *item)
		}
	}
	return out, rows.Err()
}

func scanServiceDefense(row interface{ Scan(...any) error }) (*ServiceDefense, error) {
	var item ServiceDefense
	var details []byte
	if err := row.Scan(&item.ID, &item.TaskID, &item.Target, &item.WAFState, &item.BlockState,
		&item.Confidence, &item.EvidenceRef, &details, &item.FirstSeen, &item.LastSeen, &item.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if len(details) == 0 {
		details = []byte("{}")
	}
	item.Details = json.RawMessage(details)
	return &item, nil
}
