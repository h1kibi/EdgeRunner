package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Coverage ledger statuses.
const (
	CoverageUntested       = "untested"
	CoverageTesting        = "testing"
	CoverageTestedNegative = "tested_negative"
	CoverageVerified       = "verified"
	CoverageRuledOut       = "ruled_out"
	CoverageNeedsHuman     = "needs_human"
)

const (
	coverageListDefault = 50
	coverageListMax     = 200
	coverageGapLimit    = 10
	coverageRecentLimit = 5
)

// CoverageEntry is one task-owned (surface, hypothesis) coverage record.
type CoverageEntry struct {
	ID                int64          `json:"id"`
	TaskID            int64          `json:"task_id"`
	Surface           string         `json:"surface"`
	Hypothesis        string         `json:"hypothesis"`
	Status            string         `json:"status"`
	ExpectedValue     int            `json:"expected_value"`
	Cost              int            `json:"cost"`
	Risk              int            `json:"risk"`
	EvidenceRefs      []string       `json:"evidence_refs"`
	DiscoveryArtifact map[string]any `json:"discovery_artifact"`
	Reason            string         `json:"reason"`
	LastAttemptAt     *time.Time     `json:"last_attempt_at,omitempty"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// CoverageEntryInput replaces the mutable fields of one coverage record.
type CoverageEntryInput struct {
	TaskID            int64
	Surface           string
	Hypothesis        string
	Status            string
	ExpectedValue     int
	Cost              int
	Risk              int
	EvidenceRefs      []string
	DiscoveryArtifact map[string]any
	Reason            string
	LastAttemptAt     *time.Time
}

// CoverageSummary is the planner-facing aggregate for one task.
type CoverageSummary struct {
	Counts map[string]int  `json:"counts"`
	Total  int             `json:"total"`
	Gaps   []CoverageEntry `json:"gaps"`
	Recent []CoverageEntry `json:"recent"`
}

// NormalizeCoverageStatus validates and canonicalizes one ledger status.
func NormalizeCoverageStatus(status string) (string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case CoverageUntested, CoverageTesting, CoverageTestedNegative,
		CoverageVerified, CoverageRuledOut, CoverageNeedsHuman:
		return status, nil
	default:
		return "", fmt.Errorf("coverage status %q is not supported", status)
	}
}

func normalizeCoverageEntry(in CoverageEntryInput) (CoverageEntryInput, error) {
	if in.TaskID <= 0 {
		return in, errors.New("coverage entry requires a task id")
	}
	in.Surface = strings.TrimSpace(in.Surface)
	if in.Surface == "" {
		return in, errors.New("coverage entry requires a surface")
	}
	in.Hypothesis = strings.TrimSpace(in.Hypothesis)
	status, err := NormalizeCoverageStatus(in.Status)
	if err != nil {
		return in, err
	}
	in.Status = status
	if in.ExpectedValue, err = normalizeLedgerScale("expected_value", in.ExpectedValue); err != nil {
		return in, err
	}
	if in.Cost, err = normalizeLedgerScale("cost", in.Cost); err != nil {
		return in, err
	}
	if in.Risk, err = normalizeLedgerScale("risk", in.Risk); err != nil {
		return in, err
	}
	in.EvidenceRefs = normalizeLedgerEvidenceRefs(in.EvidenceRefs)
	in.Reason = strings.TrimSpace(in.Reason)
	if err := validateCoverageEvidence(in.Status, in.EvidenceRefs, in.Reason); err != nil {
		return in, err
	}
	if in.DiscoveryArtifact == nil {
		in.DiscoveryArtifact = map[string]any{}
	}
	if in.LastAttemptAt == nil && status != CoverageUntested {
		now := time.Now().UTC()
		in.LastAttemptAt = &now
	}
	return in, nil
}

func normalizeLedgerScale(name string, value int) (int, error) {
	if value == 0 {
		return 3, nil
	}
	if value < 1 || value > 5 {
		return 0, fmt.Errorf("%s must be between 1 and 5", name)
	}
	return value, nil
}

const coverageCols = `id, task_id, surface, hypothesis, status, expected_value, cost, risk,
 evidence_refs, discovery_artifact, reason, last_attempt_at, updated_at`

// UpsertCoverageEntry creates or refreshes one (surface, hypothesis) record.
func (d *DB) UpsertCoverageEntry(in CoverageEntryInput) (CoverageEntry, error) {
	if d == nil {
		return CoverageEntry{}, errors.New("database unavailable")
	}
	in, err := normalizeCoverageEntry(in)
	if err != nil {
		return CoverageEntry{}, err
	}
	refs, err := json.Marshal(in.EvidenceRefs)
	if err != nil {
		return CoverageEntry{}, err
	}
	artifact, err := json.Marshal(in.DiscoveryArtifact)
	if err != nil {
		return CoverageEntry{}, err
	}
	row := d.QueryRow(`INSERT INTO coverage_ledger(
 task_id, surface, hypothesis, status, expected_value, cost, risk,
 evidence_refs, discovery_artifact, reason, last_attempt_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11)
ON CONFLICT (task_id, surface, hypothesis) DO UPDATE SET
 status=EXCLUDED.status,
 expected_value=EXCLUDED.expected_value,
 cost=EXCLUDED.cost,
 risk=EXCLUDED.risk,
 evidence_refs=EXCLUDED.evidence_refs,
 discovery_artifact=EXCLUDED.discovery_artifact,
 reason=EXCLUDED.reason,
 last_attempt_at=COALESCE(EXCLUDED.last_attempt_at, coverage_ledger.last_attempt_at),
 updated_at=now()
RETURNING `+coverageCols,
		in.TaskID, in.Surface, in.Hypothesis, in.Status, in.ExpectedValue,
		in.Cost, in.Risk, string(refs), string(artifact), in.Reason, in.LastAttemptAt)
	return scanCoverageEntry(row)
}

// ListCoverageEntries returns the task's most recently updated records.
func (d *DB) ListCoverageEntries(taskID int64, limit int) ([]CoverageEntry, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("coverage list requires a task id")
	}
	if limit <= 0 {
		limit = coverageListDefault
	}
	if limit > coverageListMax {
		limit = coverageListMax
	}
	rows, err := d.Query(`SELECT `+coverageCols+` FROM coverage_ledger
WHERE task_id=$1 ORDER BY updated_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CoverageEntry, 0, limit)
	for rows.Next() {
		entry, err := scanCoverageEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

// SummarizeCoverage returns status counts, the highest-value unresolved gaps,
// and the most recently updated records.
func (d *DB) SummarizeCoverage(taskID int64) (CoverageSummary, error) {
	summary := CoverageSummary{
		Counts: map[string]int{
			CoverageUntested: 0, CoverageTesting: 0, CoverageTestedNegative: 0,
			CoverageVerified: 0, CoverageRuledOut: 0, CoverageNeedsHuman: 0,
		},
		Gaps:   []CoverageEntry{},
		Recent: []CoverageEntry{},
	}
	if d == nil || taskID <= 0 {
		return summary, errors.New("coverage summary requires a task id")
	}
	rows, err := d.Query(`SELECT status, COUNT(*) FROM coverage_ledger
WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return summary, err
	}
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			rows.Close()
			return summary, err
		}
		summary.Counts[status] = count
		summary.Total += count
	}
	if err := rows.Close(); err != nil {
		return summary, err
	}
	gaps, err := d.queryCoverageEntries(taskID, `status IN ('untested','testing','needs_human')
ORDER BY expected_value DESC, cost ASC, updated_at DESC, id DESC LIMIT `+itoa(coverageGapLimit))
	if err != nil {
		return summary, err
	}
	summary.Gaps = gaps
	recent, err := d.queryCoverageEntries(taskID, `1=1
ORDER BY updated_at DESC, id DESC LIMIT `+itoa(coverageRecentLimit))
	if err != nil {
		return summary, err
	}
	summary.Recent = recent
	return summary, nil
}

func (d *DB) queryCoverageEntries(taskID int64, whereOrderLimit string) ([]CoverageEntry, error) {
	rows, err := d.Query(`SELECT `+coverageCols+` FROM coverage_ledger
WHERE task_id=$1 AND `+whereOrderLimit, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CoverageEntry, 0, 8)
	for rows.Next() {
		entry, err := scanCoverageEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

func scanCoverageEntry(sc interface{ Scan(...any) error }) (CoverageEntry, error) {
	var entry CoverageEntry
	var refs, artifact []byte
	var lastAttempt sql.NullTime
	if err := sc.Scan(&entry.ID, &entry.TaskID, &entry.Surface, &entry.Hypothesis,
		&entry.Status, &entry.ExpectedValue, &entry.Cost, &entry.Risk,
		&refs, &artifact, &entry.Reason, &lastAttempt, &entry.UpdatedAt); err != nil {
		return CoverageEntry{}, err
	}
	entry.EvidenceRefs = []string{}
	if len(refs) > 0 {
		if err := json.Unmarshal(refs, &entry.EvidenceRefs); err != nil {
			return CoverageEntry{}, fmt.Errorf("decode coverage %d evidence refs: %w", entry.ID, err)
		}
	}
	if entry.EvidenceRefs == nil {
		entry.EvidenceRefs = []string{}
	}
	entry.DiscoveryArtifact = map[string]any{}
	if len(artifact) > 0 {
		if err := json.Unmarshal(artifact, &entry.DiscoveryArtifact); err != nil {
			return CoverageEntry{}, fmt.Errorf("decode coverage %d discovery artifact: %w", entry.ID, err)
		}
	}
	if entry.DiscoveryArtifact == nil {
		entry.DiscoveryArtifact = map[string]any{}
	}
	if lastAttempt.Valid {
		value := lastAttempt.Time
		entry.LastAttemptAt = &value
	}
	return entry, nil
}
