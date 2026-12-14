package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Capability ledger statuses.
const (
	CapabilityHeld     = "held"
	CapabilityRequired = "required"
	CapabilityClosed   = "closed"
)

// Capability invalidation reasons. A closed capability records why it stopped
// being usable so readiness does not have to parse the free-text Reason. "none"
// is the canonical value for rows that were never invalidated and for legacy
// rows or archives written before this column existed.
const (
	CapabilityInvalidationNone              = "none"
	CapabilityInvalidationCredentialRevoked = "credential_revoked"
	CapabilityInvalidationEntryRemoved      = "entry_removed"
	CapabilityInvalidationIdleReclaim       = "idle_reclaim"
	CapabilityInvalidationInstanceChanged   = "instance_changed"
	CapabilityInvalidationVerifiedAbsent    = "verified_absent"
)

const (
	capabilityListDefault = 50
	capabilityListMax     = 200
	capabilityHeldLimit   = 10
	// capabilityRequiredPreview bounds the planner's "what is still needed"
	// preview. The full required list stays behind capability_path.
	capabilityRequiredPreview = 5
)

// Capability entry execution channels. A record must name the transport that
// actually carried the action; an unrecorded channel stays "unknown" instead of
// being inferred from the subject address.
const (
	CapabilityChannelUnknown = "unknown"
	CapabilityChannelDirect  = "direct"
	CapabilityChannelPrefix  = "pivot:"
)

// CapabilityEntry is one task-owned capability record.
type CapabilityEntry struct {
	ID           int64    `json:"id"`
	TaskID       int64    `json:"task_id"`
	Capability   string   `json:"capability"`
	Subject      string   `json:"subject"`
	Privilege    string   `json:"privilege"`
	TrustZone    string   `json:"trust_zone"`
	Status       string   `json:"status"`
	EvidenceRefs []string `json:"evidence_refs"`
	Reason       string   `json:"reason"`
	// InvalidationReason is the controlled cause for a closed capability;
	// Reason remains the free-text explanation. Readiness is derived from this
	// enum, never from the explanation text.
	InvalidationReason string     `json:"invalidation_reason"`
	Channel            string     `json:"channel"`
	Instance           string     `json:"instance,omitempty"`
	Preconditions      []string   `json:"preconditions"`
	LastVerifiedAt     *time.Time `json:"last_verified_at,omitempty"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// CapabilityEntryInput replaces the mutable fields of one capability record.
type CapabilityEntryInput struct {
	TaskID             int64
	Capability         string
	Subject            string
	Privilege          string
	TrustZone          string
	Status             string
	EvidenceRefs       []string
	Reason             string
	InvalidationReason string
	Channel            string
	Instance           string
	Preconditions      []string
	LastVerifiedAt     *time.Time
}

// NormalizeCapabilityChannel validates the execution channel provenance.
func NormalizeCapabilityChannel(channel string) (string, error) {
	channel = strings.ToLower(strings.TrimSpace(channel))
	switch {
	case channel == "", channel == CapabilityChannelUnknown:
		return CapabilityChannelUnknown, nil
	case channel == CapabilityChannelDirect:
		return CapabilityChannelDirect, nil
	case strings.HasPrefix(channel, CapabilityChannelPrefix):
		name := strings.TrimSpace(strings.TrimPrefix(channel, CapabilityChannelPrefix))
		if name == "" {
			return "", errors.New("capability channel pivot: requires a pivot name")
		}
		return CapabilityChannelPrefix + name, nil
	default:
		return "", fmt.Errorf("capability channel %q is not supported; use direct, pivot:<name> or unknown", channel)
	}
}

func normalizeCapabilityPreconditions(refs []string) []string {
	out := make([]string, 0, len(refs))
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		out = append(out, ref)
	}
	return out
}

// CapabilitySummary is the planner-facing aggregate for one task.
type CapabilitySummary struct {
	Counts map[string]int    `json:"counts"`
	Total  int               `json:"total"`
	Held   []CapabilityEntry `json:"held"`
	// Required previews the unresolved access conditions so the planner can see
	// what a failed credential or closed channel still blocks without issuing a
	// separate query. Readiness is resolved by capability_path, not here.
	Required []CapabilityEntry `json:"required"`
}

// NormalizeCapabilityStatus validates and canonicalizes one capability status.
func NormalizeCapabilityStatus(status string) (string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case CapabilityHeld, CapabilityRequired, CapabilityClosed:
		return status, nil
	default:
		return "", fmt.Errorf("capability status %q is not supported", status)
	}
}

// NormalizeCapabilityInvalidationReason validates and canonicalizes one
// invalidation reason. An empty value means the legacy/default "none".
func NormalizeCapabilityInvalidationReason(reason string) (string, error) {
	reason = strings.ToLower(strings.TrimSpace(reason))
	switch reason {
	case "", CapabilityInvalidationNone:
		return CapabilityInvalidationNone, nil
	case CapabilityInvalidationCredentialRevoked,
		CapabilityInvalidationEntryRemoved,
		CapabilityInvalidationIdleReclaim,
		CapabilityInvalidationInstanceChanged,
		CapabilityInvalidationVerifiedAbsent:
		return reason, nil
	default:
		return "", fmt.Errorf("capability invalidation reason %q is not supported; use none, credential_revoked, entry_removed, idle_reclaim, instance_changed or verified_absent", reason)
	}
}

// NormalizeCapabilityPrivilege validates and canonicalizes one privilege label.
func NormalizeCapabilityPrivilege(privilege string) (string, error) {
	privilege = strings.ToLower(strings.TrimSpace(privilege))
	if privilege == "" {
		return "user", nil
	}
	switch privilege {
	case "user", "root", "system", "container", "admin", "unknown":
		return privilege, nil
	default:
		return "", fmt.Errorf("capability privilege %q is not supported", privilege)
	}
}

func normalizeCapabilityEntry(in CapabilityEntryInput) (CapabilityEntryInput, error) {
	if in.TaskID <= 0 {
		return in, errors.New("capability entry requires a task id")
	}
	in.Capability = strings.TrimSpace(in.Capability)
	in.Subject = strings.TrimSpace(in.Subject)
	if in.Capability == "" || in.Subject == "" {
		return in, errors.New("capability entry requires capability and subject")
	}
	status, err := NormalizeCapabilityStatus(in.Status)
	if err != nil {
		return in, err
	}
	in.Status = status
	privilege, err := NormalizeCapabilityPrivilege(in.Privilege)
	if err != nil {
		return in, err
	}
	in.Privilege = privilege
	in.TrustZone = strings.TrimSpace(in.TrustZone)
	in.EvidenceRefs = normalizeLedgerEvidenceRefs(in.EvidenceRefs)
	in.Reason = strings.TrimSpace(in.Reason)
	invalidationReason, err := NormalizeCapabilityInvalidationReason(in.InvalidationReason)
	if err != nil {
		return in, err
	}
	in.InvalidationReason = invalidationReason
	channel, err := NormalizeCapabilityChannel(in.Channel)
	if err != nil {
		return in, err
	}
	in.Channel = channel
	in.Instance = strings.TrimSpace(in.Instance)
	in.Preconditions = normalizeCapabilityPreconditions(in.Preconditions)
	if err := validateCapabilityEvidence(in.Status, in.EvidenceRefs, in.Reason); err != nil {
		return in, err
	}
	if in.Status == CapabilityHeld && in.LastVerifiedAt == nil {
		now := time.Now().UTC()
		in.LastVerifiedAt = &now
	}
	return in, nil
}

const capabilityCols = `id, task_id, capability, subject, privilege, trust_zone, status,
 evidence_refs, reason, invalidation_reason, channel, instance, preconditions, last_verified_at, updated_at`

// UpsertCapabilityEntry creates or refreshes one capability record. The unique
// key includes the execution channel and entry instance: the same capability
// reached through another transport or a rebuilt entry is a separate access
// path, so its row is kept instead of overwriting the previous provenance.
func (d *DB) UpsertCapabilityEntry(in CapabilityEntryInput) (CapabilityEntry, error) {
	if d == nil {
		return CapabilityEntry{}, errors.New("database unavailable")
	}
	return upsertCapabilityEntry(d, in)
}

func upsertCapabilityEntry(x sqlExecutor, in CapabilityEntryInput) (CapabilityEntry, error) {
	in, err := normalizeCapabilityEntry(in)
	if err != nil {
		return CapabilityEntry{}, err
	}
	refs, err := json.Marshal(in.EvidenceRefs)
	if err != nil {
		return CapabilityEntry{}, err
	}
	preconditions, err := json.Marshal(in.Preconditions)
	if err != nil {
		return CapabilityEntry{}, err
	}
	row := x.QueryRow(`INSERT INTO capability_ledger(
 task_id, capability, subject, privilege, trust_zone, status, evidence_refs, reason,
 invalidation_reason, channel, instance, preconditions, last_verified_at)
VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12::jsonb,$13)
ON CONFLICT (task_id, capability, subject, trust_zone, channel, instance) DO UPDATE SET
 privilege=EXCLUDED.privilege,
 status=EXCLUDED.status,
 evidence_refs=EXCLUDED.evidence_refs,
 reason=EXCLUDED.reason,
 invalidation_reason=EXCLUDED.invalidation_reason,
 channel=EXCLUDED.channel,
 instance=EXCLUDED.instance,
 preconditions=EXCLUDED.preconditions,
 last_verified_at=CASE
   WHEN EXCLUDED.status='held' THEN COALESCE(EXCLUDED.last_verified_at, now())
   ELSE COALESCE(EXCLUDED.last_verified_at, capability_ledger.last_verified_at)
 END,
 updated_at=now()
RETURNING `+capabilityCols,
		in.TaskID, in.Capability, in.Subject, in.Privilege, in.TrustZone, in.Status,
		string(refs), in.Reason, in.InvalidationReason, in.Channel, in.Instance, string(preconditions), in.LastVerifiedAt)
	return scanCapabilityEntry(row)
}

// GetCapabilityEntry returns the row matching the ledger's unique scope:
// capability, subject, trust zone, execution channel and entry instance. It is
// the deterministic lookup used before an execution result refreshes an
// existing held capability; callers that only need a recent window use
// ListCapabilityEntries.
func (d *DB) GetCapabilityEntry(taskID int64, capability, subject, trustZone, channel, instance string) (*CapabilityEntry, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("capability lookup requires a task id")
	}
	channel, err := NormalizeCapabilityChannel(channel)
	if err != nil {
		return nil, err
	}
	row := d.QueryRow(`SELECT `+capabilityCols+` FROM capability_ledger
WHERE task_id=$1 AND capability=$2 AND subject=$3 AND trust_zone=$4 AND channel=$5 AND instance=$6`,
		taskID, strings.TrimSpace(capability), strings.TrimSpace(subject),
		strings.TrimSpace(trustZone), channel, strings.TrimSpace(instance))
	entry, err := scanCapabilityEntry(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &entry, nil
}

// ListCapabilityEntries returns the task's most recently updated records.
func (d *DB) ListCapabilityEntries(taskID int64, limit int) ([]CapabilityEntry, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("capability list requires a task id")
	}
	if limit <= 0 {
		limit = capabilityListDefault
	}
	if limit > capabilityListMax {
		limit = capabilityListMax
	}
	rows, err := d.Query(`SELECT `+capabilityCols+` FROM capability_ledger
WHERE task_id=$1 ORDER BY updated_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CapabilityEntry, 0, limit)
	for rows.Next() {
		entry, err := scanCapabilityEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

// SummarizeCapabilities returns held/required/closed counts, the held list and a
// bounded preview of required conditions for the planner projection.
func (d *DB) SummarizeCapabilities(taskID int64) (CapabilitySummary, error) {
	summary := CapabilitySummary{
		Counts:   map[string]int{CapabilityHeld: 0, CapabilityRequired: 0, CapabilityClosed: 0},
		Held:     []CapabilityEntry{},
		Required: []CapabilityEntry{},
	}
	if d == nil || taskID <= 0 {
		return summary, errors.New("capability summary requires a task id")
	}
	rows, err := d.Query(`SELECT status, COUNT(*) FROM capability_ledger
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
	held, err := d.queryCapabilityEntries(taskID, `status='held'
ORDER BY last_verified_at DESC NULLS LAST, updated_at DESC, id DESC LIMIT `+itoa(capabilityHeldLimit))
	if err != nil {
		return summary, err
	}
	summary.Held = held
	required, err := d.queryCapabilityEntries(taskID, `status='required'
ORDER BY updated_at DESC, id DESC LIMIT `+itoa(capabilityRequiredPreview))
	if err != nil {
		return summary, err
	}
	summary.Required = required
	return summary, nil
}

func (d *DB) queryCapabilityEntries(taskID int64, whereOrderLimit string) ([]CapabilityEntry, error) {
	rows, err := d.Query(`SELECT `+capabilityCols+` FROM capability_ledger
WHERE task_id=$1 AND `+whereOrderLimit, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CapabilityEntry, 0, 8)
	for rows.Next() {
		entry, err := scanCapabilityEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

func scanCapabilityEntry(sc interface{ Scan(...any) error }) (CapabilityEntry, error) {
	var entry CapabilityEntry
	var refs, preconditions []byte
	var invalidationReason sql.NullString
	var lastVerified sql.NullTime
	if err := sc.Scan(&entry.ID, &entry.TaskID, &entry.Capability, &entry.Subject,
		&entry.Privilege, &entry.TrustZone, &entry.Status, &refs, &entry.Reason,
		&invalidationReason, &entry.Channel, &entry.Instance, &preconditions,
		&lastVerified, &entry.UpdatedAt); err != nil {
		return CapabilityEntry{}, err
	}
	entry.InvalidationReason = CapabilityInvalidationNone
	if invalidationReason.Valid && strings.TrimSpace(invalidationReason.String) != "" {
		entry.InvalidationReason = strings.ToLower(strings.TrimSpace(invalidationReason.String))
	}
	entry.EvidenceRefs = []string{}
	if len(refs) > 0 {
		if err := json.Unmarshal(refs, &entry.EvidenceRefs); err != nil {
			return CapabilityEntry{}, fmt.Errorf("decode capability %d evidence refs: %w", entry.ID, err)
		}
	}
	if entry.EvidenceRefs == nil {
		entry.EvidenceRefs = []string{}
	}
	entry.Preconditions = []string{}
	if len(preconditions) > 0 {
		if err := json.Unmarshal(preconditions, &entry.Preconditions); err != nil {
			return CapabilityEntry{}, fmt.Errorf("decode capability %d preconditions: %w", entry.ID, err)
		}
	}
	if entry.Preconditions == nil {
		entry.Preconditions = []string{}
	}
	if strings.TrimSpace(entry.Channel) == "" {
		entry.Channel = CapabilityChannelUnknown
	}
	if lastVerified.Valid {
		value := lastVerified.Time
		entry.LastVerifiedAt = &value
	}
	return entry, nil
}
