package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Task channel kinds and lifecycle states.
var (
	channelKinds = map[string]bool{
		"bridge_file": true, "pivot": true, "listener": true, "process": true, "account": true,
	}
	channelStates = map[string]bool{
		"pending": true, "active": true, "verified": true, "capability_unverified": true,
		"degraded": true, "expired": true, "closed": true, "cleanup_required": true,
		"cleaned": true,
	}
)

// TaskChannel is one bridge file, pivot, listener, process, or account owned by a
// task. It intentionally has no token/secret field.
type TaskChannel struct {
	ID              int64      `json:"id"`
	TaskID          int64      `json:"task_id"`
	Kind            string     `json:"kind"`
	Name            string     `json:"name"`
	State           string     `json:"state"`
	Location        string     `json:"location"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	LastVerifiedAt  *time.Time `json:"last_verified_at,omitempty"`
	Capabilities    []string   `json:"capabilities"`
	CleanupRequired bool       `json:"cleanup_required"`
	CleanupNote     string     `json:"cleanup_note"`
	// Owner is who is responsible for confirming the target-side resource is
	// gone. CleanupBlockedReason carries why it cannot be cleaned yet. Both are
	// operator text, never a secret.
	Owner                string    `json:"owner,omitempty"`
	CleanupBlockedReason string    `json:"cleanup_blocked_reason,omitempty"`
	CredentialID         *int64    `json:"credential_id,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

const taskChannelCols = `id, task_id, kind, name, state, location, expires_at,
 last_verified_at, capabilities, cleanup_required, cleanup_note, credential_id,
 owner, cleanup_blocked_reason, created_at, updated_at`

func normalizeTaskChannel(in TaskChannel) (TaskChannel, error) {
	if in.TaskID <= 0 {
		return in, errors.New("task channel requires a task id")
	}
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	if !channelKinds[in.Kind] {
		return in, fmt.Errorf("task channel kind %q is not supported", in.Kind)
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return in, errors.New("task channel requires a name")
	}
	in.State = strings.ToLower(strings.TrimSpace(in.State))
	if in.State == "" {
		in.State = "pending"
	}
	if !channelStates[in.State] {
		return in, fmt.Errorf("task channel state %q is not supported", in.State)
	}
	in.Location = strings.TrimSpace(in.Location)
	in.CleanupNote = strings.TrimSpace(in.CleanupNote)
	in.Owner = strings.TrimSpace(in.Owner)
	in.CleanupBlockedReason = strings.TrimSpace(in.CleanupBlockedReason)
	if len([]rune(in.Owner)) > 200 {
		return in, errors.New("清理责任人超过 200 个字符")
	}
	if len([]rune(in.CleanupBlockedReason)) > 1000 {
		return in, errors.New("无法清理原因超过 1000 个字符")
	}
	if in.State == "cleaned" {
		in.CleanupBlockedReason = ""
	}
	if in.Capabilities == nil {
		in.Capabilities = []string{}
	}
	for i, capability := range in.Capabilities {
		in.Capabilities[i] = strings.TrimSpace(capability)
	}
	return in, nil
}

// channelQueryer is the subset of *sql.DB and *sql.Tx the channel writes need.
// It lets an operator edit and its audit record commit in one transaction.
type channelQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

func channelCapabilitiesJSON(in TaskChannel) (string, error) {
	capabilities, err := json.Marshal(in.Capabilities)
	if err != nil {
		return "", err
	}
	return string(capabilities), nil
}

// ErrTaskChannelExists rejects a manual registration that would overwrite an
// existing row. The cleanup inventory is append-only from the operator's side;
// later changes go through the explicit state transition and audit trail.
// schema.sql enforces the same identity with a unique lower(name) index so
// concurrent registrations cannot both pass the application-level pre-check.
var ErrTaskChannelExists = errors.New("同名清理资源已存在")

func taskChannelUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func insertTaskChannel(q channelQueryer, in TaskChannel) (TaskChannel, error) {
	capabilities, err := channelCapabilitiesJSON(in)
	if err != nil {
		return TaskChannel{}, err
	}
	row := q.QueryRow(`INSERT INTO task_channels(
 task_id, kind, name, state, location, expires_at, last_verified_at,
 capabilities, cleanup_required, cleanup_note, credential_id, owner, cleanup_blocked_reason)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13)
ON CONFLICT (task_id, kind, lower(name)) DO NOTHING
RETURNING `+taskChannelCols,
		in.TaskID, in.Kind, in.Name, in.State, in.Location, in.ExpiresAt,
		in.LastVerifiedAt, capabilities, in.CleanupRequired, in.CleanupNote,
		in.CredentialID, in.Owner, in.CleanupBlockedReason)
	channel, err := scanTaskChannel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskChannel{}, fmt.Errorf("%w：%s/%s", ErrTaskChannelExists, in.Kind, in.Name)
	}
	if taskChannelUniqueViolation(err) {
		return TaskChannel{}, fmt.Errorf("%w：%s/%s", ErrTaskChannelExists, in.Kind, in.Name)
	}
	if err != nil {
		return TaskChannel{}, err
	}
	return channel, nil
}

func upsertTaskChannel(q channelQueryer, in TaskChannel) (TaskChannel, error) {
	capabilities, err := channelCapabilitiesJSON(in)
	if err != nil {
		return TaskChannel{}, err
	}
	row := q.QueryRow(`INSERT INTO task_channels(
 task_id, kind, name, state, location, expires_at, last_verified_at,
 capabilities, cleanup_required, cleanup_note, credential_id, owner, cleanup_blocked_reason)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13)
ON CONFLICT (task_id, kind, lower(name)) DO UPDATE SET
 state=EXCLUDED.state,
 location=EXCLUDED.location,
 expires_at=EXCLUDED.expires_at,
 last_verified_at=COALESCE(EXCLUDED.last_verified_at, task_channels.last_verified_at),
 capabilities=EXCLUDED.capabilities,
 cleanup_required=EXCLUDED.cleanup_required,
 cleanup_note=EXCLUDED.cleanup_note,
 credential_id=EXCLUDED.credential_id,
 owner=CASE WHEN EXCLUDED.owner <> '' THEN EXCLUDED.owner ELSE task_channels.owner END,
 cleanup_blocked_reason=CASE
   WHEN EXCLUDED.state='cleaned' THEN ''
   WHEN EXCLUDED.cleanup_blocked_reason <> '' THEN EXCLUDED.cleanup_blocked_reason
   ELSE task_channels.cleanup_blocked_reason END,
 updated_at=now()
RETURNING `+taskChannelCols,
		in.TaskID, in.Kind, in.Name, in.State, in.Location, in.ExpiresAt,
		in.LastVerifiedAt, string(capabilities), in.CleanupRequired, in.CleanupNote,
		in.CredentialID, in.Owner, in.CleanupBlockedReason)
	return scanTaskChannel(row)
}

// UpsertTaskChannel creates or refreshes the row for (task_id, kind, name).
// Name identity is case-insensitive, matching the database unique index.
func (d *DB) UpsertTaskChannel(in TaskChannel) (TaskChannel, error) {
	if d == nil {
		return TaskChannel{}, errors.New("database unavailable")
	}
	in, err := normalizeTaskChannel(in)
	if err != nil {
		return TaskChannel{}, err
	}
	return upsertTaskChannel(d.DB, in)
}

// UpsertTaskChannelWithAudit stores a manually registered cleanup resource and
// records who changed it and why. Tool-driven upserts stay on the lightweight
// path; this method is for operator edits of the cleanup inventory.
func (d *DB) UpsertTaskChannelWithAudit(in TaskChannel, operator, reason string) (TaskChannel, TaskPolicyChange, error) {
	if d == nil {
		return TaskChannel{}, TaskPolicyChange{}, errors.New("database unavailable")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return TaskChannel{}, TaskPolicyChange{}, errors.New("变更清理台账必须填写原因")
	}
	in, err := normalizeTaskChannel(in)
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	tx, err := d.DB.Begin()
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	// A manual registration is append-only. Reusing an identity would either
	// replace a live resource or clear its pending-cleanup confirmation, so the
	// row must not exist even with different name casing.
	existing, err := scanTaskChannel(tx.QueryRow(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 AND kind=$2 AND lower(name)=lower($3) FOR UPDATE`, in.TaskID, in.Kind, in.Name))
	if err == nil {
		return TaskChannel{}, TaskPolicyChange{}, fmt.Errorf("%w：%s/%s（状态 %s，待清理 %t）",
			ErrTaskChannelExists, existing.Kind, existing.Name, existing.State, existing.CleanupRequired)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	after, err := insertTaskChannel(tx, in)
	if errors.Is(err, ErrTaskChannelExists) {
		// A concurrent registration won the unique index race. Re-read it so both
		// the pre-check and the losing writer report the same useful details.
		if existing, lookupErr := scanTaskChannel(tx.QueryRow(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 AND kind=$2 AND lower(name)=lower($3)`, in.TaskID, in.Kind, in.Name)); lookupErr == nil {
			return TaskChannel{}, TaskPolicyChange{}, fmt.Errorf("%w：%s/%s（状态 %s，待清理 %t）",
				ErrTaskChannelExists, existing.Kind, existing.Name, existing.State, existing.CleanupRequired)
		}
	}
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	change, err := recordTaskPolicyChange(tx, in.TaskID, "channel_inventory", operator, reason,
		[]string{}, []string{channelAuditLine(after)})
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	return after, change, nil
}

func updateTaskChannelState(q channelQueryer, taskID int64, kind, name, state, note, owner, blockedReason string) (TaskChannel, bool, error) {
	row := q.QueryRow(`UPDATE task_channels SET
 state=$4,
 cleanup_note=CASE WHEN $5 <> '' THEN $5 ELSE cleanup_note END,
 owner=CASE WHEN $6 <> '' THEN $6 ELSE owner END,
 cleanup_blocked_reason=CASE
   WHEN $4='cleaned' THEN ''
   WHEN $7 <> '' THEN $7
   ELSE cleanup_blocked_reason
 END,
 cleanup_required=CASE
   WHEN $4='cleaned' THEN false
   WHEN $4 IN ('active','verified','capability_unverified','degraded','cleanup_required') THEN true
   ELSE cleanup_required
 END,
 updated_at=now()
WHERE task_id=$1 AND kind=$2 AND name=$3
RETURNING `+taskChannelCols, taskID, kind, name, state, strings.TrimSpace(note),
		strings.TrimSpace(owner), strings.TrimSpace(blockedReason))
	channel, err := scanTaskChannel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskChannel{}, false, nil
	}
	if err != nil {
		return TaskChannel{}, false, err
	}
	return channel, true, nil
}

// SetTaskChannelState updates one channel's state by its unique identity.
// Cleaned is the only state that clears cleanup_required; closed/expired rows
// still need target-side confirmation, and re-enabling a cleaned resource puts
// it back in the cleanup queue.
func (d *DB) SetTaskChannelState(taskID int64, kind, name, state, note string) (bool, error) {
	if d == nil || taskID <= 0 {
		return false, errors.New("task channel state requires a task id")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	name = strings.TrimSpace(name)
	state = strings.ToLower(strings.TrimSpace(state))
	if !channelKinds[kind] || name == "" || !channelStates[state] {
		return false, errors.New("task channel state requires a valid kind, name and state")
	}
	_, ok, err := updateTaskChannelState(d.DB, taskID, kind, name, state, note, "", "")
	return ok, err
}

// SetTaskChannelStateWithAudit is the operator-facing variant: the state change
// and its before/after snapshot commit together. A failed audit write leaves the
// channel untouched.
func (d *DB) SetTaskChannelStateWithAudit(taskID int64, kind, name, state, note, operator, reason string) (TaskChannel, TaskPolicyChange, error) {
	return d.SetTaskChannelCleanupWithAudit(taskID, kind, name, state, note, "", "", operator, reason)
}

// SetTaskChannelCleanupWithAudit is the full operator confirmation: state,
// cleanup owner and an optional blocked reason commit with the audit record.
func (d *DB) SetTaskChannelCleanupWithAudit(taskID int64, kind, name, state, note, owner, blockedReason, operator, reason string) (TaskChannel, TaskPolicyChange, error) {
	if d == nil || taskID <= 0 {
		return TaskChannel{}, TaskPolicyChange{}, errors.New("task channel state requires a task id")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	name = strings.TrimSpace(name)
	state = strings.ToLower(strings.TrimSpace(state))
	if !channelKinds[kind] || name == "" || !channelStates[state] {
		return TaskChannel{}, TaskPolicyChange{}, errors.New("task channel state requires a valid kind, name and state")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return TaskChannel{}, TaskPolicyChange{}, errors.New("变更清理台账必须填写原因")
	}
	tx, err := d.DB.Begin()
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	before, err := scanTaskChannel(tx.QueryRow(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 AND kind=$2 AND name=$3 FOR UPDATE`, taskID, kind, name))
	if errors.Is(err, sql.ErrNoRows) {
		return TaskChannel{}, TaskPolicyChange{}, sql.ErrNoRows
	}
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	after, ok, err := updateTaskChannelState(tx, taskID, kind, name, state, note, owner, blockedReason)
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	if !ok {
		return TaskChannel{}, TaskPolicyChange{}, sql.ErrNoRows
	}
	change, err := recordTaskPolicyChange(tx, taskID, "channel_cleanup", operator, reason,
		[]string{channelAuditLine(before)}, []string{channelAuditLine(after)})
	if err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskChannel{}, TaskPolicyChange{}, err
	}
	return after, change, nil
}

// channelAuditLine is the bounded summary stored in an audit record. It keeps
// the identity and state needed to correlate a change, but not the free-form
// location or cleanup note: those already live in the inventory row, and
// duplicating target-side paths and operator notes in a second log widens the
// exposure without adding audit value.
func channelAuditLine(channel TaskChannel) string {
	return fmt.Sprintf("%s/%s state=%s cleanup_required=%t owner_set=%t blocked=%t",
		channel.Kind, channel.Name, channel.State, channel.CleanupRequired,
		channel.Owner != "", channel.CleanupBlockedReason != "")
}

// MarkOpenTaskChannelsCleanupRequired moves every live channel into the cleanup
// queue. A local pivot/listener can be closed by the platform, but a target-side
// bridge, account, or process cannot be confirmed gone without a follow-up, so
// the row stays visible with cleanup_required=true.
func (d *DB) MarkOpenTaskChannelsCleanupRequired(taskID int64, note string) ([]TaskChannel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("task channel cleanup requires a task id")
	}
	rows, err := d.Query(`UPDATE task_channels SET
 state='cleanup_required',
 cleanup_required=true,
 cleanup_note=CASE WHEN $2 <> '' THEN $2 ELSE cleanup_note END,
 updated_at=now()
WHERE task_id=$1 AND state NOT IN ('closed','expired','cleaned','cleanup_required')
RETURNING `+taskChannelCols, taskID, strings.TrimSpace(note))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskChannel, 0, 8)
	for rows.Next() {
		channel, err := scanTaskChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, channel)
	}
	return out, rows.Err()
}

// ListTaskChannelsByNames returns the named channels of one kind. Callers that
// resolve a specific reference must use this instead of the newest-N window:
// a long task can hold more channels than the window and an old live channel
// would otherwise be reported as absent.
func (d *DB) ListTaskChannelsByNames(taskID int64, kind string, names []string) ([]TaskChannel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("task channel list requires a task id")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !channelKinds[kind] {
		return nil, fmt.Errorf("task channel kind %q is not supported", kind)
	}
	wanted := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		wanted = append(wanted, name)
	}
	if len(wanted) == 0 {
		return []TaskChannel{}, nil
	}
	rows, err := d.Query(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 AND kind=$2 AND lower(name) = ANY($3) ORDER BY id`, taskID, kind, wanted)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskChannel, 0, len(wanted))
	for rows.Next() {
		channel, err := scanTaskChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, channel)
	}
	return out, rows.Err()
}

// ListTaskChannels returns the task's channels, newest update first.
func (d *DB) ListTaskChannels(taskID int64, limit int) ([]TaskChannel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("task channel list requires a task id")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 ORDER BY updated_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskChannel, 0, limit)
	for rows.Next() {
		channel, err := scanTaskChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, channel)
	}
	return out, rows.Err()
}

func scanTaskChannel(sc interface{ Scan(...any) error }) (TaskChannel, error) {
	var channel TaskChannel
	var capabilities []byte
	var expires, verified sql.NullTime
	var credential sql.NullInt64
	if err := sc.Scan(&channel.ID, &channel.TaskID, &channel.Kind, &channel.Name,
		&channel.State, &channel.Location, &expires, &verified, &capabilities,
		&channel.CleanupRequired, &channel.CleanupNote, &credential,
		&channel.Owner, &channel.CleanupBlockedReason,
		&channel.CreatedAt, &channel.UpdatedAt); err != nil {
		return TaskChannel{}, err
	}
	channel.Capabilities = []string{}
	if len(capabilities) > 0 {
		if err := json.Unmarshal(capabilities, &channel.Capabilities); err != nil {
			return TaskChannel{}, fmt.Errorf("decode task channel %d capabilities: %w", channel.ID, err)
		}
	}
	if channel.Capabilities == nil {
		channel.Capabilities = []string{}
	}
	if expires.Valid {
		value := expires.Time
		channel.ExpiresAt = &value
	}
	if verified.Valid {
		value := verified.Time
		channel.LastVerifiedAt = &value
	}
	if credential.Valid {
		value := credential.Int64
		channel.CredentialID = &value
	}
	return channel, nil
}

// ListCleanupChannels returns the cleanup-required rows in the order the
// planner should surface them: bridge files, pivots, listeners, then the rest.
func (d *DB) ListCleanupChannels(taskID int64, limit int) ([]TaskChannel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("task channel cleanup list requires a task id")
	}
	if limit <= 0 {
		limit = 6
	}
	if limit > 50 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 AND cleanup_required AND state <> 'cleaned'
ORDER BY CASE kind WHEN 'bridge_file' THEN 0 WHEN 'pivot' THEN 1 WHEN 'listener' THEN 2 ELSE 3 END,
         updated_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskChannel, 0, limit)
	for rows.Next() {
		channel, err := scanTaskChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, channel)
	}
	return out, rows.Err()
}

// GetTaskChannel looks up one channel by its unique identity. A missing row
// returns nil, nil.
func (d *DB) GetTaskChannel(taskID int64, kind, name string) (*TaskChannel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("task channel lookup requires a task id")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	name = strings.TrimSpace(name)
	if kind == "" || name == "" {
		return nil, errors.New("task channel lookup requires kind and name")
	}
	channel, err := scanTaskChannel(d.QueryRow(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 AND kind=$2 AND name=$3`, taskID, kind, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &channel, nil
}

// ListTaskChannelsAfter returns the next page in (updated_at,id) order. It is
// the stable alternative to OFFSET when the ledger changes between requests.
func (d *DB) ListTaskChannelsAfter(taskID int64, limit int, afterUpdated time.Time, afterID int64) ([]TaskChannel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("task channel list requires a task id")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 AND (updated_at,id) < ($2,$3)
ORDER BY updated_at DESC, id DESC LIMIT $4`, taskID, afterUpdated, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskChannel, 0, limit)
	for rows.Next() {
		channel, err := scanTaskChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, channel)
	}
	return out, rows.Err()
}

// TaskChannelSummary is the bounded status aggregate for one task's channel
// ledger. It exists so a listing call can report the complete total without
// loading every row.
type TaskChannelSummary struct {
	Total                int
	Active               int
	Verified             int
	CapabilityUnverified int
	Expired              int
	Closed               int
	CleanupRequired      int
	Cleaned              int
}

// SummarizeTaskChannels counts every channel state for the task.
func (d *DB) SummarizeTaskChannels(taskID int64) (TaskChannelSummary, error) {
	var out TaskChannelSummary
	if d == nil || taskID <= 0 {
		return out, errors.New("task channel summary requires a task id")
	}
	err := d.QueryRow(`SELECT COUNT(*),
 COUNT(*) FILTER (WHERE state='active'),
 COUNT(*) FILTER (WHERE state='verified'),
 COUNT(*) FILTER (WHERE state='capability_unverified'),
 COUNT(*) FILTER (WHERE state='expired' OR (state NOT IN ('expired','closed','cleaned') AND expires_at IS NOT NULL AND expires_at <= now())),
 COUNT(*) FILTER (WHERE state='closed'),
 COUNT(*) FILTER (WHERE cleanup_required AND state <> 'cleaned'),
 COUNT(*) FILTER (WHERE state='cleaned')
FROM task_channels WHERE task_id=$1`, taskID).Scan(
		&out.Total, &out.Active, &out.Verified, &out.CapabilityUnverified,
		&out.Expired, &out.Closed, &out.CleanupRequired, &out.Cleaned)
	return out, err
}

// ListTaskChannelsPage returns one page ordered by newest update first. Callers
// that need every row page with offset; the summary above carries the total.
func (d *DB) ListTaskChannelsPage(taskID int64, limit, offset int) ([]TaskChannel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("task channel list requires a task id")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := d.Query(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 ORDER BY updated_at DESC, id DESC LIMIT $2 OFFSET $3`, taskID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskChannel, 0, limit)
	for rows.Next() {
		channel, err := scanTaskChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, channel)
	}
	return out, rows.Err()
}
