package db

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// sqlExecutor is implemented by *DB and *sql.Tx. Settlement writes several rows
// whose consistency matters, so callers can pass either one.
type sqlExecutor interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

// Credential attempt statuses. Only definite authentication results may move the
// credential breaker; transport failures stay informational.
const (
	AttemptUntested          = "untested"
	AttemptNeedsReview       = "needs_review"
	AttemptOK                = "auth_ok"
	AttemptFail              = "auth_fail"
	AttemptUnknown           = "auth_unknown"
	AttemptNetErr            = "net_err"
	AttemptMethodUnsupported = "auth_method_unsupported"
	AttemptLocked            = "locked"
)

// Authentication-matrix error kinds. They are stored separately from the
// human-readable detail so target denials, permission errors, unreachable
// services, parameter mistakes and local tool defects are counted apart.
const (
	AttemptErrorAuthRejected      = "auth_rejected"
	AttemptErrorMethodUnsupported = "method_unsupported"
	AttemptErrorTransport         = "transport"
	AttemptErrorTargetDenied      = "target_denied"
	AttemptErrorPermission        = "permission_denied"
	AttemptErrorParameter         = "parameter"
	AttemptErrorToolDefect        = "tool_defect"
	AttemptErrorUnknown           = "unknown"
)

// CredentialCellKey selects one verification cell inside a credential's target
// matrix. The same credential used under another login identity or from another
// trust zone keeps its own attempt budget and result.
type CredentialCellKey struct {
	Identity string
	Zone     string
}

// credentialCellIdentityLimit bounds a cell's identity in Unicode code points.
// Every write and every budget query applies the same limit; a longer value
// must not map to a truncated stored row but an untruncated lookup key.
const credentialCellIdentityLimit = 200

// normalizeCredentialIdentity canonicalizes a login identity for the matrix.
// schema.sql's credential_cell_identity applies the same whitespace set, root
// Unicode lowercasing and Unicode code-point limit to task_credentials.username,
// so an explicit identity and the credential's registered username address one
// cell. strings.ToLower uses per-rune simple mapping, while PostgreSQL lower
// under the C locale folds ASCII only and ICU adds context-sensitive mappings;
// both sides therefore use root Unicode lowercasing and never the connection
// locale. Change both together.
func normalizeCredentialIdentity(raw string) string {
	identity := cases.Lower(language.Und).String(strings.TrimSpace(raw))
	// A byte length at or below the limit cannot exceed the code-point limit.
	if len(identity) <= credentialCellIdentityLimit {
		return identity
	}
	runes := []rune(identity)
	if len(runes) <= credentialCellIdentityLimit {
		return identity
	}
	return string(runes[:credentialCellIdentityLimit])
}

// normalizeCredentialZone applies the storage limit to a pinned trust zone so
// settlement and budget lookups address the row written for the reservation.
func normalizeCredentialZone(raw string) string {
	return truncateUTF8(strings.TrimSpace(raw), 200)
}

// CredentialAttempt is one credential × target service cell of the validation
// matrix.
type CredentialAttempt struct {
	ID           int64  `json:"id"`
	TaskID       int64  `json:"task_id"`
	CredentialID int64  `json:"credential_id"`
	TargetHost   string `json:"target_host"`
	TargetPort   int    `json:"target_port"`
	Protocol     string `json:"protocol"`
	// NetworkZone keeps the same address in two trust zones from sharing one
	// authentication result.
	NetworkZone string `json:"network_zone,omitempty"`
	// Identity is the effective login identity (username or DOMAIN\user). A
	// credential reused with another identity is a different subject.
	Identity     string `json:"identity,omitempty"`
	Status       string `json:"status"`
	ErrorKind    string `json:"error_kind,omitempty"`
	LastError    string `json:"last_error"`
	AttemptCount int    `json:"attempt_count"`
	// SettlementFailed marks an issued authentication whose outcome could not
	// be stored. The credential stays blocked until review.
	SettlementFailed bool      `json:"settlement_failed,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func normalizeAttemptTarget(host string, port int, protocol string) (string, string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if host == "" {
		return "", "", errors.New("credential attempt requires a target host")
	}
	if port < 0 || port > 65535 {
		return "", "", fmt.Errorf("credential attempt port %d is out of range", port)
	}
	if protocol == "" {
		return "", "", errors.New("credential attempt requires a protocol")
	}
	return host, protocol, nil
}

func validateAttemptStatus(status string) (string, error) {
	switch status {
	case AttemptOK, AttemptFail, AttemptUnknown, AttemptNetErr, AttemptMethodUnsupported, AttemptLocked, AttemptNeedsReview:
	default:
		return "", fmt.Errorf("credential attempt status %q is not supported", status)
	}
	return status, nil
}

func normalizeAttemptCell(host string, port int, protocol, status string) (string, string, error) {
	host, protocol, err := normalizeAttemptTarget(host, port, protocol)
	if err != nil {
		return "", "", err
	}
	if _, err := validateAttemptStatus(status); err != nil {
		return "", "", err
	}
	return host, protocol, nil
}

// RecordCredentialAttempt upserts one matrix cell using the task-scoped asset's
// network zone and the credential's registered identity.
func (d *DB) RecordCredentialAttempt(taskID, credID int64, host string, port int, protocol, status, lastError string) error {
	return d.RecordCredentialAttemptDetail(taskID, credID, host, port, protocol, CredentialCellKey{}, status, "", lastError)
}

// RecordCredentialAttemptInZone writes one matrix cell. A non-empty zone pins
// the cell to that trust zone; an empty zone falls back to the task-scoped
// asset's zone, so existing callers keep their behavior.
func (d *DB) RecordCredentialAttemptInZone(taskID, credID int64, host string, port int, protocol, zone, status, lastError string) error {
	return d.RecordCredentialAttemptDetail(taskID, credID, host, port, protocol, CredentialCellKey{Zone: zone}, status, "", lastError)
}

// RecordCredentialAttemptDetail writes one attempt into an explicit identity
// and trust-zone cell. An empty identity resolves to the credential's
// registered username; an empty zone resolves from the task-scoped asset.
func (d *DB) RecordCredentialAttemptDetail(taskID, credID int64, host string, port int, protocol string, key CredentialCellKey, status, errorKind, lastError string) error {
	if taskID <= 0 || credID <= 0 {
		return errors.New("credential attempt requires a task and credential id")
	}
	host, protocol, err := normalizeAttemptCell(host, port, protocol, status)
	if err != nil {
		return err
	}
	_, err = d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
SELECT $1,$2,$3,$4,$5,
       COALESCE(NULLIF(btrim($6),''), (SELECT a.network_zone FROM assets a
                 WHERE a.task_ids @> ARRAY[$1::bigint] AND a.type='ip' AND a.ip=$3
                 ORDER BY (a.network_zone LIKE 'task:' || $1 || ':%') DESC, a.id DESC LIMIT 1), ''),
       COALESCE(NULLIF($7,''), (SELECT credential_cell_identity(c.username) FROM task_credentials c
                 WHERE c.task_id=$1 AND c.id=$2), ''),
       $8,$9,$10,1
ON CONFLICT (task_id, credential_id, target_host, target_port, protocol, network_zone, identity)
DO UPDATE SET status=EXCLUDED.status, error_kind=EXCLUDED.error_kind, last_error=EXCLUDED.last_error,
              attempt_count=credential_attempts.attempt_count+1, updated_at=now()`,
		taskID, credID, host, port, protocol,
		normalizeCredentialZone(key.Zone),
		normalizeCredentialIdentity(key.Identity),
		status, truncateUTF8(strings.TrimSpace(errorKind), 60),
		truncateUTF8(strings.TrimSpace(lastError), 300))
	return err
}

// SeedCredentialUntested inserts a pending matrix cell for a target inferred
// from a sibling asset. It never counts an attempt and keeps an existing cell.
func (d *DB) SeedCredentialUntested(taskID, credID int64, host string, port int, protocol string) error {
	return d.SeedCredentialUntestedDetail(taskID, credID, host, port, protocol, CredentialCellKey{})
}

// SeedCredentialUntestedInZone pins the pending cell to the caller's zone when
// one is supplied; otherwise it resolves the task-scoped asset's zone.
func (d *DB) SeedCredentialUntestedInZone(taskID, credID int64, host string, port int, protocol, zone string) error {
	return d.SeedCredentialUntestedDetail(taskID, credID, host, port, protocol, CredentialCellKey{Zone: zone})
}

// SeedCredentialUntestedDetail seeds one identity × zone cell.
func (d *DB) SeedCredentialUntestedDetail(taskID, credID int64, host string, port int, protocol string, key CredentialCellKey) error {
	if taskID <= 0 || credID <= 0 {
		return errors.New("credential seed requires a task and credential id")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if host == "" || protocol == "" || port < 0 || port > 65535 {
		return errors.New("credential seed requires host, protocol and a valid port")
	}
	_, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
SELECT $1,$2,$3,$4,$5,
       COALESCE(NULLIF(btrim($6),''), (SELECT a.network_zone FROM assets a
                 WHERE a.task_ids @> ARRAY[$1::bigint] AND a.type='ip' AND a.ip=$3
                 ORDER BY (a.network_zone LIKE 'task:' || $1 || ':%') DESC, a.id DESC LIMIT 1), ''),
       COALESCE(NULLIF($7,''), (SELECT credential_cell_identity(c.username) FROM task_credentials c
                 WHERE c.task_id=$1 AND c.id=$2), ''),
       $8,'','',0
ON CONFLICT (task_id, credential_id, target_host, target_port, protocol, network_zone, identity) DO NOTHING`,
		taskID, credID, host, port, protocol,
		normalizeCredentialZone(key.Zone),
		normalizeCredentialIdentity(key.Identity),
		AttemptUntested)
	return err
}

// RecordCredentialOutcome writes the matrix row and escalates the credential
// health only for definite authentication outcomes. net_err, auth_unknown and
// auth_method_unsupported rows never increase fail_count or open the breaker.
func (d *DB) RecordCredentialOutcome(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time) error {
	return d.RecordCredentialOutcomeDetail(taskID, credID, host, port, protocol, CredentialCellKey{}, status, "", detail, now, DefaultCredentialPolicy)
}

// RecordCredentialOutcomeInZone is RecordCredentialOutcome with an explicit
// trust zone and the default authentication-matrix policy.
func (d *DB) RecordCredentialOutcomeInZone(taskID, credID int64, host string, port int, protocol, zone, status, detail string, now time.Time) error {
	return d.RecordCredentialOutcomeDetail(taskID, credID, host, port, protocol, CredentialCellKey{Zone: zone}, status, "", detail, now, DefaultCredentialPolicy)
}

// RecordCredentialOutcomeWithPolicy is RecordCredentialOutcome with an explicit
// authentication-matrix policy.
func (d *DB) RecordCredentialOutcomeWithPolicy(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time, policy CredentialPolicy) error {
	return d.RecordCredentialOutcomeDetail(taskID, credID, host, port, protocol, CredentialCellKey{}, status, "", detail, now, policy)
}

// RecordCredentialOutcomeWithPolicyInZone writes the matrix row into the given
// trust zone and escalates credential health only for definite outcomes.
func (d *DB) RecordCredentialOutcomeWithPolicyInZone(taskID, credID int64, host string, port int, protocol, zone, status, detail string, now time.Time, policy CredentialPolicy) error {
	return d.RecordCredentialOutcomeDetail(taskID, credID, host, port, protocol, CredentialCellKey{Zone: zone}, status, "", detail, now, policy)
}

// RecordCredentialOutcomeDetail writes one identity × zone cell and updates
// credential health only for definite authentication outcomes.
func (d *DB) RecordCredentialOutcomeDetail(taskID, credID int64, host string, port int, protocol string, key CredentialCellKey, status, errorKind, detail string, now time.Time, policy CredentialPolicy) error {
	if err := d.RecordCredentialAttemptDetail(taskID, credID, host, port, protocol, key, status, errorKind, detail); err != nil {
		return err
	}
	return recordCredentialOutcomeHealth(d, taskID, credID, host, key.Zone, status, now, policy)
}

// recordCredentialOutcomeHealth escalates credential health only for definite
// authentication outcomes. Unknown results, transport failures and unsupported
// methods stay informational: the credential was not proven wrong.
func recordCredentialOutcomeHealth(x sqlExecutor, taskID, credID int64, host, zone, status string, now time.Time, policy CredentialPolicy) error {
	switch status {
	case AttemptOK:
		return recordCredentialResultWithPolicy(x, taskID, credID, "ok", now, policy)
	case AttemptFail:
		if err := recordCredentialResultWithPolicy(x, taskID, credID, "auth_failed", now, policy); err != nil {
			return err
		}
		markCredentialReviewIfFailed(x, taskID, credID, host, zone)
		return nil
	case AttemptLocked:
		if err := recordCredentialResultWithPolicy(x, taskID, credID, "locked", now, policy); err != nil {
			return err
		}
		markCredentialReviewIfFailed(x, taskID, credID, host, zone)
		return nil
	}
	return nil
}

// markCredentialReviewIfFailed flags dependent rows only after the credential
// actually reaches failed/locked; a single auth failure stays informational.
func markCredentialReviewIfFailed(x sqlExecutor, taskID, credID int64, host, zone string) {
	var health string
	if err := x.QueryRow(`SELECT health FROM task_credentials WHERE task_id=$1 AND id=$2`,
		taskID, credID).Scan(&health); err != nil {
		log.Printf("[credential] review health read failed task_id=%d credential_id=%d: %v", taskID, credID, err)
		return
	}
	if health != "failed" && health != "locked" {
		return
	}
	if _, err := markCredentialDependentsForReview(x, taskID, credID, host, zone, ""); err != nil {
		log.Printf("[credential] dependent review marking failed task_id=%d credential_id=%d: %v", taskID, credID, err)
	}
}

// PromoteOverdueCredentialReviews moves untested cells whose credential was
// registered at least an hour ago into the persisted needs_review state. This
// makes the review backlog visible instead of leaving it indistinguishable from
// a freshly registered, untested target.
func (d *DB) PromoteOverdueCredentialReviews(now time.Time) (int64, error) {
	if d == nil {
		return 0, errors.New("credential review promotion requires a database")
	}
	res, err := d.Exec(`UPDATE credential_attempts a
SET status=$1, updated_at=now()
FROM task_credentials c
WHERE a.credential_id=c.id AND a.task_id=c.task_id
  AND a.status=$2 AND c.created_at <= $3::timestamptz - interval '1 hour'`,
		AttemptNeedsReview, AttemptUntested, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListCredentialAttempts returns the task's matrix, newest first.
func (d *DB) ListCredentialAttempts(taskID int64, limit int) ([]CredentialAttempt, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT a.id, a.task_id, a.credential_id, a.target_host, a.target_port, a.protocol,
 a.network_zone, a.identity, a.status, a.error_kind, a.last_error, a.attempt_count,
 EXISTS(SELECT 1 FROM credential_attempt_reservations r
        WHERE r.attempt_id=a.id
          AND (r.state=$3 OR (r.state=$4 AND r.lease_expires_at <= now()))),
 a.updated_at
 FROM credential_attempts a WHERE a.task_id=$1 ORDER BY a.updated_at DESC, a.id DESC LIMIT $2`,
		taskID, limit, CredentialReservationUnsettled, CredentialReservationPending)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CredentialAttempt, 0, 16)
	for rows.Next() {
		var a CredentialAttempt
		if err := rows.Scan(&a.ID, &a.TaskID, &a.CredentialID, &a.TargetHost, &a.TargetPort,
			&a.Protocol, &a.NetworkZone, &a.Identity, &a.Status, &a.ErrorKind,
			&a.LastError, &a.AttemptCount, &a.SettlementFailed, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

var protocolDefaultPorts = map[string]int{
	"http": 80, "https": 443, "ssh": 22, "mysql": 3306,
	"postgres": 5432, "postgresql": 5432, "redis": 6379,
	"mssql": 1433, "rdp": 3389, "smb": 445, "winrm": 5985,
}

// credentialEndpointCell derives (host, port, protocol) from a credential's
// endpoint metadata. It returns empty host/protocol when the endpoint is not a
// concrete target, in which case no matrix cell is created.
func credentialEndpointCell(endpoint, protocol string) (string, int, string) {
	endpoint = strings.TrimSpace(endpoint)
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if endpoint == "" {
		return "", 0, ""
	}
	if parsed, err := url.Parse(endpoint); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		host := parsed.Hostname()
		port := 0
		if text := parsed.Port(); text != "" {
			port, _ = strconv.Atoi(text)
		}
		if protocol == "" {
			protocol = strings.ToLower(parsed.Scheme)
		}
		if port == 0 {
			port = protocolDefaultPorts[protocol]
		}
		return host, port, protocol
	}
	if host, text, err := net.SplitHostPort(endpoint); err == nil {
		port, _ := strconv.Atoi(text)
		return host, port, protocol
	}
	if net.ParseIP(endpoint) != nil || strings.Contains(endpoint, ".") {
		return endpoint, protocolDefaultPorts[protocol], protocol
	}
	return "", 0, ""
}

// noteCredentialUntested seeds an untested matrix cell for a credential whose
// endpoint already names a target. Existing cells keep their status so a
// re-upsert cannot erase verification history.
func (d *DB) noteCredentialUntested(c TaskCredential) {
	host, port, protocol := credentialEndpointCell(c.Endpoint, c.Protocol)
	if host == "" || protocol == "" {
		return
	}
	_, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
SELECT $1,$2,$3,$4,$5,
       COALESCE((SELECT a.network_zone FROM assets a
                 WHERE a.task_ids @> ARRAY[$1::bigint] AND a.type='ip' AND a.ip=$3
                 ORDER BY (a.network_zone LIKE 'task:' || $1 || ':%') DESC, a.id DESC LIMIT 1), ''),
       credential_cell_identity($6), $7,'','',0
ON CONFLICT (task_id, credential_id, target_host, target_port, protocol, network_zone, identity) DO NOTHING`,
		c.TaskID, c.ID, strings.ToLower(host), port, protocol, c.Username, AttemptUntested)
	if err != nil {
		log.Printf("[credential] untested attempt seed failed task_id=%d credential_id=%d: %v", c.TaskID, c.ID, err)
	}
}
