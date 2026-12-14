package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CredentialAttemptReservationLease bounds how long one reservation may stay
// pending. Every authentication path settles right after its handshake or
// response, well inside the longest tool timeout of five minutes, so a pending
// row older than the lease means the process exited or the settlement never
// arrived. Startup and periodic sweeps turn such rows into unsettled, which
// conservatively blocks the credential until a human reviews the reservation.
const CredentialAttemptReservationLease = 10 * time.Minute

// Credential reservation states. pending is the only state a live caller may
// settle or refund; unsettled blocks new authentication; resolved is written
// only by an explicit human review with operator and reason.
const (
	CredentialReservationPending   = "pending"
	CredentialReservationSettled   = "settled"
	CredentialReservationRefunded  = "refunded"
	CredentialReservationUnsettled = "unsettled"
	CredentialReservationResolved  = "resolved"
)

var (
	// ErrCredentialReservationNotFound means the reservation id does not belong
	// to the supplied task and credential, or no longer exists.
	ErrCredentialReservationNotFound = errors.New("credential attempt reservation not found")
	// ErrCredentialReservationSettled means the reservation already reached a
	// terminal state, so a late settlement or refund must not rewrite it.
	ErrCredentialReservationSettled = errors.New("credential attempt reservation already settled")
)

// CredentialAttemptReservation is one atomically reserved attempt for an
// identity and target. Used is the count across zones after the reservation;
// Allowed is false when the budget already reached limit. ReservationID is the
// independent durable identity of this attempt: settling or refunding it never
// changes another in-flight reservation.
type CredentialAttemptReservation struct {
	Allowed     bool
	Used        int
	Limit       int
	Identity    string
	NetworkZone string
	// ReservationID identifies this attempt until it is settled, refunded, or
	// reviewed. Zero when the reservation was refused.
	ReservationID int64
	// SettlementFailed reports that the credential already owns an attempt
	// whose outcome is unresolved. Such an attempt may have opened the breaker,
	// so every later authentication is refused until review.
	SettlementFailed bool
	// BlockedReservationID names the unresolved reservation that caused the
	// refusal, so an operator can review that exact attempt.
	BlockedReservationID int64
	// BreakerReason reports the persisted credential state that refused this
	// attempt while holding the credential lock: an operator lock or an active
	// failure cooldown. Empty when the reservation was not refused by that state.
	BreakerReason string
}

// CredentialAttemptReservationRecord is the audit view of one reservation. It
// is returned for open attempts so an operator can resolve an abnormal exit
// without deleting the credential.
type CredentialAttemptReservationRecord struct {
	ID             int64      `json:"id"`
	AttemptID      int64      `json:"attempt_id"`
	TaskID         int64      `json:"task_id"`
	CredentialID   int64      `json:"credential_id"`
	State          string     `json:"state"`
	Status         string     `json:"status,omitempty"`
	ErrorKind      string     `json:"error_kind,omitempty"`
	Detail         string     `json:"detail,omitempty"`
	LeaseExpiresAt time.Time  `json:"lease_expires_at"`
	ResolvedBy     string     `json:"resolved_by,omitempty"`
	ResolvedReason string     `json:"resolved_reason,omitempty"`
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

const credentialReservationStaleDetail = "预留超过租期仍未结算：认证可能已发出而结果未知，需人工复核"

// credentialAttemptLock serializes reservations, settlements and reviews for
// one credential. The lock is transaction-scoped and never held across a
// target connection, so it cannot stall authentication traffic on one target.
func credentialAttemptLock(tx *sql.Tx, taskID, credID int64) error {
	_, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		fmt.Sprintf("credential-attempts:%d:%d", taskID, credID))
	return err
}

// expireStaleCredentialReservationsTx converts pending reservations past their
// lease into unsettled. This is the abnormal-exit recovery rule: the process
// that took the lease is gone, and the outcome of the issued authentication is
// unknown, so later reservations are refused until review.
func expireStaleCredentialReservationsTx(tx *sql.Tx, taskID, credID int64) error {
	_, err := tx.Exec(`UPDATE credential_attempt_reservations
SET state=$3, detail=CASE WHEN detail='' THEN $4 ELSE detail END, updated_at=now()
WHERE task_id=$1 AND credential_id=$2 AND state=$5 AND lease_expires_at <= now()`,
		taskID, credID, CredentialReservationUnsettled, credentialReservationStaleDetail,
		CredentialReservationPending)
	return err
}

// unresolvedReservationTx returns the first reservation that must refuse a new
// attempt on the credential. An unsettled row always blocks. A pending row is a
// proven in-flight attempt only when this process created it and has not handed
// it to settlement; another process's or an earlier run's pending row, and this
// process's own pending row left behind by a failed settlement, all block.
func (d *DB) unresolvedReservationTx(tx *sql.Tx, taskID, credID int64) (int64, error) {
	rows, err := tx.Query(`SELECT id, state, owner_id, lease_expires_at <= now()
FROM credential_attempt_reservations
WHERE task_id=$1 AND credential_id=$2 AND state IN ($3,$4)
ORDER BY id`,
		taskID, credID, CredentialReservationUnsettled, CredentialReservationPending)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var state, owner string
		var expired bool
		if err := rows.Scan(&id, &state, &owner, &expired); err != nil {
			return 0, err
		}
		if state == CredentialReservationUnsettled || expired || owner != d.reservationOwner {
			return id, nil
		}
		if _, inflight := d.reservationInflight.Load(id); !inflight {
			return id, nil
		}
	}
	return 0, rows.Err()
}

// ReserveCredentialAttempt atomically claims one attempt from the cell budget.
// Concurrent callers for one identity × target cell serialize on an advisory
// lock, so none can read the same remaining budget and overshoot the limit.
// Every network zone for the target counts because the caller-supplied zone
// does not prove the actual network route.
// A successful reservation writes its own pending row and counts the attempt;
// the caller must settle that reservation. While any reservation of the
// credential is unresolved, no new attempt is allowed. A pending row is an
// independent in-flight attempt only when this process created it and has not
// started to settle it; every other pending row, including this process's own
// failed settlement, blocks new attempts because the issued authentication may
// have no recorded outcome.
func (d *DB) ReserveCredentialAttempt(taskID, credID int64, host string, port int, protocol string, key CredentialCellKey, limit int) (CredentialAttemptReservation, error) {
	if d == nil || taskID <= 0 || credID <= 0 {
		return CredentialAttemptReservation{}, errors.New("credential attempt reservation requires task and credential id")
	}
	host, protocol, err := normalizeAttemptTarget(host, port, protocol)
	if err != nil {
		return CredentialAttemptReservation{}, err
	}
	if limit <= 0 {
		limit = DefaultCredentialPolicy.MaxAttemptsPerTarget
	}
	tx, err := d.Begin()
	if err != nil {
		return CredentialAttemptReservation{}, err
	}
	defer tx.Rollback() //nolint:errcheck // committed below on success

	res := CredentialAttemptReservation{Limit: limit}
	// Resolve the cell once so the lock, the budget read and the upsert all use
	// the same zone and identity even if the credential record changes.
	err = tx.QueryRow(`SELECT
       COALESCE(NULLIF(btrim($4),''), (SELECT a.network_zone FROM assets a
                 WHERE a.task_ids @> ARRAY[$1::bigint] AND a.type='ip' AND a.ip=$3
                 ORDER BY (a.network_zone LIKE 'task:' || $1 || ':%') DESC, a.id DESC LIMIT 1), ''),
       COALESCE(NULLIF($5,''), (SELECT credential_cell_identity(c.username) FROM task_credentials c
                 WHERE c.task_id=$1 AND c.id=$2), '')`,
		taskID, credID, host,
		normalizeCredentialZone(key.Zone), normalizeCredentialIdentity(key.Identity)).Scan(&res.NetworkZone, &res.Identity)
	if err != nil {
		return CredentialAttemptReservation{}, err
	}
	if err := credentialAttemptLock(tx, taskID, credID); err != nil {
		return CredentialAttemptReservation{}, err
	}
	if err := expireStaleCredentialReservationsTx(tx, taskID, credID); err != nil {
		return CredentialAttemptReservation{}, err
	}
	// Re-read the persisted breaker state under the same credential lock that
	// settlement uses. The caller's pre-flight check can be stale: a concurrent
	// settlement may have locked the credential or started its cooldown after
	// that check and before this transaction took the lock.
	breakerReason, err := credentialBreakerBlock(tx, taskID, credID, time.Now())
	if err != nil {
		return CredentialAttemptReservation{}, err
	}
	if breakerReason != "" {
		if err := tx.Commit(); err != nil {
			return CredentialAttemptReservation{}, err
		}
		res.BreakerReason = breakerReason
		return res, nil
	}
	blockedID, err := d.unresolvedReservationTx(tx, taskID, credID)
	if err != nil {
		return CredentialAttemptReservation{}, err
	}
	if blockedID > 0 {
		if err := tx.Commit(); err != nil {
			return CredentialAttemptReservation{}, err
		}
		res.SettlementFailed = true
		res.BlockedReservationID = blockedID
		return res, nil
	}
	if err := tx.QueryRow(`SELECT COALESCE(SUM(attempt_count),0) FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3 AND target_port=$4 AND protocol=$5
  AND identity=$6`,
		taskID, credID, host, port, protocol, res.Identity).Scan(&res.Used); err != nil {
		return CredentialAttemptReservation{}, err
	}
	if res.Used >= limit {
		if err := tx.Commit(); err != nil {
			return CredentialAttemptReservation{}, err
		}
		return res, nil
	}
	var attemptID int64
	if err := tx.QueryRow(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'','',1)
ON CONFLICT (task_id, credential_id, target_host, target_port, protocol, network_zone, identity)
DO UPDATE SET attempt_count=credential_attempts.attempt_count+1, updated_at=now()
RETURNING id`,
		taskID, credID, host, port, protocol, res.NetworkZone, res.Identity, AttemptUntested).Scan(&attemptID); err != nil {
		return CredentialAttemptReservation{}, err
	}
	if err := tx.QueryRow(`INSERT INTO credential_attempt_reservations(
 attempt_id, task_id, credential_id, owner_id, state, lease_expires_at)
VALUES ($1,$2,$3,$4,$5, now() + make_interval(secs => $6)) RETURNING id`,
		attemptID, taskID, credID, d.reservationOwner, CredentialReservationPending,
		int(CredentialAttemptReservationLease.Seconds())).Scan(&res.ReservationID); err != nil {
		return CredentialAttemptReservation{}, err
	}
	res.Used++
	// Register the reservation as in flight before the commit. A concurrent
	// reservation waits on the credential lock until this transaction ends, so
	// it observes either the committed pending row plus this membership or
	// neither. A failed commit removes the membership and leaves any committed
	// row blocking, which is the conservative outcome.
	d.reservationInflight.Store(res.ReservationID, struct{}{})
	if err := tx.Commit(); err != nil {
		d.reservationInflight.Delete(res.ReservationID)
		return CredentialAttemptReservation{}, err
	}
	res.Allowed = true
	return res, nil
}

// credentialReservationTarget loads the reservation under the credential lock
// and verifies it belongs to the caller's task and credential.
func credentialReservationTarget(tx *sql.Tx, taskID, credID, reservationID int64) (
	attemptID int64, state, host, zone string, err error,
) {
	if taskID <= 0 || credID <= 0 || reservationID <= 0 {
		return 0, "", "", "", ErrCredentialReservationNotFound
	}
	var ownerTask, ownerCred int64
	err = tx.QueryRow(`SELECT task_id, credential_id FROM credential_attempt_reservations WHERE id=$1`,
		reservationID).Scan(&ownerTask, &ownerCred)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", "", "", fmt.Errorf("%w: id %d", ErrCredentialReservationNotFound, reservationID)
	}
	if err != nil {
		return 0, "", "", "", err
	}
	if ownerTask != taskID || ownerCred != credID {
		return 0, "", "", "", fmt.Errorf("%w: id %d", ErrCredentialReservationNotFound, reservationID)
	}
	if err := credentialAttemptLock(tx, taskID, credID); err != nil {
		return 0, "", "", "", err
	}
	// Credential deletion locks the credential, then cascades through attempts
	// and reservations. Take the same row locks in that order for every path.
	var lockedID int64
	err = tx.QueryRow(`SELECT id FROM task_credentials WHERE task_id=$1 AND id=$2 FOR UPDATE`, taskID, credID).Scan(&lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", "", "", fmt.Errorf("%w: id %d", ErrCredentialReservationNotFound, reservationID)
	}
	if err != nil {
		return 0, "", "", "", err
	}
	err = tx.QueryRow(`SELECT a.id, a.target_host, a.network_zone
FROM credential_attempts a JOIN credential_attempt_reservations r ON r.attempt_id=a.id
WHERE r.id=$1 FOR UPDATE OF a`, reservationID).Scan(&attemptID, &host, &zone)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", "", "", fmt.Errorf("%w: id %d", ErrCredentialReservationNotFound, reservationID)
	}
	if err != nil {
		return 0, "", "", "", err
	}
	err = tx.QueryRow(`SELECT state FROM credential_attempt_reservations WHERE id=$1 FOR UPDATE`, reservationID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", "", "", fmt.Errorf("%w: id %d", ErrCredentialReservationNotFound, reservationID)
	}
	return attemptID, state, host, zone, err
}

// RecordReservedCredentialOutcomeDetail finalizes exactly one reservation.
// consume keeps the reserved attempt (authentication was issued or the outcome
// is unknown); consume=false refunds it for failures that never reached
// authentication. Only this reservation's row and its cell change, so a
// successful settlement cannot clear another in-flight attempt's failure.
// A reservation marked unsettled by a failed earlier writeback may still be
// settled once the real outcome is known; that clears only its own block.
func (d *DB) RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID int64, status, errorKind, detail string, now time.Time, consume bool, policy CredentialPolicy) error {
	if _, err := validateAttemptStatus(status); err != nil {
		return err
	}
	// The caller is resolving this reservation now. If the writeback fails at any
	// point, including before the transaction starts, the pending row must stop
	// counting as an in-flight attempt so every caller refuses it conservatively.
	d.reservationInflight.Delete(reservationID)
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // committed below on success

	attemptID, state, host, zone, err := credentialReservationTarget(tx, taskID, credID, reservationID)
	if err != nil {
		return err
	}
	switch state {
	case CredentialReservationPending, CredentialReservationUnsettled:
	case CredentialReservationSettled, CredentialReservationRefunded, CredentialReservationResolved:
		return fmt.Errorf("%w: id %d state %s", ErrCredentialReservationSettled, reservationID, state)
	default:
		return fmt.Errorf("credential attempt reservation %d has unsupported state %q", reservationID, state)
	}
	// From here the reservation is being resolved. If the writeback below fails,
	// its pending row stays outside the in-flight set and refuses every caller,
	// including another ToolSet sharing this process.
	// Count reservations still charged to the cell separately from older direct
	// attempts; pending and reviewed reservations do not prove a recorded result.
	res, err := tx.Exec(`UPDATE credential_attempts a
SET status=CASE WHEN NOT $5 AND prior.has_result THEN a.status ELSE $2 END,
    error_kind=CASE WHEN NOT $5 AND prior.has_result THEN a.error_kind ELSE $3 END,
    last_error=CASE WHEN NOT $5 AND prior.has_result THEN a.last_error ELSE $4 END,
    attempt_count=CASE WHEN $5 THEN a.attempt_count ELSE GREATEST(a.attempt_count-1,0) END,
    updated_at=now()
FROM (SELECT EXISTS (SELECT 1 FROM credential_attempt_reservations r
                     WHERE r.attempt_id=$1 AND r.state='settled' AND r.consume)
             OR (SELECT attempt_count FROM credential_attempts WHERE id=$1) >
                (SELECT count(*) FROM credential_attempt_reservations r
                 WHERE r.attempt_id=$1 AND r.state <> 'refunded') AS has_result) prior
WHERE a.id=$1 AND a.attempt_count > 0`,
		attemptID, status, truncateUTF8(strings.TrimSpace(errorKind), 60),
		truncateUTF8(strings.TrimSpace(detail), 300), consume)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("credential attempt cell for reservation %d is missing", reservationID)
	}
	// The matrix row and the credential health/breaker move together: a health
	// update failure rolls the settled cell back so the two cannot disagree.
	if consume {
		if err := recordCredentialOutcomeHealth(tx, taskID, credID, host, zone, status, now, policy); err != nil {
			return err
		}
	}
	final := CredentialReservationSettled
	if !consume {
		final = CredentialReservationRefunded
	}
	if _, err := tx.Exec(`UPDATE credential_attempt_reservations
SET state=$2, consume=$3, status=$4, error_kind=$5, detail=$6, updated_at=now()
WHERE id=$1`,
		reservationID, final, consume, status, truncateUTF8(strings.TrimSpace(errorKind), 60),
		truncateUTF8(strings.TrimSpace(detail), 300)); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkCredentialAttemptUnsettled records that this reservation's issued
// authentication produced no persisted outcome. Only the named reservation is
// flagged, so other in-flight attempts keep their own state. A reservation
// that already reached a terminal state returns ErrCredentialReservationSettled:
// its outcome is recorded and must not be replaced by an unresolved marker.
func (d *DB) MarkCredentialAttemptUnsettled(taskID, credID, reservationID int64, detail string) error {
	// The caller is resolving this reservation now; a failed marker write must
	// leave the pending row blocking every caller.
	d.reservationInflight.Delete(reservationID)
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // committed below on success

	_, state, _, _, err := credentialReservationTarget(tx, taskID, credID, reservationID)
	if err != nil {
		return err
	}
	switch state {
	case CredentialReservationSettled, CredentialReservationRefunded, CredentialReservationResolved:
		return fmt.Errorf("%w: id %d state %s", ErrCredentialReservationSettled, reservationID, state)
	case CredentialReservationUnsettled, CredentialReservationPending:
	default:
		return fmt.Errorf("credential attempt reservation %d has unsupported state %q", reservationID, state)
	}
	if _, err := tx.Exec(`UPDATE credential_attempt_reservations
SET state=$2,
    detail=CASE WHEN btrim($3)='' THEN detail ELSE left(btrim($3), 300) END,
    updated_at=now()
WHERE id=$1`, reservationID, CredentialReservationUnsettled, detail); err != nil {
		return err
	}
	return tx.Commit()
}

// ReleaseCredentialAttempt refunds one reservation whose caller proved that no
// authentication was produced, for example a local parameter error. An
// unsettled reservation is not refundable: its outcome is unknown, so only a
// human review may close it. Errors are returned so the caller can report the
// failed refund instead of silently leaking an unresolved attempt.
func (d *DB) ReleaseCredentialAttempt(taskID, credID, reservationID int64) error {
	// The caller is resolving this reservation now; a failed refund must leave
	// the pending row blocking every caller.
	d.reservationInflight.Delete(reservationID)
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // committed below on success

	attemptID, state, _, _, err := credentialReservationTarget(tx, taskID, credID, reservationID)
	if err != nil {
		return err
	}
	switch state {
	case CredentialReservationPending:
	case CredentialReservationUnsettled:
		return fmt.Errorf("预留 %d 已标记为未结算，结果未知，不能按未认证退回；需人工复核", reservationID)
	case CredentialReservationSettled, CredentialReservationRefunded, CredentialReservationResolved:
		return fmt.Errorf("%w: id %d state %s", ErrCredentialReservationSettled, reservationID, state)
	default:
		return fmt.Errorf("credential attempt reservation %d has unsupported state %q", reservationID, state)
	}
	// A failed refund leaves the pending row blocking: it no longer counts as a
	// live in-flight attempt once the refund is attempted.
	res, err := tx.Exec(`UPDATE credential_attempts
SET attempt_count=GREATEST(attempt_count-1,0), updated_at=now()
WHERE id=$1`, attemptID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("credential attempt cell for reservation %d is missing", reservationID)
	}
	if _, err := tx.Exec(`UPDATE credential_attempt_reservations
SET state=$2, consume=false, updated_at=now() WHERE id=$1`,
		reservationID, CredentialReservationRefunded); err != nil {
		return err
	}
	return tx.Commit()
}

// CredentialReservationUnresolved reports whether one reservation still needs
// settlement or review. Review tooling uses it to list or confirm the state of a
// named reservation. A missing row (for example a deleted credential) reports
// false: there is no attempt left to protect.
func (d *DB) CredentialReservationUnresolved(taskID, credID, reservationID int64) (bool, error) {
	if d == nil || taskID <= 0 || credID <= 0 || reservationID <= 0 {
		return false, errors.New("credential reservation probe requires task, credential and reservation id")
	}
	var state string
	err := d.QueryRow(`SELECT state FROM credential_attempt_reservations
WHERE id=$1 AND task_id=$2 AND credential_id=$3`, reservationID, taskID, credID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return state == CredentialReservationPending || state == CredentialReservationUnsettled, nil
}

// ExpireStaleCredentialAttemptReservations promotes every pending reservation
// whose lease elapsed to unsettled. Startup and the periodic review sweep run
// it so a process exit cannot leave an unknown authentication silently
// unblocked. It returns how many reservations changed state.
func (d *DB) ExpireStaleCredentialAttemptReservations(now time.Time) (int64, error) {
	if d == nil {
		return 0, errors.New("credential reservation expiry requires a database")
	}
	rows, err := d.Query(`UPDATE credential_attempt_reservations
SET state=$2, detail=CASE WHEN detail='' THEN $3 ELSE detail END, updated_at=$1
WHERE state=$4 AND lease_expires_at <= $1
RETURNING id`,
		now, CredentialReservationUnsettled, credentialReservationStaleDetail,
		CredentialReservationPending)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var expired int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		d.reservationInflight.Delete(id)
		expired++
	}
	return expired, rows.Err()
}

// ListOpenCredentialAttemptReservations returns pending and unsettled rows for
// human review. Terminal rows stay in the table as audit history.
func (d *DB) ListOpenCredentialAttemptReservations(taskID int64, limit int) ([]CredentialAttemptReservationRecord, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.Query(`SELECT id, attempt_id, task_id, credential_id, state, status, error_kind,
 detail, lease_expires_at, resolved_by, resolved_reason, resolved_at, created_at, updated_at
FROM credential_attempt_reservations
WHERE task_id=$1 AND state IN ($2,$3)
ORDER BY state, id DESC LIMIT $4`,
		taskID, CredentialReservationPending, CredentialReservationUnsettled, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CredentialAttemptReservationRecord, 0, 8)
	for rows.Next() {
		var r CredentialAttemptReservationRecord
		if err := rows.Scan(&r.ID, &r.AttemptID, &r.TaskID, &r.CredentialID, &r.State, &r.Status,
			&r.ErrorKind, &r.Detail, &r.LeaseExpiresAt, &r.ResolvedBy, &r.ResolvedReason,
			&r.ResolvedAt, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ResolveCredentialAttemptReservation records a human review of an unresolved
// reservation without inventing an authentication outcome. Only an unsettled
// reservation, or a pending one whose lease already elapsed, may be resolved:
// a live in-flight reservation stays protected. The spent attempt remains
// counted because the credential may have been sent. Returning nil for an
// already resolved row makes retries idempotent.
func (d *DB) ResolveCredentialAttemptReservation(taskID, credID, reservationID int64, operator, reason string, now time.Time) error {
	operator = truncateUTF8(strings.TrimSpace(operator), 120)
	reason = truncateUTF8(strings.TrimSpace(reason), 300)
	if reason == "" {
		return errors.New("复核未结算预留需要填写原因")
	}
	if operator == "" {
		operator = "operator"
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // committed below on success

	_, state, _, _, err := credentialReservationTarget(tx, taskID, credID, reservationID)
	if err != nil {
		return err
	}
	var expired bool
	if state == CredentialReservationPending {
		if err := tx.QueryRow(`SELECT lease_expires_at <= $2 FROM credential_attempt_reservations WHERE id=$1`,
			reservationID, now).Scan(&expired); err != nil {
			return err
		}
		if !expired {
			return fmt.Errorf("预留 %d 仍在租期内，认证可能正在进行，暂不能按异常退出复核", reservationID)
		}
		if _, err := tx.Exec(`UPDATE credential_attempt_reservations
SET state=$2, detail=CASE WHEN detail='' THEN $3 ELSE detail END, updated_at=now()
WHERE id=$1`, reservationID, CredentialReservationUnsettled, credentialReservationStaleDetail); err != nil {
			return err
		}
		state = CredentialReservationUnsettled
	}
	switch state {
	case CredentialReservationUnsettled:
	case CredentialReservationResolved:
		return tx.Commit()
	case CredentialReservationSettled, CredentialReservationRefunded:
		return fmt.Errorf("%w: id %d state %s", ErrCredentialReservationSettled, reservationID, state)
	default:
		return fmt.Errorf("credential attempt reservation %d has unsupported state %q", reservationID, state)
	}
	d.reservationInflight.Delete(reservationID)
	if _, err := tx.Exec(`UPDATE credential_attempt_reservations
SET state=$2, resolved_by=$3, resolved_reason=$4, resolved_at=$5, updated_at=$5
WHERE id=$1`, reservationID, CredentialReservationResolved, operator, reason, now); err != nil {
		return err
	}
	return tx.Commit()
}
