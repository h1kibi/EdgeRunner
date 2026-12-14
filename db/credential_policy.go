package db

import (
	"database/sql"
	"errors"
	"time"
)

// CredentialPolicy is the deterministic authentication-matrix policy.
type CredentialPolicy struct {
	// LockoutThreshold is the number of consecutive definite authentication
	// failures that opens the credential circuit breaker.
	LockoutThreshold int
	// Cooldown is how long a tripped breaker refuses further attempts.
	Cooldown time.Duration
	// MaxAttemptsPerTarget caps attempts for one credential × target cell.
	MaxAttemptsPerTarget int
}

// DefaultCredentialPolicy preserves the historical 2 failures / 30 minutes and
// caps one credential × target cell at 5 attempts.
var DefaultCredentialPolicy = CredentialPolicy{LockoutThreshold: 2, Cooldown: 30 * time.Minute, MaxAttemptsPerTarget: 5}

func normalizeCredentialPolicy(p CredentialPolicy) CredentialPolicy {
	if p.LockoutThreshold <= 0 {
		p.LockoutThreshold = DefaultCredentialPolicy.LockoutThreshold
	}
	if p.Cooldown <= 0 {
		p.Cooldown = DefaultCredentialPolicy.Cooldown
	}
	if p.MaxAttemptsPerTarget <= 0 {
		p.MaxAttemptsPerTarget = DefaultCredentialPolicy.MaxAttemptsPerTarget
	}
	return p
}

// CredentialAttemptCount returns recorded attempts for the credential's
// registered identity and target across all network zones.
func (d *DB) CredentialAttemptCount(taskID, credID int64, host string, port int, protocol string) (int, error) {
	return d.CredentialAttemptCountCell(taskID, credID, host, port, protocol, CredentialCellKey{})
}

// CredentialAttemptCountCell returns attempts for one identity and target
// across all network zones. Zone labels do not establish the actual route.
func (d *DB) CredentialAttemptCountCell(taskID, credID int64, host string, port int, protocol string, key CredentialCellKey) (int, error) {
	if d == nil || taskID <= 0 || credID <= 0 {
		return 0, errors.New("credential attempt count requires task and credential id")
	}
	var count int
	err := d.QueryRow(`WITH cell AS (
  SELECT COALESCE(NULLIF($6,''), (SELECT credential_cell_identity(c.username) FROM task_credentials c
            WHERE c.task_id=$1 AND c.id=$2), '')::text AS identity
)
SELECT COALESCE(SUM(a.attempt_count),0) FROM credential_attempts a, cell
WHERE a.task_id=$1 AND a.credential_id=$2 AND a.target_host=lower(btrim($3)) AND a.target_port=$4
  AND a.protocol=lower(btrim($5)) AND a.identity=cell.identity`,
		taskID, credID, host, port, protocol, normalizeCredentialIdentity(key.Identity)).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return count, nil
}
