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

// CredentialAttemptCount returns the recorded attempts for one credential ×
// target × protocol cell. A missing cell counts as zero.
func (d *DB) CredentialAttemptCount(taskID, credID int64, host string, port int, protocol string) (int, error) {
	if d == nil || taskID <= 0 || credID <= 0 {
		return 0, errors.New("credential attempt count requires task and credential id")
	}
	var count int
	err := d.QueryRow(`SELECT COALESCE(attempt_count,0) FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=lower($3) AND target_port=$4 AND protocol=lower($5)`,
		taskID, credID, host, port, protocol).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return count, nil
}
