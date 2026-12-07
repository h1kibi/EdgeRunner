package db

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Credential attempt statuses. Only definite authentication results may move the
// credential breaker; transport failures stay informational.
const (
	AttemptUntested          = "untested"
	AttemptOK                = "auth_ok"
	AttemptFail              = "auth_fail"
	AttemptNetErr            = "net_err"
	AttemptMethodUnsupported = "auth_method_unsupported"
	AttemptLocked            = "locked"
)

// CredentialAttempt is one credential × target service cell of the validation
// matrix.
type CredentialAttempt struct {
	ID           int64     `json:"id"`
	TaskID       int64     `json:"task_id"`
	CredentialID int64     `json:"credential_id"`
	TargetHost   string    `json:"target_host"`
	TargetPort   int       `json:"target_port"`
	Protocol     string    `json:"protocol"`
	Status       string    `json:"status"`
	LastError    string    `json:"last_error"`
	AttemptCount int       `json:"attempt_count"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func normalizeAttemptCell(host string, port int, protocol, status string) (string, string, error) {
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
	switch status {
	case AttemptOK, AttemptFail, AttemptNetErr, AttemptMethodUnsupported, AttemptLocked:
	default:
		return "", "", fmt.Errorf("credential attempt status %q is not supported", status)
	}
	return host, protocol, nil
}

// RecordCredentialAttempt upserts one matrix cell and counts the attempt.
func (d *DB) RecordCredentialAttempt(taskID, credID int64, host string, port int, protocol, status, lastError string) error {
	if taskID <= 0 || credID <= 0 {
		return errors.New("credential attempt requires a task and credential id")
	}
	host, protocol, err := normalizeAttemptCell(host, port, protocol, status)
	if err != nil {
		return err
	}
	_, err = d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, status, last_error, attempt_count)
 VALUES ($1,$2,$3,$4,$5,$6,$7,1)
 ON CONFLICT (task_id, credential_id, target_host, target_port, protocol)
 DO UPDATE SET status=EXCLUDED.status, last_error=EXCLUDED.last_error,
               attempt_count=credential_attempts.attempt_count+1, updated_at=now()`,
		taskID, credID, host, port, protocol, status, truncateUTF8(strings.TrimSpace(lastError), 300))
	return err
}

// SeedCredentialUntested inserts a pending matrix cell for a target inferred
// from a sibling asset. It never counts an attempt and keeps an existing cell.
func (d *DB) SeedCredentialUntested(taskID, credID int64, host string, port int, protocol string) error {
	if taskID <= 0 || credID <= 0 {
		return errors.New("credential seed requires a task and credential id")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if host == "" || protocol == "" || port < 0 || port > 65535 {
		return errors.New("credential seed requires host, protocol and a valid port")
	}
	_, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, status, last_error, attempt_count)
 VALUES ($1,$2,$3,$4,$5,$6,'',0)
 ON CONFLICT (task_id, credential_id, target_host, target_port, protocol) DO NOTHING`,
		taskID, credID, host, port, protocol, AttemptUntested)
	return err
}

// RecordCredentialOutcome writes the matrix row and escalates the credential
// health only for definite authentication outcomes. net_err rows never increase
// fail_count or open the breaker.
func (d *DB) RecordCredentialOutcome(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time) error {
	return d.RecordCredentialOutcomeWithPolicy(taskID, credID, host, port, protocol, status, detail, now, DefaultCredentialPolicy)
}

// RecordCredentialOutcomeWithPolicy is RecordCredentialOutcome with an explicit
// authentication-matrix policy.
func (d *DB) RecordCredentialOutcomeWithPolicy(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time, policy CredentialPolicy) error {
	if err := d.RecordCredentialAttempt(taskID, credID, host, port, protocol, status, detail); err != nil {
		return err
	}
	switch status {
	case AttemptOK:
		return d.RecordCredentialResultWithPolicy(taskID, credID, "ok", now, policy)
	case AttemptFail:
		return d.RecordCredentialResultWithPolicy(taskID, credID, "auth_failed", now, policy)
	case AttemptLocked:
		return d.RecordCredentialResultWithPolicy(taskID, credID, "locked", now, policy)
	case AttemptMethodUnsupported:
		// 凭据未被拒绝，只是服务端没有可用认证方式；与 net_err 一样只写矩阵。
		return nil
	}
	return nil
}

// ListCredentialAttempts returns the task's matrix, newest first.
func (d *DB) ListCredentialAttempts(taskID int64, limit int) ([]CredentialAttempt, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT id, task_id, credential_id, target_host, target_port, protocol,
 status, last_error, attempt_count, updated_at
 FROM credential_attempts WHERE task_id=$1 ORDER BY updated_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CredentialAttempt, 0, 16)
	for rows.Next() {
		var a CredentialAttempt
		if err := rows.Scan(&a.ID, &a.TaskID, &a.CredentialID, &a.TargetHost, &a.TargetPort,
			&a.Protocol, &a.Status, &a.LastError, &a.AttemptCount, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

var protocolDefaultPorts = map[string]int{
	"http": 80, "https": 443, "ssh": 22, "mysql": 3306,
	"postgres": 5432, "postgresql": 5432, "redis": 6379,
	"mssql": 1433, "rdp": 3389, "smb": 445,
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
 task_id, credential_id, target_host, target_port, protocol, status, attempt_count)
VALUES ($1,$2,$3,$4,$5,$6,0)
ON CONFLICT (task_id, credential_id, target_host, target_port, protocol) DO NOTHING`,
		c.TaskID, c.ID, strings.ToLower(host), port, protocol, AttemptUntested)
	if err != nil {
		log.Printf("[credential] untested attempt seed failed task_id=%d credential_id=%d: %v", c.TaskID, c.ID, err)
	}
}
