package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// TaskCredential is one credential owned by a task. SecretCipher and SecretHash
// never leave the process through JSON encoding.
type TaskCredential struct {
	ID               int64      `json:"id"`
	TaskID           int64      `json:"task_id"`
	Role             string     `json:"role"`
	HeaderName       string     `json:"header_name,omitempty"`
	Kind             string     `json:"kind"`
	Username         string     `json:"username"`
	SecretCipher     []byte     `json:"-"`
	SecretHint       string     `json:"secret_hint"`
	Endpoint         string     `json:"endpoint"`
	Protocol         string     `json:"protocol"`
	SourceAssetID    *int64     `json:"source_asset_id,omitempty"`
	SourceFactID     *int64     `json:"source_fact_id,omitempty"`
	SourceActivityID *int64     `json:"source_activity_id,omitempty"`
	Health           string     `json:"health"`
	FailCount        int        `json:"fail_count"`
	CooldownUntil    *time.Time `json:"cooldown_until,omitempty"`
	LastVerifiedAt   *time.Time `json:"last_verified_at,omitempty"`
	SecretHash       string     `json:"-"`
	CreatedAt        time.Time  `json:"created_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at,omitempty"`
}

const taskCredentialCols = `id, task_id, role, header_name, kind, username, secret_cipher, secret_hint,
 endpoint, protocol, source_asset_id, source_fact_id, source_activity_id, health,
 fail_count, cooldown_until, last_verified_at, secret_hash, created_at, updated_at`

const taskCredentialMetaCols = `id, task_id, role, header_name, kind, username, secret_hint,
 endpoint, protocol, source_asset_id, source_fact_id, health, fail_count,
 cooldown_until, last_verified_at`

func scanTaskCredential(sc interface{ Scan(...any) error }) (TaskCredential, error) {
	var c TaskCredential
	var cipher []byte
	var hash string
	var assetID, factID, activityID sql.NullInt64
	var cooldown, verified sql.NullTime
	err := sc.Scan(&c.ID, &c.TaskID, &c.Role, &c.HeaderName, &c.Kind, &c.Username, &cipher, &c.SecretHint,
		&c.Endpoint, &c.Protocol, &assetID, &factID, &activityID, &c.Health,
		&c.FailCount, &cooldown, &verified, &hash, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return TaskCredential{}, err
	}
	c.SecretCipher = cipher
	c.SecretHash = hash
	c.SourceAssetID = nullableInt64(assetID)
	c.SourceFactID = nullableInt64(factID)
	c.SourceActivityID = nullableInt64(activityID)
	c.CooldownUntil = nullableTime(cooldown)
	c.LastVerifiedAt = nullableTime(verified)
	return c, nil
}

func scanTaskCredentialMeta(sc interface{ Scan(...any) error }) (TaskCredential, error) {
	var c TaskCredential
	var assetID, factID sql.NullInt64
	var cooldown, verified sql.NullTime
	err := sc.Scan(&c.ID, &c.TaskID, &c.Role, &c.HeaderName, &c.Kind, &c.Username, &c.SecretHint,
		&c.Endpoint, &c.Protocol, &assetID, &factID, &c.Health, &c.FailCount,
		&cooldown, &verified)
	if err != nil {
		return TaskCredential{}, err
	}
	c.SourceAssetID = nullableInt64(assetID)
	c.SourceFactID = nullableInt64(factID)
	c.CooldownUntil = nullableTime(cooldown)
	c.LastVerifiedAt = nullableTime(verified)
	return c, nil
}

func nullableInt64(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	out := value.Int64
	return &out
}

func nullableTime(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	out := value.Time
	return &out
}

// UpsertTaskCredential stores a ciphertext credential. A changed secret hash
// clears the previous verification and circuit-breaker state.
func (d *DB) UpsertTaskCredential(in TaskCredential) (TaskCredential, error) {
	if in.TaskID <= 0 {
		return TaskCredential{}, fmt.Errorf("credential requires task_id")
	}
	if strings.TrimSpace(in.Role) == "" || strings.TrimSpace(in.Kind) == "" {
		return TaskCredential{}, fmt.Errorf("credential requires role and kind")
	}
	out, err := scanTaskCredential(d.QueryRow(`INSERT INTO task_credentials(
 task_id, role, header_name, kind, username, secret_cipher, secret_hint, endpoint, protocol,
 source_asset_id, source_fact_id, source_activity_id, secret_hash, health)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,COALESCE(NULLIF($14,''),'unknown'))
ON CONFLICT (task_id, role, kind, endpoint, username) DO UPDATE SET
 secret_cipher=EXCLUDED.secret_cipher,
 secret_hint=EXCLUDED.secret_hint,
 header_name=EXCLUDED.header_name,
 protocol=EXCLUDED.protocol,
 source_asset_id=EXCLUDED.source_asset_id,
 source_fact_id=EXCLUDED.source_fact_id,
 source_activity_id=EXCLUDED.source_activity_id,
 secret_hash=EXCLUDED.secret_hash,
 health=CASE WHEN task_credentials.secret_hash IS DISTINCT FROM EXCLUDED.secret_hash
             THEN 'unknown' ELSE task_credentials.health END,
 fail_count=CASE WHEN task_credentials.secret_hash IS DISTINCT FROM EXCLUDED.secret_hash
                 THEN 0 ELSE task_credentials.fail_count END,
 cooldown_until=CASE WHEN task_credentials.secret_hash IS DISTINCT FROM EXCLUDED.secret_hash
                     THEN NULL ELSE task_credentials.cooldown_until END,
 last_verified_at=CASE WHEN task_credentials.secret_hash IS DISTINCT FROM EXCLUDED.secret_hash
                       THEN NULL ELSE task_credentials.last_verified_at END,
 updated_at=now()
RETURNING `+taskCredentialCols,
		in.TaskID, in.Role, in.HeaderName, in.Kind, in.Username, in.SecretCipher, in.SecretHint,
		in.Endpoint, in.Protocol, in.SourceAssetID, in.SourceFactID, in.SourceActivityID,
		in.SecretHash, in.Health))
	if err != nil {
		return out, err
	}
	d.noteCredentialUntested(out)
	return out, nil
}

// GetTaskCredential returns one credential including its ciphertext. Callers
// must use the controlled execution path before decrypting.
func (d *DB) GetTaskCredential(taskID, credID int64) (*TaskCredential, error) {
	c, err := scanTaskCredential(d.QueryRow(`SELECT `+taskCredentialCols+`
FROM task_credentials WHERE task_id=$1 AND id=$2`, taskID, credID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListTaskCredentials returns metadata for projection; ciphertext stays inside
// GetTaskCredential.
func (d *DB) ListTaskCredentials(taskID int64) ([]TaskCredential, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT `+taskCredentialMetaCols+`
FROM task_credentials WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskCredential
	for rows.Next() {
		c, err := scanTaskCredentialMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type TaskCredentialCiphertext struct {
	ID         int64
	Ciphertext []byte
}

// TaskCredentialCiphertexts returns task-owned ciphertexts for the host's
// redaction dictionary. It must not be exposed through tool or HTTP results.
func (d *DB) TaskCredentialCiphertexts(taskID int64) ([]TaskCredentialCiphertext, error) {
	rows, err := d.Query(`SELECT id, secret_cipher FROM task_credentials WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []TaskCredentialCiphertext
	for rows.Next() {
		var item TaskCredentialCiphertext
		if err := rows.Scan(&item.ID, &item.Ciphertext); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// DeleteTaskCredential removes one credential row owned by taskID.
func (d *DB) DeleteTaskCredential(taskID, credID int64) (bool, error) {
	if taskID <= 0 || credID <= 0 {
		return false, nil
	}
	res, err := d.Exec(`DELETE FROM task_credentials WHERE task_id=$1 AND id=$2`, taskID, credID)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// CheckCredentialBreaker reports whether the credential may be used now.
func (d *DB) CheckCredentialBreaker(taskID, credID int64, now time.Time) (bool, string, error) {
	var health string
	var cooldown sql.NullTime
	err := d.QueryRow(`SELECT health, cooldown_until FROM task_credentials WHERE task_id=$1 AND id=$2`,
		taskID, credID).Scan(&health, &cooldown)
	if err == sql.ErrNoRows {
		return false, "", fmt.Errorf("credential %d for task %d not found", credID, taskID)
	}
	if err != nil {
		return false, "", err
	}
	if health == "locked" {
		return false, "credential is locked", nil
	}
	if cooldown.Valid && cooldown.Time.After(now) {
		return false, "credential cooldown until " + cooldown.Time.UTC().Format(time.RFC3339), nil
	}
	return true, "", nil
}

// RecordCredentialResult updates health for one authentication attempt. Two
// consecutive 401/403 responses open a 30 minute circuit breaker; a lock signal
// freezes the credential immediately. Callers with a configured policy use
// RecordCredentialResultWithPolicy.
func (d *DB) RecordCredentialResult(taskID, credID int64, status string, now time.Time) error {
	return d.RecordCredentialResultWithPolicy(taskID, credID, status, now, DefaultCredentialPolicy)
}

// RecordCredentialResultWithPolicy is RecordCredentialResult with a caller
// supplied lockout threshold and cooldown.
func (d *DB) RecordCredentialResultWithPolicy(taskID, credID int64, status string, now time.Time, policy CredentialPolicy) error {
	switch status {
	case "ok", "auth_failed", "locked":
	default:
		return fmt.Errorf("credential result %q must be ok, auth_failed or locked", status)
	}
	policy = normalizeCredentialPolicy(policy)
	cooldownSeconds := int64(policy.Cooldown / time.Second)
	if cooldownSeconds < 1 {
		cooldownSeconds = 1
	}
	res, err := d.Exec(`UPDATE task_credentials SET
 fail_count=CASE WHEN $3='ok' THEN 0
                 WHEN $3='auth_failed' AND health<>'locked' THEN fail_count+1
                 ELSE fail_count END,
 health=CASE WHEN $3='ok' THEN 'ok'
             WHEN $3='locked' THEN 'locked'
             WHEN health='locked' THEN 'locked'
             WHEN fail_count+1 >= $5 THEN 'failed'
             ELSE health END,
 cooldown_until=CASE WHEN $3 IN ('ok','locked') THEN NULL
                     WHEN health='locked' THEN cooldown_until
                     WHEN fail_count+1 >= $5 THEN $4::timestamptz + make_interval(secs => $6)
                     ELSE cooldown_until END,
 last_verified_at=CASE WHEN $3='ok' THEN $4::timestamptz ELSE last_verified_at END,
 updated_at=now()
WHERE task_id=$1 AND id=$2`, taskID, credID, status, now, policy.LockoutThreshold, cooldownSeconds)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("credential %d for task %d not found", credID, taskID)
	}
	return nil
}

var jsonStringPattern = regexp.MustCompile(`"(?:\\.|[^"\\])*"`)

func jsonStringValues(text string) []string {
	matches := jsonStringPattern.FindAllString(text, -1)
	out := make([]string, 0, len(matches))
	for _, match := range matches {
		var value string
		if json.Unmarshal([]byte(match), &value) == nil {
			out = append(out, value)
		}
	}
	return out
}

// VerifyCredentialInSourceText requires every value to appear verbatim in the
// raw source, its URL-decoded form, or a JSON string nested in the source.
func VerifyCredentialInSourceText(sourceText string, values ...string) bool {
	if len(values) == 0 {
		return false
	}
	haystacks := []string{sourceText}
	seenHay := map[string]bool{sourceText: true}
	addHay := func(value string) {
		if !seenHay[value] {
			seenHay[value] = true
			haystacks = append(haystacks, value)
		}
	}
	for _, decode := range []func(string) (string, error){url.QueryUnescape, url.PathUnescape} {
		if decoded, err := decode(sourceText); err == nil {
			addHay(decoded)
		}
	}
	for _, nested := range jsonStringValues(sourceText) {
		addHay(nested)
	}
	for _, value := range values {
		if value == "" {
			return false
		}
		variants := []string{value}
		seen := map[string]bool{value: true}
		addVariant := func(candidate string) {
			if candidate != "" && !seen[candidate] {
				seen[candidate] = true
				variants = append(variants, candidate)
			}
		}
		for _, decode := range []func(string) (string, error){url.QueryUnescape, url.PathUnescape} {
			if decoded, err := decode(value); err == nil {
				addVariant(decoded)
			}
		}
		var unescaped string
		if json.Unmarshal([]byte(`"`+value+`"`), &unescaped) == nil {
			addVariant(unescaped)
		}
		if encoded, err := json.Marshal(value); err == nil {
			addVariant(string(encoded))
		}
		found := false
		for _, haystack := range haystacks {
			for _, variant := range variants {
				if strings.Contains(haystack, variant) {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
