package db

import (
	"database/sql"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrTaskSessionNotFound = errors.New("会话不存在")
	ErrTaskSessionInvalid  = errors.New("会话参数不合法")
)

const (
	TaskSessionStateActive      = "active"
	TaskSessionStateExpired     = "expired"
	TaskSessionStateInvalidated = "invalidated"
)

// TaskSession is operator-injected login session metadata for one task. Cookie
// contents live only in the task cookie file; the row keeps its relative path.
type TaskSession struct {
	ID           int64      `json:"id"`
	TaskID       int64      `json:"task_id"`
	Name         string     `json:"name"`
	Role         string     `json:"role"`
	Tenant       string     `json:"tenant"`
	CredentialID *int64     `json:"credential_id"`
	ExpiresAt    *time.Time `json:"expires_at"`
	State        string     `json:"state"`
	CookieFile   string     `json:"cookie_file"`
	Operator     string     `json:"operator"`
	Reason       string     `json:"reason"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

const taskSessionCols = `id, task_id, name, role, tenant, credential_id, expires_at,
 state, cookie_file, operator, reason, last_used_at, created_at, updated_at`

var taskSessionNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidateTaskSessionName matches the session names accepted by sanitizeSession,
// excluding the stateless "none" marker so every session row maps to a cookie file.
func ValidateTaskSessionName(name string) error {
	if name == "" {
		return fmt.Errorf("%w：会话名称不能为空", ErrTaskSessionInvalid)
	}
	if len(name) > 64 {
		return fmt.Errorf("%w：会话名称不能超过 64 个字符", ErrTaskSessionInvalid)
	}
	if strings.EqualFold(name, "none") {
		return fmt.Errorf("%w：会话名称不能使用 none", ErrTaskSessionInvalid)
	}
	if !taskSessionNamePattern.MatchString(name) {
		return fmt.Errorf("%w：会话名称仅允许字母、数字、下划线和连字符", ErrTaskSessionInvalid)
	}
	return nil
}

func validateTaskSessionCookieFile(file string) error {
	if file == "" {
		return nil
	}
	if strings.ContainsAny(file, "\\\x00\r\n") || strings.HasPrefix(file, "/") {
		return fmt.Errorf("%w：Cookie 文件路径不合法", ErrTaskSessionInvalid)
	}
	clean := path.Clean(file)
	if clean != file || !strings.HasPrefix(clean, "cookies/") || !strings.HasSuffix(clean, ".cookies") {
		return fmt.Errorf("%w：Cookie 文件必须位于任务目录 cookies/ 下", ErrTaskSessionInvalid)
	}
	if strings.Contains(clean[len("cookies/"):], "/") || len(clean) > 200 {
		return fmt.Errorf("%w：Cookie 文件路径不合法", ErrTaskSessionInvalid)
	}
	return nil
}

func normalizeTaskSession(in TaskSession) (TaskSession, error) {
	if in.TaskID <= 0 {
		return TaskSession{}, fmt.Errorf("%w：缺少任务 ID", ErrTaskSessionInvalid)
	}
	in.Name = strings.TrimSpace(in.Name)
	if err := ValidateTaskSessionName(in.Name); err != nil {
		return TaskSession{}, err
	}
	in.Role = strings.TrimSpace(in.Role)
	in.Tenant = strings.TrimSpace(in.Tenant)
	in.Operator = strings.TrimSpace(in.Operator)
	in.Reason = strings.TrimSpace(in.Reason)
	in.CookieFile = strings.TrimSpace(in.CookieFile)
	for label, value := range map[string]string{
		"角色": in.Role, "租户": in.Tenant, "操作者": in.Operator, "原因": in.Reason,
	} {
		limit := 1000
		if label != "原因" {
			limit = 200
		}
		if label == "角色" {
			limit = 100
		}
		if utf8.RuneCountInString(value) > limit {
			return TaskSession{}, fmt.Errorf("%w：%s不能超过 %d 个字符", ErrTaskSessionInvalid, label, limit)
		}
	}
	if in.CredentialID != nil && *in.CredentialID <= 0 {
		return TaskSession{}, fmt.Errorf("%w：credential_id 不合法", ErrTaskSessionInvalid)
	}
	if err := validateTaskSessionCookieFile(in.CookieFile); err != nil {
		return TaskSession{}, err
	}
	return in, nil
}

func validTaskSessionName(name string) error {
	return ValidateTaskSessionName(strings.TrimSpace(name))
}

func scanTaskSessionRaw(sc interface{ Scan(...any) error }) (TaskSession, error) {
	var s TaskSession
	var credentialID sql.NullInt64
	var expiresAt, lastUsedAt sql.NullTime
	err := sc.Scan(&s.ID, &s.TaskID, &s.Name, &s.Role, &s.Tenant, &credentialID,
		&expiresAt, &s.State, &s.CookieFile, &s.Operator, &s.Reason, &lastUsedAt,
		&s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return TaskSession{}, err
	}
	s.CredentialID = nullableInt64(credentialID)
	s.ExpiresAt = nullableTime(expiresAt)
	s.LastUsedAt = nullableTime(lastUsedAt)
	return s, nil
}

func effectiveTaskSessionState(stored string, expiresAt *time.Time, now time.Time) string {
	if stored == TaskSessionStateInvalidated {
		return TaskSessionStateInvalidated
	}
	if expiresAt != nil && !expiresAt.After(now) {
		return TaskSessionStateExpired
	}
	return TaskSessionStateActive
}

func withEffectiveTaskSessionState(s TaskSession, now time.Time) TaskSession {
	s.State = effectiveTaskSessionState(s.State, s.ExpiresAt, now)
	return s
}

func taskSessionAuditLine(s TaskSession) string {
	credential := "无"
	if s.CredentialID != nil {
		credential = fmt.Sprintf("#%d", *s.CredentialID)
	}
	expires := "无"
	if s.ExpiresAt != nil {
		expires = s.ExpiresAt.UTC().Format(time.RFC3339)
	}
	text := func(value string) string {
		if strings.TrimSpace(value) == "" {
			return "未填"
		}
		return value
	}
	return fmt.Sprintf("会话 %s：角色=%s 租户=%s 凭据=%s 有效期=%s 状态=%s Cookie文件=%s",
		s.Name, text(s.Role), text(s.Tenant), credential, expires, s.State, text(s.CookieFile))
}

// UpsertTaskSession creates or updates session metadata and records a policy
// audit entry. Existing state is preserved unless in.State explicitly asks for
// active; use UpsertTaskSessionWithAudit when a new cookie reactivates a session.
func (d *DB) UpsertTaskSession(in TaskSession) (TaskSession, error) {
	reactivate := strings.EqualFold(strings.TrimSpace(in.State), TaskSessionStateActive)
	return d.UpsertTaskSessionWithAudit(in, reactivate, in.Operator, in.Reason)
}

// UpsertTaskSessionWithAudit updates metadata and, when reactivate is true,
// returns the session to active (a freshly injected cookie replaces an older
// invalidated one). The audit record never contains cookie values.
func (d *DB) UpsertTaskSessionWithAudit(in TaskSession, reactivate bool, operator, reason string) (TaskSession, error) {
	if d == nil {
		return TaskSession{}, errors.New("database unavailable")
	}
	in, err := normalizeTaskSession(in)
	if err != nil {
		return TaskSession{}, err
	}
	op := strings.TrimSpace(operator)
	if op == "" {
		op = in.Operator
	}
	if op == "" {
		op = "console"
	}
	reason = strings.TrimSpace(reason)
	auditReason := reason
	if auditReason == "" {
		auditReason = "操作者更新登录会话"
	}
	tx, err := d.DB.Begin()
	if err != nil {
		return TaskSession{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	var taskExists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, in.TaskID).Scan(&taskExists); err != nil {
		return TaskSession{}, err
	}
	if !taskExists {
		return TaskSession{}, fmt.Errorf("%w：任务不存在或已归档", ErrTaskSessionInvalid)
	}
	if in.CredentialID != nil {
		var credentialExists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_credentials WHERE task_id=$1 AND id=$2)`,
			in.TaskID, *in.CredentialID).Scan(&credentialExists); err != nil {
			return TaskSession{}, err
		}
		if !credentialExists {
			return TaskSession{}, fmt.Errorf("%w：凭据不存在或不属于该任务", ErrTaskSessionInvalid)
		}
	}

	now := time.Now()
	existing, err := scanTaskSessionRaw(tx.QueryRow(`SELECT `+taskSessionCols+`
FROM task_sessions WHERE task_id=$1 AND name=$2 FOR UPDATE`, in.TaskID, in.Name))
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return TaskSession{}, err
	}
	cookieFile := in.CookieFile
	if cookieFile == "" {
		if found {
			cookieFile = existing.CookieFile
		}
		if cookieFile == "" {
			cookieFile = "cookies/" + in.Name + ".cookies"
		}
	}
	if err := validateTaskSessionCookieFile(cookieFile); err != nil {
		return TaskSession{}, err
	}
	storedState := TaskSessionStateActive
	if found && !reactivate {
		storedState = existing.State
	}

	var afterRaw TaskSession
	if found {
		afterRaw, err = scanTaskSessionRaw(tx.QueryRow(`UPDATE task_sessions SET
 role=$3, tenant=$4, credential_id=$5, expires_at=$6, state=$7, cookie_file=$8,
 operator=$9, reason=$10, updated_at=now()
WHERE task_id=$1 AND name=$2
RETURNING `+taskSessionCols,
			in.TaskID, in.Name, in.Role, in.Tenant, in.CredentialID, in.ExpiresAt, storedState,
			cookieFile, op, reason))
	} else {
		afterRaw, err = scanTaskSessionRaw(tx.QueryRow(`INSERT INTO task_sessions(
 task_id, name, role, tenant, credential_id, expires_at, state, cookie_file, operator, reason)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
RETURNING `+taskSessionCols,
			in.TaskID, in.Name, in.Role, in.Tenant, in.CredentialID, in.ExpiresAt,
			TaskSessionStateActive, cookieFile, op, reason))
	}
	if err != nil {
		return TaskSession{}, err
	}
	after := withEffectiveTaskSessionState(afterRaw, now)
	before := []string{}
	if found {
		before = append(before, taskSessionAuditLine(withEffectiveTaskSessionState(existing, now)))
	}
	if _, err := recordTaskPolicyChange(tx, in.TaskID, "session_inventory", op, auditReason,
		before, []string{taskSessionAuditLine(after)}); err != nil {
		return TaskSession{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskSession{}, err
	}
	return after, nil
}

// GetTaskSession returns one task-scoped session with expired derived from
// expires_at. A missing row returns ErrTaskSessionNotFound.
func (d *DB) GetTaskSession(taskID int64, name string) (*TaskSession, error) {
	if d == nil {
		return nil, errors.New("database unavailable")
	}
	if taskID <= 0 {
		return nil, fmt.Errorf("%w：缺少任务 ID", ErrTaskSessionInvalid)
	}
	name = strings.TrimSpace(name)
	if err := validTaskSessionName(name); err != nil {
		return nil, err
	}
	session, err := scanTaskSessionRaw(d.QueryRow(`SELECT `+taskSessionCols+`
FROM task_sessions WHERE task_id=$1 AND name=$2`, taskID, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	session = withEffectiveTaskSessionState(session, time.Now())
	return &session, nil
}

// ListTaskSessions returns all operator session metadata for one task. Cookie
// file contents are never read here.
func (d *DB) ListTaskSessions(taskID int64) ([]TaskSession, error) {
	out := []TaskSession{}
	if d == nil || taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT `+taskSessionCols+`
FROM task_sessions WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	for rows.Next() {
		session, err := scanTaskSessionRaw(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, withEffectiveTaskSessionState(session, now))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// InvalidateTaskSession marks the metadata invalidated and records operator and
// reason in the task audit trail. The caller removes the cookie file so later
// http_request/curl calls cannot keep using it.
func (d *DB) InvalidateTaskSession(taskID int64, name, operator, reason string) (TaskSession, error) {
	if d == nil {
		return TaskSession{}, errors.New("database unavailable")
	}
	if taskID <= 0 {
		return TaskSession{}, fmt.Errorf("%w：缺少任务 ID", ErrTaskSessionInvalid)
	}
	name = strings.TrimSpace(name)
	if err := validTaskSessionName(name); err != nil {
		return TaskSession{}, err
	}
	op := strings.TrimSpace(operator)
	if op == "" {
		op = "console"
	}
	reason = strings.TrimSpace(reason)
	auditReason := reason
	if auditReason == "" {
		auditReason = "操作者使登录会话失效"
	}
	tx, err := d.DB.Begin()
	if err != nil {
		return TaskSession{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	now := time.Now()
	beforeRaw, err := scanTaskSessionRaw(tx.QueryRow(`SELECT `+taskSessionCols+`
FROM task_sessions WHERE task_id=$1 AND name=$2 FOR UPDATE`, taskID, name))
	if errors.Is(err, sql.ErrNoRows) {
		return TaskSession{}, ErrTaskSessionNotFound
	}
	if err != nil {
		return TaskSession{}, err
	}
	afterRaw, err := scanTaskSessionRaw(tx.QueryRow(`UPDATE task_sessions SET
 state=$3, operator=$4, reason=$5, updated_at=now()
WHERE task_id=$1 AND name=$2
RETURNING `+taskSessionCols, taskID, name, TaskSessionStateInvalidated, op, reason))
	if err != nil {
		return TaskSession{}, err
	}
	after := withEffectiveTaskSessionState(afterRaw, now)
	before := withEffectiveTaskSessionState(beforeRaw, now)
	if _, err := recordTaskPolicyChange(tx, taskID, "session_invalidate", op, auditReason,
		[]string{taskSessionAuditLine(before)}, []string{taskSessionAuditLine(after)}); err != nil {
		return TaskSession{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskSession{}, err
	}
	return after, nil
}

// DeleteTaskSession removes one task-scoped session row. Cookie file removal is
// handled by the server owner of the task directory.
func (d *DB) DeleteTaskSession(taskID int64, name string) (bool, error) {
	if d == nil || taskID <= 0 {
		return false, nil
	}
	name = strings.TrimSpace(name)
	if err := validTaskSessionName(name); err != nil {
		return false, err
	}
	res, err := d.Exec(`DELETE FROM task_sessions WHERE task_id=$1 AND name=$2`, taskID, name)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// TouchTaskSessionLastUsed updates the optional usage timestamp. A missing row
// is not an error: tools may use sessions without operator metadata.
func (d *DB) TouchTaskSessionLastUsed(taskID int64, name string) error {
	if d == nil || taskID <= 0 {
		return nil
	}
	name = strings.TrimSpace(name)
	if validTaskSessionName(name) != nil {
		return nil
	}
	_, err := d.Exec(`UPDATE task_sessions SET last_used_at=now()
WHERE task_id=$1 AND name=$2`, taskID, name)
	return err
}
