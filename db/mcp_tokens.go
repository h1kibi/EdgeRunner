package db

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MCPScopeRead        = "read"
	MCPScopeTaskControl = "task_control"
	MCPScopeTaskCreate  = "task_create"

	mcpTokenPrefix = "artex_mcp_"
)

var (
	ErrMCPTokenInvalid  = errors.New("MCP 令牌参数无效")
	ErrMCPTokenNotFound = errors.New("MCP 令牌不存在")
	ErrMCPTokenExpired  = errors.New("MCP 令牌已过期")
	ErrMCPTokenRevoked  = errors.New("MCP 令牌已吊销")
)

// MCPToken 是 mcp_tokens 的元数据。TokenHash 只在内部使用，序列化时永不输出。
type MCPToken struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	TokenHash      string     `json:"-"`
	Scopes         []string   `json:"scopes"`
	AllowedTaskIDs []int64    `json:"allowed_task_ids"`
	AllowedCIDRs   []string   `json:"allowed_cidrs"`
	ExpiresAt      *time.Time `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// MCPCallAudit 是 mcp_call_audit 的一行记录；Arguments 始终先脱敏再入库。
type MCPCallAudit struct {
	ID         int64          `json:"id"`
	TokenID    int64          `json:"token_id"`
	TokenName  string         `json:"token_name"`
	Tool       string         `json:"tool"`
	TaskID     int64          `json:"task_id"`
	Arguments  map[string]any `json:"arguments"`
	Allowed    bool           `json:"allowed"`
	Status     string         `json:"status"`
	Error      string         `json:"error"`
	DurationMs int64          `json:"duration_ms"`
	SourceIP   string         `json:"source_ip"`
	CreatedAt  time.Time      `json:"created_at"`
}

const mcpTokenCols = `id, name, scopes::text,
COALESCE(array_to_json(allowed_task_ids),'[]')::text,
COALESCE(array_to_json(allowed_cidrs),'[]')::text,
expires_at, revoked_at, last_used_at, COALESCE(created_by,''), created_at, updated_at`

// ValidMCPScope 报告 scope 是否属于允许的精确值集合。
func ValidMCPScope(scope string) bool {
	switch scope {
	case MCPScopeRead, MCPScopeTaskControl, MCPScopeTaskCreate:
		return true
	}
	return false
}

// NormalizeMCPScopes 去重并校验 scope；未知值直接拒绝。
func NormalizeMCPScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w：scopes 不能为空", ErrMCPTokenInvalid)
	}
	out := make([]string, 0, len(scopes))
	seen := map[string]bool{}
	for _, raw := range scopes {
		scope := strings.ToLower(strings.TrimSpace(raw))
		if !ValidMCPScope(scope) {
			return nil, fmt.Errorf("%w：不支持的 scope %q（仅允许 read、task_control、task_create）", ErrMCPTokenInvalid, raw)
		}
		if seen[scope] {
			continue
		}
		seen[scope] = true
		out = append(out, scope)
	}
	return out, nil
}

func validateMCPTokenName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("%w：名称不能为空", ErrMCPTokenInvalid)
	}
	if !utf8.ValidString(name) {
		return "", fmt.Errorf("%w：名称不是合法 UTF-8", ErrMCPTokenInvalid)
	}
	if utf8.RuneCountInString(name) > 100 {
		return "", fmt.Errorf("%w：名称不能超过 100 个字符", ErrMCPTokenInvalid)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w：名称不能包含控制字符", ErrMCPTokenInvalid)
		}
	}
	return name, nil
}

func normalizeMCPAllowedTaskIDs(ids []int64) ([]int64, error) {
	out := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w：allowed_task_ids 只能包含正整数", ErrMCPTokenInvalid)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func normalizeMCPAllowedCIDRs(cidrs []string) ([]string, error) {
	out := make([]string, 0, len(cidrs))
	seen := map[string]bool{}
	for _, raw := range cidrs {
		value := strings.TrimSpace(raw)
		if value == "" {
			return nil, fmt.Errorf("%w：allowed_cidrs 不能包含空 CIDR", ErrMCPTokenInvalid)
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("%w：无效 CIDR %q", ErrMCPTokenInvalid, value)
		}
		key := network.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out, nil
}

func hashMCPToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

func generateMCPToken() (plaintext, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("生成 MCP 令牌失败：%w", err)
	}
	plaintext = mcpTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	return plaintext, hashMCPToken(plaintext), nil
}

func scanMCPToken(sc interface{ Scan(...any) error }) (*MCPToken, error) {
	var t MCPToken
	var scopes, taskIDs, cidrs string
	if err := sc.Scan(&t.ID, &t.Name, &scopes, &taskIDs, &cidrs,
		&t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	if err := decodeMCPTokenArrays(&t, scopes, taskIDs, cidrs); err != nil {
		return nil, err
	}
	return &t, nil
}

func decodeMCPTokenArrays(t *MCPToken, scopes, taskIDs, cidrs string) error {
	if err := json.Unmarshal([]byte(scopes), &t.Scopes); err != nil {
		return fmt.Errorf("解析令牌 %d scopes 失败：%w", t.ID, err)
	}
	if err := json.Unmarshal([]byte(taskIDs), &t.AllowedTaskIDs); err != nil {
		return fmt.Errorf("解析令牌 %d allowed_task_ids 失败：%w", t.ID, err)
	}
	if err := json.Unmarshal([]byte(cidrs), &t.AllowedCIDRs); err != nil {
		return fmt.Errorf("解析令牌 %d allowed_cidrs 失败：%w", t.ID, err)
	}
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	if t.AllowedTaskIDs == nil {
		t.AllowedTaskIDs = []int64{}
	}
	if t.AllowedCIDRs == nil {
		t.AllowedCIDRs = []string{}
	}
	return nil
}

// CreateMCPToken 创建令牌并返回只出现一次的明文。数据库只保存 SHA-256 十六进制摘要。
func (d *DB) CreateMCPToken(name string, scopes []string, allowedTaskIDs []int64, allowedCIDRs []string, expiresAt *time.Time, createdBy string) (string, *MCPToken, error) {
	if d == nil {
		return "", nil, errors.New("数据库未连接")
	}
	cleanName, err := validateMCPTokenName(name)
	if err != nil {
		return "", nil, err
	}
	cleanScopes, err := NormalizeMCPScopes(scopes)
	if err != nil {
		return "", nil, err
	}
	taskIDs, err := normalizeMCPAllowedTaskIDs(allowedTaskIDs)
	if err != nil {
		return "", nil, err
	}
	cidrs, err := normalizeMCPAllowedCIDRs(allowedCIDRs)
	if err != nil {
		return "", nil, err
	}
	plaintext, hash, err := generateMCPToken()
	if err != nil {
		return "", nil, err
	}
	scopesJSON, err := json.Marshal(cleanScopes)
	if err != nil {
		return "", nil, err
	}
	row := d.QueryRow(`INSERT INTO mcp_tokens
(name, token_hash, scopes, allowed_task_ids, allowed_cidrs, expires_at, created_by)
VALUES ($1, $2, $3::jsonb, $4::bigint[], $5::text[], $6, $7)
RETURNING `+mcpTokenCols,
		cleanName, hash, string(scopesJSON), taskIDs, cidrs, expiresAt, strings.TrimSpace(createdBy))
	tok, err := scanMCPToken(row)
	if err != nil {
		return "", nil, err
	}
	tok.TokenHash = hash
	return plaintext, tok, nil
}

// ListMCPTokens 返回令牌元数据（按 id 排序），不包含摘要或明文。
func (d *DB) ListMCPTokens() ([]*MCPToken, error) {
	if d == nil {
		return nil, errors.New("数据库未连接")
	}
	rows, err := d.Query(`SELECT ` + mcpTokenCols + ` FROM mcp_tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*MCPToken, 0)
	for rows.Next() {
		tok, err := scanMCPToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

// AuthenticateMCPToken 按 SHA-256 摘要查找令牌，拒绝已吊销/已过期令牌并更新 last_used_at。
func (d *DB) AuthenticateMCPToken(plaintext string) (*MCPToken, error) {
	if d == nil {
		return nil, errors.New("数据库未连接")
	}
	plaintext = strings.TrimSpace(plaintext)
	if plaintext == "" {
		return nil, ErrMCPTokenInvalid
	}
	hash := hashMCPToken(plaintext)
	var stored string
	var tok MCPToken
	var scopes, taskIDs, cidrs string
	err := d.QueryRow(`SELECT token_hash, `+mcpTokenCols+` FROM mcp_tokens WHERE token_hash=$1`, hash).Scan(
		&stored, &tok.ID, &tok.Name, &scopes, &taskIDs, &cidrs,
		&tok.ExpiresAt, &tok.RevokedAt, &tok.LastUsedAt, &tok.CreatedBy, &tok.CreatedAt, &tok.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMCPTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(hash)) != 1 {
		return nil, ErrMCPTokenInvalid
	}
	if err := decodeMCPTokenArrays(&tok, scopes, taskIDs, cidrs); err != nil {
		return nil, err
	}
	tok.TokenHash = stored
	if tok.RevokedAt != nil {
		return nil, ErrMCPTokenRevoked
	}
	if tok.ExpiresAt != nil && !tok.ExpiresAt.After(time.Now()) {
		return nil, ErrMCPTokenExpired
	}
	var used time.Time
	if err := d.QueryRow(`UPDATE mcp_tokens SET last_used_at=now()
WHERE id=$1 AND revoked_at IS NULL RETURNING last_used_at`, tok.ID).Scan(&used); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrMCPTokenRevoked
		}
		return nil, err
	}
	tok.LastUsedAt = &used
	return &tok, nil
}

// RevokeMCPToken 幂等吊销令牌；已吊销的令牌保留第一次吊销时间。
func (d *DB) RevokeMCPToken(id int64) (*MCPToken, error) {
	if d == nil {
		return nil, errors.New("数据库未连接")
	}
	if id <= 0 {
		return nil, ErrMCPTokenNotFound
	}
	tok, err := scanMCPToken(d.QueryRow(`UPDATE mcp_tokens SET revoked_at=COALESCE(revoked_at, now())
WHERE id=$1 RETURNING `+mcpTokenCols, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMCPTokenNotFound
	}
	if err != nil {
		return nil, err
	}
	return tok, nil
}

func sensitiveMCPKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	for _, needle := range []string{
		"password", "passwd", "secret", "token", "cookie",
		"authorization", "api_key", "apikey", "credential", "private_key",
	} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

func redactMCPValue(v any, depth int) any {
	if depth > 6 {
		return "<<max-depth>>"
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if sensitiveMCPKey(k) {
				out[k] = "***"
				continue
			}
			out[k] = redactMCPValue(val, depth+1)
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		for i, val := range x {
			if i >= 20 {
				out = append(out, fmt.Sprintf("<<%d more>>", len(x)-20))
				break
			}
			out = append(out, redactMCPValue(val, depth+1))
		}
		return out
	case string:
		runes := []rune(x)
		if len(runes) > 1024 {
			return string(runes[:1024]) + "…"
		}
		return x
	case nil, bool, float64, int, int64, json.Number:
		return x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return "<<unsupported>>"
		}
		return redactMCPValue(string(b), depth+1)
	}
}

// RedactMCPArguments 递归遮蔽参数中的密码、令牌、密钥、Cookie 等键值并截断超长字符串/数组。
func RedactMCPArguments(args map[string]any) map[string]any {
	if len(args) == 0 {
		return map[string]any{}
	}
	v, ok := redactMCPValue(args, 0).(map[string]any)
	if !ok {
		return map[string]any{}
	}
	return v
}

func truncateMCPAuditText(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

// AuditCall 写入一次 MCP 调用审计；参数在入库前递归脱敏。
func (d *DB) AuditCall(a MCPCallAudit) error {
	if d == nil {
		return errors.New("数据库未连接")
	}
	rawArgs, err := json.Marshal(RedactMCPArguments(a.Arguments))
	if err != nil {
		return fmt.Errorf("序列化审计参数失败：%w", err)
	}
	_, err = d.Exec(`INSERT INTO mcp_call_audit
(token_id, token_name, tool, task_id, arguments, allowed, status, error, duration_ms, source_ip)
VALUES (NULLIF($1::bigint, 0), $2, $3, NULLIF($4::bigint, 0), $5::jsonb, $6, $7, $8, $9, $10)`,
		a.TokenID,
		truncateMCPAuditText(a.TokenName, 100),
		truncateMCPAuditText(a.Tool, 128),
		a.TaskID,
		string(rawArgs),
		a.Allowed,
		truncateMCPAuditText(a.Status, 64),
		truncateMCPAuditText(a.Error, 2048),
		a.DurationMs,
		truncateMCPAuditText(a.SourceIP, 128),
	)
	if err != nil {
		return fmt.Errorf("写入 MCP 调用审计失败：%w", err)
	}
	return nil
}

// ListMCPAudits 返回最近的调用审计（最新在前）。
func (d *DB) ListMCPAudits(limit int) ([]*MCPCallAudit, error) {
	if d == nil {
		return nil, errors.New("数据库未连接")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT id, COALESCE(token_id,0), token_name, tool, COALESCE(task_id,0),
arguments::text, allowed, status, error, duration_ms, source_ip, created_at
FROM mcp_call_audit ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*MCPCallAudit, 0)
	for rows.Next() {
		a := &MCPCallAudit{}
		var argsJSON string
		if err := rows.Scan(&a.ID, &a.TokenID, &a.TokenName, &a.Tool, &a.TaskID,
			&argsJSON, &a.Allowed, &a.Status, &a.Error, &a.DurationMs, &a.SourceIP, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Arguments = map[string]any{}
		if strings.TrimSpace(argsJSON) != "" {
			_ = json.Unmarshal([]byte(argsJSON), &a.Arguments)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
