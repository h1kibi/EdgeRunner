package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/vault"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/crypto/ssh"
)

// CredentialService is the task-scoped encrypted credential ledger seen from the
// agent package. Implementations live in server; agent never imports it.
type CredentialService interface {
	List(taskID int64) ([]db.TaskCredential, error)
	Get(taskID, credID int64) (*db.TaskCredential, error)
	// Decrypt returns the plaintext secret and its metadata. Callers must never
	// put the plaintext into a tool result, activity or report.
	Decrypt(taskID, credID int64) (string, *db.TaskCredential, error)
	// StoreCandidate encrypts and upserts one verified credential.
	StoreCandidate(taskID int64, in db.TaskCredential, plaintext string) (db.TaskCredential, error)
	// AddReferenced derives a credential from an existing activity's text after
	// verbatim verification. The model never supplies the plaintext.
	AddReferenced(ctx context.Context, taskID int64, in db.TaskCredential, sourceActivityID int64) (db.TaskCredential, error)
	CheckBreaker(taskID, credID int64, now time.Time) (bool, string, error)
	RecordResult(taskID, credID int64, status string, now time.Time) error
}

func (t *ToolSet) credentialList() actool.CoreTool {
	return readTool("credential_list",
		"列出本任务账本中的凭据元数据：id、角色、类型、用户名、口令提示、登录地址、协议、健康状态与最近验证时间。永不返回明文秘密。",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.creds == nil {
				return actool.Errorf("credential_list 需要任务凭据服务；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("credential_list 需要任务上下文"), nil
			}
			items, err := t.creds.List(t.taskID)
			if err != nil {
				return actool.Errorf("读取凭据账本失败：" + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(items))
			for _, c := range items {
				m := map[string]any{
					"credential_id": c.ID, "role": c.Role, "header_name": c.HeaderName, "kind": c.Kind,
					"username": c.Username, "secret_hint": c.SecretHint,
					"endpoint": c.Endpoint, "protocol": c.Protocol, "health": c.Health,
				}
				if c.LastVerifiedAt != nil {
					m["last_verified_at"] = c.LastVerifiedAt.UTC().Format(time.RFC3339)
				}
				if c.CooldownUntil != nil {
					m["cooldown_until"] = c.CooldownUntil.UTC().Format(time.RFC3339)
				}
				out = append(out, m)
			}
			return jsonResult(map[string]any{"credentials": out})
		})
}

// taskCredentialSummaries projects only safe metadata for the planner. It never
// decrypts secrets and never includes ciphertext.
func (t *ToolSet) taskCredentialSummaries(limit int) []map[string]any {
	if t == nil || t.creds == nil || t.taskID <= 0 || limit <= 0 {
		return nil
	}
	items, err := t.creds.List(t.taskID)
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, limit)
	for _, c := range items {
		if len(out) >= limit {
			break
		}
		out = append(out, map[string]any{
			"credential_id": c.ID, "role": c.Role, "header_name": c.HeaderName,
			"kind": c.Kind, "username": c.Username, "secret_hint": c.SecretHint,
			"endpoint": c.Endpoint, "protocol": c.Protocol, "health": c.Health,
		})
	}
	return out
}

func (t *ToolSet) credentialAdd() actool.CoreTool {
	return writeTool("credential_add",
		"登记一条凭据候选：可显式给 source_ref（activity:<id>）或 source_activity_id；省略来源时自动检索本意图最近 20 条执行步骤与产物文件，逐字核对后加密写入。不接受任何明文秘密参数。",
		obj(map[string]any{
			"source_ref":         str("来源引用，目前支持 activity:<id>"),
			"source_activity_id": idp("来源执行步骤 id"),
			"role":               str("用途角色，如 admin/db/ssh"),
			"header_name":        str("可选：该凭据注入 http_request 时使用的请求头名，如 X-API-Key / Authorization"),
			"kind":               str("类型：password/ssh_key/token/hash/totp/cookie"),
			"username":           str("登录用户名"),
			"endpoint":           str("登录地址或目标端点"),
			"protocol":           str("协议：http/https/ssh/mysql/postgres/redis/mssql"),
			"secret":             str("禁止传入；明文秘密会被直接拒绝"),
			"password":           str("禁止传入；明文秘密会被直接拒绝"),
		}, "role", "kind"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.creds == nil {
				return actool.Errorf("credential_add 需要任务凭据服务；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("credential_add 需要任务上下文"), nil
			}
			var a struct {
				SourceRef        string `json:"source_ref"`
				SourceActivityID int64  `json:"source_activity_id"`
				Role             string `json:"role"`
				HeaderName       string `json:"header_name"`
				Kind             string `json:"kind"`
				Username         string `json:"username"`
				Endpoint         string `json:"endpoint"`
				Protocol         string `json:"protocol"`
				Secret           string `json:"secret"`
				Password         string `json:"password"`
				Token            string `json:"token"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("credential_add 参数不是合法 JSON：" + err.Error()), nil
			}
			if strings.TrimSpace(a.Secret) != "" || strings.TrimSpace(a.Password) != "" || strings.TrimSpace(a.Token) != "" {
				return actool.Errorf("credential_add 不接受明文秘密；请把来源写进事实并用 record_fact 的 credential_candidates 登记"), nil
			}
			activityID := a.SourceActivityID
			if activityID <= 0 && strings.HasPrefix(strings.TrimSpace(a.SourceRef), "activity:") {
				if n, err := parseRefInt(strings.TrimPrefix(strings.TrimSpace(a.SourceRef), "activity:")); err == nil {
					activityID = n
				}
			}
			fields := credentialCaptureFields{
				Role: strings.TrimSpace(a.Role), HeaderName: strings.TrimSpace(a.HeaderName), Kind: strings.TrimSpace(a.Kind),
				Username: strings.TrimSpace(a.Username), Endpoint: strings.TrimSpace(a.Endpoint),
				Protocol: strings.TrimSpace(a.Protocol),
			}
			if activityID > 0 {
				cred, err := t.creds.AddReferenced(ctx, t.taskID, db.TaskCredential{
					Role: fields.Role, HeaderName: fields.HeaderName, Kind: fields.Kind,
					Username: fields.Username, Endpoint: fields.Endpoint,
					Protocol: fields.Protocol, Health: "unknown",
				}, activityID)
				if err != nil {
					return actool.Errorf("登记凭据失败：" + err.Error()), nil
				}
				return jsonResult(map[string]any{
					"credential_id": cred.ID, "health": cred.Health,
					"source_ref": fmt.Sprintf("activity:%d", activityID),
					"note":       "候选已加密入库；需一次真实轻量认证才会标记 ok",
				})
			}
			cred, sourceRef, err := t.autoCaptureCredential(fields)
			if err != nil {
				return actool.Errorf("自动检索凭据失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"credential_id": cred.ID, "health": cred.Health, "source_ref": sourceRef,
				"note": "未指定来源，已按最近步骤/产物逐字核对并加密入库；需一次真实轻量认证才会标记 ok",
			})
		})
}

func parseRefInt(s string) (int64, error) {
	var n int64
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("无效引用编号")
	}
	return n, nil
}

func credentialRefList(ids []int64) string {
	refs := make([]string, 0, len(ids))
	for _, id := range ids {
		refs = append(refs, "credential:"+itoa64(id))
	}
	return strings.Join(refs, ", ")
}

type sessionLoginInput struct {
	CredentialID     int64           `json:"credential_id"`
	Endpoint         string          `json:"endpoint"`
	Pivot            string          `json:"pivot"`
	Session          string          `json:"session"`
	Method           string          `json:"method"`
	UsernameField    string          `json:"username_field"`
	PasswordField    string          `json:"password_field"`
	TOTPField        string          `json:"totp_field"`
	TOTPCredentialID int64           `json:"totp_credential_id"`
	ExtraFields      json.RawMessage `json:"extra_fields"`
	TimeoutSec       int             `json:"timeout_sec"`
	InsecureTLS      bool            `json:"insecure_tls"`
	// ParsedURL lets the verified HTTP branch reuse its single URL parse.
	ParsedURL *url.URL `json:"-"`
}

func (t *ToolSet) sessionLogin() actool.CoreTool {
	return writeTool("session_login",
		"用任务账本凭据发起一次受控登录：校验 endpoint 与凭据绑定，按连续两次 401/403 熔断、成功一次标记 ok，可选 TOTP（单独的 totp_credential_id），登录得到的 Cookie 写入任务 Netscape cookie jar 供后续 http_request 复用。发送前执行出站检查与单目标尝试上限；可选经 pivot 转发。口令不出现在结果里。",
		obj(map[string]any{
			"credential_id":      idp("任务账本凭据 id"),
			"endpoint":           str("登录地址，必须与凭据的 endpoint 同主机"),
			"pivot":              str("经哪个跳板（可选）"),
			"session":            str("Cookie 会话名，默认 default"),
			"method":             str("HTTP 方法，默认 POST；不允许 GET、HEAD 或 CONNECT"),
			"username_field":     str("用户名字段名，默认 username"),
			"password_field":     str("口令字段名，默认 password"),
			"totp_field":         str("动态口令字段名；填写时配合 totp_credential_id"),
			"totp_credential_id": idp("TOTP 种子的凭据 id"),
			"extra_fields":       map[string]any{"type": "object", "description": "附加表单字段"},
			"timeout_sec":        intp("超时秒数，默认 15"),
			"insecure_tls":       map[string]any{"type": "boolean", "description": "跳过 TLS 校验"},
		}, "credential_id", "endpoint"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a sessionLoginInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("session_login 参数不是合法 JSON：" + err.Error()), nil
			}
			return t.performSessionLogin(ctx, a)
		})
}

// performSessionLogin is the typed core shared by session_login and
// credential_verify. Callers validate their own wrapper input once.
func (t *ToolSet) performSessionLogin(ctx context.Context, a sessionLoginInput) (actool.Result, error) {
	if t.creds == nil {
		return actool.Errorf("session_login 需要任务凭据服务；当前运行未配置"), nil
	}
	if t.taskID <= 0 {
		return actool.Errorf("session_login 需要任务上下文"), nil
	}
	if a.CredentialID <= 0 {
		return actool.Errorf("credential_id 必填"), nil
	}
	method := strings.ToUpper(strings.TrimSpace(a.Method))
	switch method {
	case "":
		method = http.MethodPost
	case http.MethodGet, http.MethodHead, http.MethodConnect:
		return actool.Errorf("登录方法必须通过请求体提交凭据"), nil
	}
	u := a.ParsedURL
	if u == nil {
		parsed, err := parseHTTPURL(a.Endpoint)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		u = parsed
	}
	cred, err := t.creds.Get(t.taskID, a.CredentialID)
	if err != nil {
		return actool.Errorf("读取凭据失败：" + err.Error()), nil
	}
	if cred == nil {
		return actool.Errorf("凭据不存在或不属于本任务"), nil
	}
	if err := endpointBound(cred.Endpoint, u); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	blocked, why, err := t.creds.CheckBreaker(t.taskID, a.CredentialID, time.Now())
	if err != nil {
		return actool.Errorf("检查熔断状态失败：" + err.Error()), nil
	}
	if !blocked {
		return actool.Errorf(fmt.Sprintf("本地拒绝：凭据已熔断（%s）", why)), nil
	}
	protocol := strings.ToLower(strings.TrimSpace(u.Scheme))
	if protocol == "" {
		protocol = "http"
	}
	loginHost, loginPort := u.Hostname(), 80
	if protocol == "https" {
		loginPort = 443
	}
	if p := u.Port(); p != "" {
		parsed, perr := strconv.Atoi(p)
		if perr != nil || parsed < 1 || parsed > 65535 {
			return actool.Errorf("登录目标端口无效"), nil
		}
		loginPort = parsed
	}
	limit := t.credentialAttemptLimit
	if limit <= 0 {
		limit = 5
	}
	used, err := t.credentialAttemptsUsed(a.CredentialID, loginHost, loginPort, protocol)
	if err != nil {
		return actool.Errorf("读取尝试次数失败：" + err.Error()), nil
	}
	if used >= limit {
		return actool.Errorf(fmt.Sprintf("拒绝核验：凭据 #%d 对 %s 已尝试 %d 次，达到单目标上限 %d", a.CredentialID, u.Host, used, limit)), nil
	}
	egressCheck := t.checkEgress
	if t.loginEgressCheck != nil {
		egressCheck = t.loginEgressCheck
	}
	if err := egressCheck(a.Pivot, loginHost, loginPort, u.String()); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	secret, _, err := t.creds.Decrypt(t.taskID, a.CredentialID)
	if err != nil {
		return actool.Errorf("解密凭据失败：" + err.Error()), nil
	}
	form := url.Values{}
	userField := strings.TrimSpace(a.UsernameField)
	if userField == "" {
		userField = "username"
	}
	passField := strings.TrimSpace(a.PasswordField)
	if passField == "" {
		passField = "password"
	}
	if cred.Username != "" {
		form.Set(userField, cred.Username)
	}
	form.Set(passField, secret)
	if len(a.ExtraFields) > 0 {
		var extra map[string]any
		if err := json.Unmarshal(a.ExtraFields, &extra); err != nil {
			return actool.Errorf("extra_fields 必须是 JSON 对象"), nil
		}
		for k, v := range extra {
			form.Set(k, fmt.Sprint(v))
		}
	}
	if a.TOTPCredentialID > 0 {
		seed, _, derr := t.creds.Decrypt(t.taskID, a.TOTPCredentialID)
		if derr != nil {
			return actool.Errorf("解密 TOTP 种子失败：" + derr.Error()), nil
		}
		code, terr := vault.GenerateTOTP(seed, time.Now())
		if terr != nil {
			return actool.Errorf("生成动态口令失败：" + terr.Error()), nil
		}
		field := strings.TrimSpace(a.TOTPField)
		if field == "" {
			field = "totp"
		}
		form.Set(field, code)
	}
	timeout := a.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	if timeout > 60 {
		timeout = 60
	}
	cfg := t.httpCfg
	if cfg.Proxy == "" && cfg.CACert == "" && HTTPConfigFor != nil {
		cfg = HTTPConfigFor(ctx)
	}
	if cfg.Pivots == nil {
		cfg.Pivots = t.pivots
	}
	if pivotName := strings.TrimSpace(a.Pivot); pivotName != "" {
		if cfg.Pivots == nil {
			return actool.Errorf(fmt.Sprintf("跳板 %q 不可用：当前运行未配置跳板管理器", pivotName)), nil
		}
		sess, ok := cfg.Pivots.Get(pivotName)
		if !ok || sess == nil {
			return actool.Errorf(fmt.Sprintf("跳板 %q 不存在（先用 pivot_open 或 pivot_list 查看）", pivotName)), nil
		}
		if cfg.Proxy == "" {
			return actool.Errorf("未配置录制代理，已拒绝经跳板转发登录请求"), nil
		}
		if cfg.TaskID == 0 {
			cfg.TaskID = t.taskID
		}
		if cfg.IntentID == 0 {
			cfg.IntentID = t.ownerNode
		}
		cfg.Proxy = traffic.ProxyURLWithPivot(cfg.Proxy, cfg.TaskID, cfg.IntentID, sess.Index)
	}
	session := sanitizeSession(a.Session)
	cookiePath := ""
	var jar *recordingCookieJar
	unlock := func() {}
	if cfg.CookieDir != "" && session != "none" {
		cookiePath = filepath.Join(cfg.CookieDir, session+".cookies")
		unlock = lockCookieFile(cookiePath)
		jar = newRecordingCookieJar()
		if err := jar.load(cookiePath); err != nil {
			unlock()
			return actool.Errorf("读取 Cookie 文件失败：" + err.Error()), nil
		}
	} else {
		jar = newRecordingCookieJar()
	}
	defer unlock()
	reqCtx, cancel := context.WithTimeout(withHTTPProxyURL(ctx, cfg.Proxy), time.Duration(timeout)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return actool.Errorf("构造登录请求失败"), nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", defaultHTTPUserAgent)
	}
	client := newHTTPClient(cfg, a.InsecureTLS, false, jar, "")
	resp, err := client.Do(req)
	if err != nil {
		t.recordCredentialOutcome(a.CredentialID, loginHost, loginPort, protocol, db.AttemptNetErr, "登录请求失败")
		return actool.Errorf("登录请求失败"), nil
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	out := map[string]any{
		"credential_id": a.CredentialID,
		"status":        status, "cookies_saved": jar.savedNames(),
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		t.recordCredentialOutcome(a.CredentialID, loginHost, loginPort, protocol, db.AttemptFail, fmt.Sprintf("HTTP %d", status))
		out["health"] = "auth_failed"
	case status >= 200 && status < 300:
		t.recordCredentialOutcome(a.CredentialID, loginHost, loginPort, protocol, db.AttemptOK, "")
		out["health"] = "ok"
	default:
		out["health"] = cred.Health
	}
	if cookiePath != "" {
		if err := jar.save(cookiePath); err != nil {
			out["cookie_save_error"] = err.Error()
		}
	}
	return jsonResult(out)
}

type credentialVerifyInput struct {
	CredentialID     int64           `json:"credential_id"`
	Target           string          `json:"target"`
	Protocol         string          `json:"protocol"`
	Pivot            string          `json:"pivot"`
	Username         string          `json:"username"`
	Port             int             `json:"port"`
	Database         string          `json:"database"`
	UsernameField    string          `json:"username_field"`
	PasswordField    string          `json:"password_field"`
	ExtraFields      json.RawMessage `json:"extra_fields"`
	Session          string          `json:"session"`
	TOTPField        string          `json:"totp_field"`
	TOTPCredentialID int64           `json:"totp_credential_id"`
	InsecureTLS      bool            `json:"insecure_tls"`
	TimeoutSec       int             `json:"timeout_sec"`
}

// credentialVerify is the single controlled authentication-matrix entry point.
// It resolves the protocol from the credential/target (or a unique sibling asset
// when both are absent), enforces the per-target attempt budget and the
// credential breaker, then delegates to the typed HTTP login core, performs an
// SSH handshake, or hands database targets to db_inspect. Secrets never enter
// the result.
func (t *ToolSet) credentialVerify() actool.CoreTool {
	return writeTool("credential_verify",
		"用任务账本凭据对单个目标做一次受控认证核验（HTTP 登录、SSH 握手或 mysql/postgres/redis/mssql 连通认证）。目标省略且凭据未登记 endpoint 时，从同族资产推断唯一主机与端口协议，多个候选要求显式 target。凭据熔断与单目标尝试上限生效；数据库核验交给 db_inspect 统一解密、出站检查并回写认证矩阵。仅返回状态，不返回口令。",
		obj(map[string]any{
			"credential_id":      idp("任务账本凭据 id（必填）"),
			"target":             str("目标：HTTP 用完整 URL，SSH/数据库用主机或 host:port；省略时用凭据 endpoint，再回退到同族资产推断"),
			"protocol":           map[string]any{"type": "string", "enum": []string{"auto", "http", "https", "ssh", "mysql", "postgres", "redis", "mssql"}, "description": "协议；默认按凭据元数据与目标推断"},
			"pivot":              str("经哪个跳板（可选）"),
			"username":           str("用户名；省略用凭据登记的 username"),
			"port":               intp("端口；SSH 默认 22，数据库按类型 3306/5432/6379/1433；HTTP 由 URL 决定"),
			"database":           str("数据库名；省略时取 URL 路径，再回退到 db_inspect 默认库"),
			"username_field":     str("HTTP 用户名字段名，默认 username"),
			"password_field":     str("HTTP 口令字段名，默认 password"),
			"extra_fields":       map[string]any{"type": "object", "description": "HTTP 附加表单字段"},
			"session":            str("HTTP Cookie 会话名，默认 default"),
			"totp_field":         str("HTTP 动态口令字段名"),
			"totp_credential_id": idp("HTTP TOTP 种子凭据 id"),
			"insecure_tls":       map[string]any{"type": "boolean", "description": "HTTP 跳过 TLS 校验"},
			"timeout_sec":        intp("超时秒数，默认 15，最大 60"),
		}, "credential_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.creds == nil {
				return actool.Errorf("credential_verify 需要任务凭据服务；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("credential_verify 需要任务上下文"), nil
			}
			var a credentialVerifyInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("credential_verify 参数不是合法 JSON：" + err.Error()), nil
			}
			if a.CredentialID <= 0 {
				return actool.Errorf("credential_id 必填"), nil
			}
			cred, err := t.creds.Get(t.taskID, a.CredentialID)
			if err != nil {
				return actool.Errorf("读取凭据失败：" + err.Error()), nil
			}
			if cred == nil {
				return actool.Errorf("凭据不存在或不属于本任务"), nil
			}
			allowed, why, err := t.creds.CheckBreaker(t.taskID, a.CredentialID, time.Now())
			if err != nil {
				return actool.Errorf("检查凭据熔断状态失败：" + err.Error()), nil
			}
			if !allowed {
				return actool.Errorf("凭据已熔断：" + why), nil
			}
			target := strings.TrimSpace(a.Target)
			if target == "" {
				target = strings.TrimSpace(cred.Endpoint)
			}
			protocol := normalizeVerifyProtocol(strings.TrimSpace(a.Protocol))
			if protocol == "" || protocol == "auto" {
				protocol = normalizeVerifyProtocol(strings.TrimSpace(cred.Protocol))
			}
			var inferred *inferredCredentialTarget
			if target == "" {
				ep, ierr := t.inferCredentialTarget(cred)
				if ierr != nil {
					return actool.Errorf(ierr.Error()), nil
				}
				inferred = &ep
				if protocol == "" || protocol == "auto" {
					protocol = ep.protocol
				}
				target = ep.targetForProtocol(protocol)
			}
			if protocol == "" || protocol == "auto" {
				protocol = inferProtocolFromTarget(target)
			}
			protocol = normalizeVerifyProtocol(protocol)
			if protocol == "" {
				protocol = "ssh"
			}
			if inferred != nil {
				t.seedCredentialUntested(a.CredentialID, inferred.host, inferred.port, credentialMatrixProtocol(protocol, target))
			}
			limit := t.credentialAttemptLimit
			if limit <= 0 {
				limit = 5
			}

			switch protocol {
			case "http", "https":
				return t.verifyCredentialHTTP(ctx, a, target)

			case "ssh":
				return t.verifyCredentialSSH(ctx, cred, a, target, limit)

			case "mysql", "postgres", "redis", "mssql":
				return t.verifyCredentialDB(ctx, cred, a, target, protocol, limit)
			default:
				return actool.Errorf(fmt.Sprintf("不支持的核验协议：%s（可用 auto/http/https/ssh/mysql/postgres/redis/mssql）", protocol)), nil
			}
		})
}

func (t *ToolSet) verifyCredentialHTTP(ctx context.Context, a credentialVerifyInput, target string) (actool.Result, error) {
	u, err := parseHTTPURL(target)
	if err != nil {
		return actool.Errorf("HTTP 核验目标无效：" + err.Error()), nil
	}
	return t.performSessionLogin(ctx, sessionLoginInput{
		CredentialID:     a.CredentialID,
		Endpoint:         u.String(),
		Pivot:            a.Pivot,
		Session:          a.Session,
		UsernameField:    a.UsernameField,
		PasswordField:    a.PasswordField,
		ExtraFields:      a.ExtraFields,
		TOTPField:        a.TOTPField,
		TOTPCredentialID: a.TOTPCredentialID,
		TimeoutSec:       a.TimeoutSec,
		InsecureTLS:      a.InsecureTLS,
		ParsedURL:        u,
	})
}

func (t *ToolSet) verifyCredentialSSH(ctx context.Context, cred *db.TaskCredential, a credentialVerifyInput, target string, limit int) (actool.Result, error) {
	var host string
	var port int
	if u, err := url.Parse(target); err == nil && u.Scheme != "" && u.Hostname() != "" {
		host = u.Hostname()
		port = 22
		if p := u.Port(); p != "" {
			parsed, perr := strconv.Atoi(p)
			if perr != nil || parsed < 1 || parsed > 65535 {
				return actool.Errorf("SSH 核验目标端口无效"), nil
			}
			port = parsed
		}
	} else {
		var err error
		host, port, err = hostPort(target, a.Port, 22)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	if a.Port > 0 {
		port = a.Port
	}
	username := strings.TrimSpace(a.Username)
	if username == "" {
		username = strings.TrimSpace(cred.Username)
	}
	if username == "" {
		return actool.Errorf("SSH 核验需要 username（凭据未登记用户名）"), nil
	}
	used, err := t.credentialAttemptsUsed(a.CredentialID, host, port, "ssh")
	if err != nil {
		return actool.Errorf("读取尝试次数失败：" + err.Error()), nil
	}
	if used >= limit {
		return actool.Errorf(fmt.Sprintf("拒绝核验：凭据 #%d 对 %s:%d 已尝试 %d 次，达到单目标上限 %d", a.CredentialID, host, port, used, limit)), nil
	}
	secret, _, err := t.creds.Decrypt(t.taskID, a.CredentialID)
	if err != nil {
		return actool.Errorf("解密凭据失败：" + err.Error()), nil
	}
	timeout := a.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	if timeout > 60 {
		timeout = 60
	}
	pivotName := strings.TrimSpace(a.Pivot)
	if err := t.checkEgress(pivotName, host, port, ""); err != nil {
		t.recordCredentialOutcome(a.CredentialID, host, port, "ssh", db.AttemptNetErr, err.Error())
		return actool.Errorf("credential_verify 被出站检查拒绝：" + err.Error()), nil
	}
	keyAuth := strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN")
	client, allowedMethods, err := t.verifySSHCredential(ctx, pivotName, host, port, username, secret, time.Duration(timeout)*time.Second)
	if err != nil {
		status, detail := classifySSHFailureWithMethods(err, allowedMethods, !keyAuth, keyAuth)
		t.recordCredentialOutcome(a.CredentialID, host, port, "ssh", status, detail)
		return actool.Errorf("SSH 认证核验失败：" + err.Error()), nil
	}
	_ = client.Close()
	t.recordCredentialOutcome(a.CredentialID, host, port, "ssh", db.AttemptOK, "")
	return jsonResult(map[string]any{
		"credential_id": a.CredentialID,
		"protocol":      "ssh",
		"target":        net.JoinHostPort(host, strconv.Itoa(port)),
		"username":      username,
		"status":        db.AttemptOK,
		"health":        "ok",
	})
}

// verifySSHCredential performs one SSH handshake with a verified secret. The
// caller owns the outbound gate and result writeback.
func (t *ToolSet) verifySSHCredential(ctx context.Context, pivotName, host string, port int, username, secret string, timeout time.Duration) (*ssh.Client, []string, error) {
	var password string
	var privateKey []byte
	if strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN") {
		privateKey = []byte(secret)
	} else {
		password = secret
	}
	auth, err := sshAuthMethods(password, privateKey)
	if err != nil {
		return nil, nil, err
	}
	client, _, allowedMethods, err := t.sshClient(ctx, pivotName, host, port, username, timeout, auth)
	return client, allowedMethods, err
}

// inferredCredentialTarget is one concrete host/port/protocol candidate derived
// from a sibling asset when the credential itself names no endpoint.
type inferredCredentialTarget struct {
	host     string
	port     int
	protocol string
}

func (e inferredCredentialTarget) targetForProtocol(protocol string) string {
	switch protocol {
	case "http", "https":
		return protocol + "://" + net.JoinHostPort(e.host, strconv.Itoa(e.port))
	default:
		return net.JoinHostPort(e.host, strconv.Itoa(e.port))
	}
}

// inferCredentialTarget resolves a target from the credential's sibling assets
// in the component-fingerprint match list. Exactly one host/port/protocol
// candidate is accepted; zero or several are explainable refusals that require
// an explicit target.
func (t *ToolSet) inferCredentialTarget(cred *db.TaskCredential) (inferredCredentialTarget, error) {
	if t.as == nil || t.taskID <= 0 {
		return inferredCredentialTarget{}, fmt.Errorf("目标为空且凭据未登记 endpoint；当前缺少资产账本，无法推断同族目标，请显式提供 target")
	}
	ids := credentialMatchTargetIDs(t.credentialMatches(), cred.ID)
	if len(ids) == 0 {
		return inferredCredentialTarget{}, fmt.Errorf("目标为空且凭据未登记 endpoint；未找到本凭据的同族目标资产，请显式提供 target")
	}
	assets, err := t.as.GetByIDs(ids)
	if err != nil {
		return inferredCredentialTarget{}, fmt.Errorf("读取同族目标资产失败：%v", err)
	}
	seen := map[string]inferredCredentialTarget{}
	order := make([]string, 0, len(assets))
	for _, asset := range assets {
		for _, candidate := range assetEndpointCandidates(asset) {
			key := candidate.host + "|" + strconv.Itoa(candidate.port) + "|" + candidate.protocol
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = candidate
			order = append(order, key)
		}
	}
	switch len(order) {
	case 0:
		return inferredCredentialTarget{}, fmt.Errorf("目标为空且凭据未登记 endpoint；同族资产没有可识别的端口协议，请显式提供 target 与 protocol")
	case 1:
		return seen[order[0]], nil
	default:
		parts := make([]string, 0, len(order))
		for _, key := range order {
			ep := seen[key]
			parts = append(parts, net.JoinHostPort(ep.host, strconv.Itoa(ep.port))+"（"+ep.protocol+"）")
		}
		sort.Strings(parts)
		return inferredCredentialTarget{}, fmt.Errorf("目标为空且凭据未登记 endpoint；发现 %d 个同族目标（%s），请显式提供 target", len(parts), strings.Join(parts, "、"))
	}
}

func credentialMatchTargetIDs(matches []map[string]any, credID int64) []int64 {
	for _, match := range matches {
		id, _ := match["credential_id"].(int64)
		if id != credID {
			continue
		}
		switch ids := match["target_asset_ids"].(type) {
		case []int64:
			return ids
		case []any:
			out := make([]int64, 0, len(ids))
			for _, raw := range ids {
				if n, ok := raw.(int64); ok {
					out = append(out, n)
				}
			}
			return out
		}
	}
	return nil
}

func assetEndpointCandidates(asset *db.Asset) []inferredCredentialTarget {
	if asset == nil {
		return nil
	}
	host := strings.TrimSpace(asset.Domain)
	if host == "" {
		host = strings.TrimSpace(asset.IP)
	}
	if host == "" {
		return nil
	}
	seen := map[string]bool{}
	out := make([]inferredCredentialTarget, 0, 3)
	add := func(host string, port int, service string) {
		host = strings.TrimSpace(host)
		if host == "" || port < 1 || port > 65535 {
			return
		}
		protocol := normalizeServiceProtocol(service, port)
		if protocol == "" {
			return
		}
		key := host + "|" + strconv.Itoa(port) + "|" + protocol
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, inferredCredentialTarget{host: host, port: port, protocol: protocol})
	}
	if u, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil && u.Hostname() != "" && u.Scheme != "" {
		port := defaultPortForProtocol(u.Scheme)
		if text := u.Port(); text != "" {
			if n, err := strconv.Atoi(text); err == nil {
				port = n
			}
		}
		add(u.Hostname(), port, u.Scheme)
	}
	if asset.Port != nil {
		add(host, *asset.Port, asset.ServiceName)
	}
	for _, open := range asset.OpenPorts {
		add(host, intValue(open["port"]), stringValue(open["service"]))
	}
	return out
}

func normalizeServiceProtocol(service string, port int) string {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "http":
		if port == 443 {
			return "https"
		}
		return "http"
	case "https", "ssh", "mysql", "redis", "mssql":
		return strings.ToLower(strings.TrimSpace(service))
	case "postgres", "postgresql":
		return "postgres"
	case "sqlserver":
		return "mssql"
	}
	return protocolForPort(port)
}

func protocolForPort(port int) string {
	switch port {
	case 80:
		return "http"
	case 443:
		return "https"
	case 22:
		return "ssh"
	case 3306:
		return "mysql"
	case 5432:
		return "postgres"
	case 6379:
		return "redis"
	case 1433:
		return "mssql"
	}
	return ""
}

func defaultPortForProtocol(protocol string) int {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "http":
		return 80
	case "https":
		return 443
	case "ssh":
		return 22
	case "mysql":
		return 3306
	case "postgres", "postgresql":
		return 5432
	case "redis":
		return 6379
	case "mssql", "sqlserver":
		return 1433
	}
	return 0
}

func normalizeVerifyProtocol(protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "postgresql":
		return "postgres"
	case "sqlserver":
		return "mssql"
	default:
		return strings.ToLower(strings.TrimSpace(protocol))
	}
}

// inferProtocolFromTarget reads the protocol from a URL scheme or a known
// service port; unknown host-only targets keep the historical SSH default.
func inferProtocolFromTarget(target string) string {
	value := strings.TrimSpace(target)
	if value == "" {
		return ""
	}
	if u, err := url.Parse(value); err == nil && u.Hostname() != "" && u.Scheme != "" {
		if protocol := normalizeServiceProtocol(u.Scheme, defaultPortForProtocol(u.Scheme)); protocol != "" {
			return protocol
		}
	}
	if host, text, err := net.SplitHostPort(value); err == nil && host != "" {
		if port, err := strconv.Atoi(text); err == nil {
			if protocol := protocolForPort(port); protocol != "" {
				return protocol
			}
		}
	}
	return "ssh"
}

func credentialMatrixProtocol(protocol, target string) string {
	switch protocol {
	case "http", "https":
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), "https://") {
			return "https"
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), "http://") {
			return "http"
		}
	}
	return protocol
}

// verifyCredentialDB delegates database authentication to db_inspect so the
// outbound gate, credential decryption and matrix writeback stay in one place.
// The original db_inspect error is returned unchanged after it records the
// net_err/auth_fail cell.
func (t *ToolSet) verifyCredentialDB(ctx context.Context, cred *db.TaskCredential, a credentialVerifyInput, target, kind string, limit int) (actool.Result, error) {
	host, port, database, err := databaseTarget(target, kind, a.Port)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if explicit := strings.TrimSpace(a.Database); explicit != "" {
		database = explicit
	}
	used, err := t.credentialAttemptsUsed(a.CredentialID, host, port, kind)
	if err != nil {
		return actool.Errorf("读取尝试次数失败：" + err.Error()), nil
	}
	if used >= limit {
		return actool.Errorf(fmt.Sprintf("拒绝核验：凭据 #%d 对 %s:%d 已尝试 %d 次，达到单目标上限 %d", a.CredentialID, host, port, used, limit)), nil
	}
	username := strings.TrimSpace(a.Username)
	if username == "" {
		username = strings.TrimSpace(cred.Username)
	}
	input := map[string]any{
		"kind": kind, "host": host, "port": port,
		"credential_id": a.CredentialID, "mode": "ping",
	}
	if database != "" {
		input["database"] = database
	}
	if username != "" {
		input["username"] = username
	}
	if pivot := strings.TrimSpace(a.Pivot); pivot != "" {
		input["pivot"] = pivot
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return actool.Errorf("构造 db_inspect 输入失败"), nil
	}
	res, err := t.dbInspect().Call(ctx, raw, nil)
	if err != nil {
		return res, err
	}
	if res.IsError {
		return res, nil
	}
	out := map[string]any{}
	if text := strings.TrimSpace(res.Flatten()); text != "" {
		if uerr := json.Unmarshal([]byte(text), &out); uerr != nil {
			return actool.Errorf("db_inspect 返回无法解析"), nil
		}
	}
	out["credential_id"] = a.CredentialID
	out["protocol"] = kind
	out["target"] = net.JoinHostPort(host, strconv.Itoa(port))
	out["status"] = db.AttemptOK
	out["health"] = "ok"
	return jsonResult(out)
}

func databaseTarget(target, kind string, overridePort int) (string, int, string, error) {
	defaultPort := defaultPortForProtocol(kind)
	value := strings.TrimSpace(target)
	if value == "" {
		return "", 0, "", fmt.Errorf("数据库核验缺少 target")
	}
	if u, err := url.Parse(value); err == nil && u.Hostname() != "" && u.Scheme != "" {
		port := defaultPort
		if text := u.Port(); text != "" {
			parsed, perr := strconv.Atoi(text)
			if perr != nil || parsed < 1 || parsed > 65535 {
				return "", 0, "", fmt.Errorf("数据库核验目标端口无效")
			}
			port = parsed
		}
		if overridePort > 0 {
			port = overridePort
		}
		database := strings.TrimPrefix(u.EscapedPath(), "/")
		if database != "" {
			if unescaped, uerr := url.PathUnescape(database); uerr == nil {
				database = unescaped
			}
		}
		return u.Hostname(), port, database, nil
	}
	if host, text, err := net.SplitHostPort(value); err == nil {
		port, perr := strconv.Atoi(text)
		if perr != nil || port < 1 || port > 65535 {
			return "", 0, "", fmt.Errorf("数据库核验目标端口无效")
		}
		if overridePort > 0 {
			port = overridePort
		}
		return host, port, "", nil
	}
	host, port, err := hostPort(value, overridePort, defaultPort)
	return host, port, "", err
}

func intValue(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}

func stringValue(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	return ""
}

func endpointBound(bound string, target *url.URL) error {
	bound = strings.TrimSpace(bound)
	if bound == "" || target == nil {
		return nil
	}
	bu, err := url.Parse(bound)
	if err != nil || bu.Hostname() == "" {
		return nil
	}
	if !strings.EqualFold(bu.Hostname(), target.Hostname()) {
		return fmt.Errorf("凭据绑定在 %s，拒绝用于 %s；跨主机复用需要重新登记", bu.Hostname(), target.Hostname())
	}
	return nil
}

// credentialMatches pairs credentials with other assets that share a component
// fingerprint inside this task. Only ids/roles/usernames travel — never secrets.
// CredentialMatches returns component-fingerprint credential matches for task UI and APIs.
func (t *ToolSet) CredentialMatches() []map[string]any { return t.credentialMatches() }

func (t *ToolSet) credentialMatches() []map[string]any {
	out := []map[string]any{}
	if t.creds == nil || t.as == nil || t.taskID <= 0 {
		return out
	}
	items, err := t.creds.List(t.taskID)
	if err != nil || len(items) == 0 {
		return out
	}
	all, err := t.as.QueryByTask(t.taskID, "", 500, 0)
	if err != nil || len(all) == 0 {
		return out
	}
	byID := make(map[int64]*db.Asset, len(all))
	fingerprint := make(map[int64]string, len(all))
	for _, a := range all {
		byID[a.ID] = a
		fingerprint[a.ID] = variantFingerprint(a)
	}
	for _, c := range items {
		if c.SourceAssetID == nil {
			continue
		}
		fp := fingerprint[*c.SourceAssetID]
		if fp == "" {
			continue
		}
		targets := make([]int64, 0, 4)
		for _, a := range all {
			if a.ID == *c.SourceAssetID || fingerprint[a.ID] != fp {
				continue
			}
			targets = append(targets, a.ID)
			if len(targets) >= 4 {
				break
			}
		}
		if len(targets) == 0 {
			continue
		}
		out = append(out, map[string]any{
			"credential_id": c.ID, "role": c.Role, "username": c.Username,
			"health": c.Health, "source_asset_id": *c.SourceAssetID,
			"target_asset_ids": targets, "fingerprint": fp,
		})
		if len(out) >= 8 {
			break
		}
	}
	return out
}
