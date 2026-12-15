package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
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
	NetworkZone      string          `json:"network_zone"`
	Endpoint         string          `json:"endpoint"`
	Pivot            string          `json:"pivot"`
	Session          string          `json:"session"`
	Method           string          `json:"method"`
	UsernameField    string          `json:"username_field"`
	PasswordField    string          `json:"password_field"`
	TOTPField        string          `json:"totp_field"`
	TOTPCredentialID int64           `json:"totp_credential_id"`
	ExtraFields      json.RawMessage `json:"extra_fields"`
	TokenField       string          `json:"token_field"`
	TokenHeader      string          `json:"token_header"`
	TokenPrefix      string          `json:"token_prefix"`
	VerifyURL        string          `json:"verify_url"`
	TimeoutSec       int             `json:"timeout_sec"`
	InsecureTLS      bool            `json:"insecure_tls"`
	// ParsedURL lets the verified HTTP branch reuse its single URL parse.
	ParsedURL *url.URL `json:"-"`
}

// performSessionLogin is the typed HTTP login core reached through
// credential_verify's HTTP branch. Callers validate their own wrapper input once.
func (t *ToolSet) performSessionLogin(ctx context.Context, a sessionLoginInput) (result actool.Result, resultErr error) {
	zone, err := db.NormalizeTaskNetworkZone(t.taskID, a.NetworkZone)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	a.NetworkZone = zone
	if t.creds == nil {
		return actool.Errorf("HTTP 登录需要任务凭据服务；当前运行未配置"), nil
	}
	if t.taskID <= 0 {
		return actool.Errorf("HTTP 登录需要任务上下文"), nil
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
	egressCheck := t.checkEgress
	if t.loginEgressCheck != nil {
		egressCheck = t.loginEgressCheck
	}
	if err := egressCheck(ctx, a.Pivot, loginHost, loginPort, u.String()); err != nil {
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
	if userField == passField {
		return actool.Errorf("用户名和密码字段不能相同"), nil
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
			if k == userField || k == passField {
				return actool.Errorf("extra_fields 不能覆盖用户名或密码字段"), nil
			}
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
		if field == userField || field == passField {
			return actool.Errorf("TOTP 字段不能覆盖用户名或密码字段"), nil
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
	jar := newRecordingCookieJar()
	unlock := func() {}
	if cfg.CookieDir != "" && session != "none" {
		cookiePath = filepath.Join(cfg.CookieDir, session+".cookies")
		unlock = lockCookieFile(cookiePath)
		if err := jar.load(cookiePath); err != nil {
			unlock()
			return actool.Errorf("读取 Cookie 文件失败：" + err.Error()), nil
		}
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
	// A historical session cookie must not authenticate this login: only a
	// session the target creates for these credentials proves them.
	loginJar := newRecordingCookieJar()
	client := newHTTPClient(cfg, a.InsecureTLS, false, loginJar, "", nil)
	budget, err := t.reserveCredentialAttempt(a.CredentialID, cred.Username, loginHost, loginPort, protocol, a.NetworkZone)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer func() { result = budget.abandonResult(result) }()
	resp, err := client.Do(req)
	if err != nil {
		detail := classifyHTTPTransportDetail(err)
		if serr := budget.settle(db.AttemptNetErr, db.AttemptErrorTransport, detail, !failedBeforeAuth(err)); serr != nil {
			return actool.Errorf("登录请求失败：" + detail + "；" + serr.Error()), nil
		}
		return actool.Errorf("登录请求失败：" + detail), nil
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	// The session file may hold cookies from an earlier login. They are sent to
	// this login as browser state, but they must not prove it: the probe below
	// starts from an empty jar and receives only this response's Set-Cookie.
	probeJar := newRecordingCookieJar()
	probeJar.SetCookies(u, resp.Cookies())
	jar.SetCookies(u, resp.Cookies())
	// Persist the login response before verification. A verify failure or an
	// early accounting return must not discard the session cookie the target
	// just issued.
	if cookiePath != "" {
		if err := jar.save(cookiePath); err != nil {
			return actool.Errorf("保存登录 Cookie 失败：" + err.Error()), nil
		}
	}
	cookies := jar.savedNames()
	header := strings.TrimSpace(a.TokenHeader)
	if header == "" {
		header = "Authorization"
	}
	prefix := a.TokenPrefix
	if prefix == "" && strings.EqualFold(header, "Authorization") {
		prefix = "Bearer "
	}
	token := ""
	tokenCredentialID := int64(0)
	if status >= 200 && status < 300 && strings.TrimSpace(a.TokenField) != "" {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		token = sessionTokenValue(body, a.TokenField)
		if token != "" {
			// The field is stored for later use, not accepted as proof: a public
			// or rejected page can carry a token-shaped value.
			stored, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
				Role: "session", Kind: "token", HeaderName: header,
				Endpoint: u.Hostname(), Protocol: protocol, Health: "unknown",
			}, prefix+token)
			if err != nil {
				if serr := budget.settle(db.AttemptUnknown, db.AttemptErrorToolDefect, "登录返回会话令牌但本地保存失败", true); serr != nil {
					return actool.Errorf("登录返回会话令牌但保存失败：" + err.Error() + "；" + serr.Error()), nil
				}
				return actool.Errorf("登录返回会话令牌但保存失败：" + err.Error()), nil
			}
			tokenCredentialID = stored.ID
		}
	}
	// A 2xx body, a Set-Cookie header and a non-empty field named by the caller
	// are target-controlled and prove nothing about the credential: health
	// checks, rejected logins and pre-authentication pages answer the same way.
	// Success requires the independent verify_url request below.
	authenticated := false
	verification := httpSessionVerification{
		Note: "HTTP 2xx 本身不证明认证成功；提供 verify_url 对需要登录的资源做独立验证后才记为成功",
	}
	if status >= 200 && status < 300 && strings.TrimSpace(a.VerifyURL) != "" {
		tokenValue := ""
		if token != "" {
			tokenValue = prefix + token
		}
		verified, verr := t.verifyHTTPSession(ctx, cfg, a, u, strings.TrimSpace(a.VerifyURL), probeJar, jar, header, tokenValue,
			time.Duration(timeout)*time.Second, egressCheck)
		verification = verified
		if verr != nil {
			verification.Note = verr.Error()
		}
		if verified.CookieVerified {
			cookies = jar.savedNames()
		}
		authenticated = verr == nil && verified.Verified
	}
	out := map[string]any{
		"credential_id": a.CredentialID,
		"status":        status, "cookies_saved": cookies,
	}
	if tokenCredentialID > 0 {
		out["token_credential_id"] = tokenCredentialID
	}
	if a.VerifyURL != "" {
		out["verified"] = authenticated
		out["cookie_verified"] = verification.CookieVerified
		out["token_verified"] = verification.TokenVerified
		if verification.BaselineStatus > 0 {
			out["verify_baseline_status"] = verification.BaselineStatus
		}
		if verification.VerifyStatus > 0 {
			out["verify_status"] = verification.VerifyStatus
		}
		if verification.CookieStatus > 0 {
			out["verify_cookie_status"] = verification.CookieStatus
		}
		if verification.TokenStatus > 0 {
			out["verify_token_status"] = verification.TokenStatus
		}
	}
	settled := func(status, errorKind, detail string) actool.Result {
		if serr := budget.settle(status, errorKind, detail, true); serr != nil {
			return actool.Errorf(serr.Error())
		}
		return actool.Result{}
	}
	// Only 401 proves the credential was rejected. 403 and 429 can come from a
	// WAF, gateway or rate limiter before the application authenticates, so they
	// are recorded as unknown instead of escalating the credential breaker.
	switch {
	case status == http.StatusUnauthorized:
		out["health"] = "auth_failed"
		out["auth_result"] = db.AttemptFail
		if failed := settled(db.AttemptFail, db.AttemptErrorAuthRejected, fmt.Sprintf("HTTP %d", status)); failed.IsError {
			return failed, nil
		}
	case status == http.StatusForbidden || status == http.StatusTooManyRequests:
		out["health"] = "unverified"
		out["auth_result"] = db.AttemptUnknown
		out["note"] = "目标拒绝或限流可能来自 WAF、网关或前置代理，未证明认证被拒绝；不计入认证失败，等待人工复核"
		if failed := settled(db.AttemptUnknown, db.AttemptErrorTargetDenied, fmt.Sprintf("HTTP %d 未证明凭据被拒绝", status)); failed.IsError {
			return failed, nil
		}
	case authenticated:
		out["health"] = "ok"
		out["auth_result"] = db.AttemptOK
		if failed := settled(db.AttemptOK, "", ""); failed.IsError {
			return failed, nil
		}
	case status >= 200 && status < 300:
		out["health"] = "unverified"
		out["auth_result"] = db.AttemptUnknown
		out["note"] = verification.Note
		if failed := settled(db.AttemptUnknown, db.AttemptErrorUnknown, verification.Note); failed.IsError {
			return failed, nil
		}
	default:
		out["health"] = "unverified"
		out["auth_result"] = db.AttemptUnknown
		out["note"] = "响应状态无法判定认证结果；未计入认证失败，等待人工复核"
		if failed := settled(db.AttemptUnknown, db.AttemptErrorUnknown, fmt.Sprintf("HTTP %d 未给出可判定的认证结果", status)); failed.IsError {
			return failed, nil
		}
	}
	saved := false
	if cookiePath != "" {
		if err := jar.save(cookiePath); err != nil {
			out["cookie_save_error"] = err.Error()
		} else {
			saved = true
		}
	}
	if authenticated {
		capabilities := make([]string, 0, 2)
		credentialRef := channelCredentialRef(a.CredentialID)
		if verification.CookieVerified && saved {
			capabilities = append(capabilities, "http_cookie")
		}
		if verification.TokenVerified && tokenCredentialID > 0 {
			capabilities = append(capabilities, "http_header")
			credentialRef = channelCredentialRef(tokenCredentialID)
		}
		channelID := int64(0)
		if len(capabilities) > 0 {
			if channel, err := t.recordChannel(db.TaskChannel{
				Kind: "account", Name: session, State: "verified", Location: u.Hostname(),
				Capabilities: capabilities, CleanupRequired: true,
				CleanupNote:  "凭据失效或任务结束时清理该登录会话",
				CredentialID: credentialRef,
			}); err == nil {
				channelID = channel.ID
				out["channel_id"] = channel.ID
			}
		}
		// The verified session is a held target-side capability. The account
		// channel (or the credential when no channel row was written) is the
		// stable evidence ref; no cookie or token value is copied here.
		zone := strings.TrimSpace(a.NetworkZone)
		if a.Pivot != "" && zone == "" {
			if pivotZone, _, _ := t.footholdZone(a.Pivot, t.pivotInstanceEpoch(a.Pivot)); pivotZone != "" {
				zone = pivotZone
			}
		}
		if zone == "" && t.as != nil {
			zone = t.controlAssetZone(loginHost)
		}
		if capability, _, capErr := t.httpSessionCapability(loginHost, cred.Username, a.Pivot, zone, a.CredentialID, channelID); capErr != nil {
			out["capability_registered"] = false
			out["capability_error"] = capErr.Error()
			logAccessCapabilityFailure(t.taskID, "http_session", capErr)
		} else if capability.ID > 0 {
			out["capability_registered"] = true
			out["capability_id"] = capability.ID
		}
	}
	return jsonResult(out)
}

// httpSessionVerification is the outcome of the independent verify_url probes.
type httpSessionVerification struct {
	Verified       bool
	CookieVerified bool
	TokenVerified  bool
	VerifyStatus   int
	BaselineStatus int
	CookieStatus   int
	TokenStatus    int
	Note           string
}

// verifyHTTPSession proves a login by requesting the caller's verify URL on the
// login origin: first anonymously, then once with only the login cookie and once
// with only the login token. Only a resource the anonymous client cannot read
// and a single credential can read proves that credential. A combined request
// cannot show which credential granted access, so it proves neither. The probes
// stay outside the authentication budget, the cookie probe starts from only the
// cookies this login response set, and redirects are never followed. Cookies
// renewed by the
// accepted cookie probe are merged into the session jar, keeping the stored
// scope and security attributes; cookies set for the anonymous or token-only
// probes never reach it.
func (t *ToolSet) verifyHTTPSession(ctx context.Context, cfg HTTPRequestConfig, a sessionLoginInput, login *url.URL, verifyTarget string, probeJar, sessionJar *recordingCookieJar, tokenHeader, tokenValue string, timeout time.Duration, egressCheck func(context.Context, string, string, int, string) error) (httpSessionVerification, error) {
	vu, err := parseHTTPURL(verifyTarget)
	if err != nil {
		return httpSessionVerification{}, fmt.Errorf("verify_url 无效")
	}
	if vu.User != nil {
		return httpSessionVerification{}, fmt.Errorf("verify_url 不能包含用户信息")
	}
	loginScheme, loginHost, loginPort, err := httpURLOrigin(login)
	if err != nil {
		return httpSessionVerification{}, fmt.Errorf("登录目标无效")
	}
	verifyScheme, verifyHost, verifyPort, err := httpURLOrigin(vu)
	if err != nil {
		return httpSessionVerification{}, fmt.Errorf("verify_url %v", err)
	}
	if verifyScheme != loginScheme {
		return httpSessionVerification{}, fmt.Errorf("verify_url 必须与登录目标使用相同协议")
	}
	if !strings.EqualFold(verifyHost, loginHost) {
		return httpSessionVerification{}, fmt.Errorf("verify_url 必须与登录目标同主机")
	}
	if verifyPort != loginPort {
		return httpSessionVerification{}, fmt.Errorf("verify_url 必须与登录目标使用相同端口")
	}
	if err := egressCheck(ctx, a.Pivot, verifyHost, verifyPort, vu.String()); err != nil {
		return httpSessionVerification{}, fmt.Errorf("verify_url 被出站检查拒绝：%v", err)
	}
	get := func(client *http.Client, withToken bool) (int, []*http.Cookie, error) {
		reqCtx, cancel := context.WithTimeout(withHTTPProxyURL(ctx, cfg.Proxy), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, vu.String(), nil)
		if err != nil {
			return 0, nil, err
		}
		if withToken && tokenValue != "" {
			req.Header.Set(tokenHeader, tokenValue)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		cookies := resp.Cookies()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, cookies, nil
	}
	anonymous := newHTTPClient(cfg, a.InsecureTLS, false, newRecordingCookieJar(), "", nil)
	baseline, _, err := get(anonymous, false)
	if err != nil {
		return httpSessionVerification{}, fmt.Errorf("verify_url 匿名请求失败：%s", classifyHTTPTransportDetail(err))
	}
	verification := httpSessionVerification{BaselineStatus: baseline}
	if baseline != http.StatusUnauthorized && baseline != http.StatusForbidden {
		switch {
		case baseline >= 200 && baseline < 300:
			verification.Note = fmt.Sprintf("verify_url 匿名访问返回 HTTP %d，该地址不要求登录，无法证明认证成功", baseline)
		case baseline >= 300 && baseline < 400:
			verification.Note = fmt.Sprintf("verify_url 匿名访问返回重定向 HTTP %d，未跟随重定向，不构成明确的未授权对照", baseline)
		case baseline == http.StatusTooManyRequests || baseline >= 500:
			verification.Note = fmt.Sprintf("verify_url 匿名访问返回 HTTP %d（限流或服务端错误），不构成明确的未授权对照", baseline)
		default:
			verification.Note = fmt.Sprintf("verify_url 匿名访问返回 HTTP %d，不是明确的未授权状态，不构成认证成功的对照", baseline)
		}
		return verification, nil
	}
	hasCookie := len(probeJar.Cookies(vu)) > 0
	if hasCookie {
		cookieClient := newHTTPClient(cfg, a.InsecureTLS, false, probeJar, "", nil)
		authed, renewed, cookieErr := get(cookieClient, false)
		if cookieErr != nil {
			verification.Note = fmt.Sprintf("verify_url Cookie 单独请求失败：%s", classifyHTTPTransportDetail(cookieErr))
		} else {
			verification.CookieStatus = authed
			verification.VerifyStatus = authed
			verification.CookieVerified = authed >= 200 && authed < 300
			if verification.CookieVerified {
				sessionJar.mergeSetCookies(vu, renewed)
			}
		}
	}
	if tokenValue != "" {
		tokenClient := newHTTPClient(cfg, a.InsecureTLS, false, newRecordingCookieJar(), "", nil)
		authed, _, tokenErr := get(tokenClient, true)
		if tokenErr != nil {
			note := fmt.Sprintf("verify_url 令牌单独请求失败：%s", classifyHTTPTransportDetail(tokenErr))
			if verification.Note != "" {
				verification.Note += "；" + note
			} else {
				verification.Note = note
			}
		} else {
			verification.TokenStatus = authed
			if verification.VerifyStatus == 0 {
				verification.VerifyStatus = authed
			}
			verification.TokenVerified = authed >= 200 && authed < 300
		}
	}
	verification.Verified = verification.CookieVerified || verification.TokenVerified
	if verification.Verified {
		return verification, nil
	}
	statusDetail := func(label string, status int) string {
		if status > 0 {
			return fmt.Sprintf("%s单独访问返回 HTTP %d", label, status)
		}
		return label + "单独访问失败"
	}
	details := []string{fmt.Sprintf("verify_url 匿名访问返回 HTTP %d", baseline)}
	if hasCookie {
		details = append(details, statusDetail("Cookie ", verification.CookieStatus))
	}
	if tokenValue != "" {
		details = append(details, statusDetail("令牌", verification.TokenStatus))
	}
	if !hasCookie && tokenValue == "" {
		details = append(details, "登录响应未提供可单独验证的 Cookie 或令牌")
	}
	if verification.Note != "" {
		details = append(details, verification.Note)
	}
	verification.Note = strings.Join(details, "，") + "，未证明认证成功"
	return verification, nil
}

// httpURLOrigin returns the scheme, host and effective port that identify an
// HTTP origin. An explicit default port matches the implicit one.
func httpURLOrigin(u *url.URL) (string, string, int, error) {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", 0, fmt.Errorf("协议必须是 http 或 https")
	}
	host := u.Hostname()
	if host == "" {
		return "", "", 0, fmt.Errorf("缺少主机")
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed < 1 || parsed > 65535 {
			return "", "", 0, fmt.Errorf("端口无效")
		}
		port = parsed
	}
	return scheme, host, port, nil
}

// classifyHTTPTransportDetail reports the observable transport stage without
// echoing the URL, credentials or target-controlled text.
func classifyHTTPTransportDetail(err error) string {
	if err == nil {
		return "登录请求失败"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return "登录请求超时"
	case strings.Contains(lower, "connection refused"):
		return "目标拒绝连接"
	case strings.Contains(lower, "no such host") || strings.Contains(lower, "server misbehaving"):
		return "目标主机解析失败"
	case strings.Contains(lower, "tls") || strings.Contains(lower, "certificate"):
		return "TLS 握手失败"
	case strings.Contains(lower, "connection reset") || strings.Contains(lower, "broken pipe") || strings.Contains(lower, "eof"):
		return "连接被目标中断"
	default:
		return "登录请求连接失败"
	}
}

func sessionTokenValue(body []byte, field string) string {
	field = strings.TrimSpace(field)
	if field == "" || len(body) == 0 {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	value, ok := payload[field].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(value)
}

type credentialVerifyInput struct {
	CredentialID     int64           `json:"credential_id"`
	NetworkZone      string          `json:"network_zone"`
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
	TokenField       string          `json:"token_field"`
	TokenHeader      string          `json:"token_header"`
	TokenPrefix      string          `json:"token_prefix"`
	VerifyURL        string          `json:"verify_url"`
	Method           string          `json:"method"`
}

// credentialVerify is the single controlled authentication-matrix entry point.
// It resolves the protocol from the credential/target (or a unique sibling asset
// when both are absent), enforces the per-target attempt budget and the
// credential breaker, then delegates to the typed HTTP login core, performs an
// SSH handshake or an SMB/WinRM authentication handshake, or hands database
// targets to db_inspect. Secrets never enter the result.
func (t *ToolSet) credentialVerify() actool.CoreTool {
	return writeTool("credential_verify",
		"用任务账本凭据对单个目标做一次受控认证核验（HTTP登录、SSH握手、mysql/postgres/redis/mssql连通认证，或 smb/winrm的 NTLMv2认证握手）。HTTP只在 verify_url独立验证通过时记为认证成功，仅登记 Cookie或令牌单独验证通过的能力，2xx响应与 token_field本身不构成证明；HTTP 登录字段包括 method、session、totp_field/totp_credential_id、extra_fields、token_field/token_header/token_prefix 与 verify_url。目标省略且凭据未登记 endpoint时，从同族资产推断唯一主机与端口协议，多个候选要求显式 target。凭据熔断与按身份、目标、协议合并计算的单目标尝试上限生效；network_zone 不单独划分预算；出站检查拒绝不会发送凭据，也不计入尝试。数据库核验交给 db_inspect统一解密与回写认证矩阵；smb/winrm由本工具直接完成 NTLMv2 握手并回写认证矩阵。",
		obj(map[string]any{
			"credential_id":      idp("任务账本凭据 id（必填）"),
			"network_zone":       str("可选：本次核验记录使用的网络区（取 graph_overview/credential_matrix的 network_zone）；认证预算合并同一目标的所有网络区"),
			"target":             str("目标：HTTP用完整 URL，SSH/数据库/Windows用主机或 host:port；省略时用凭据 endpoint，再回退到同族资产推断"),
			"protocol":           map[string]any{"type": "string", "enum": []string{"auto", "http", "https", "ssh", "mysql", "postgres", "redis", "mssql", "smb", "winrm"}, "description": "协议；默认按凭据元数据与目标推断"},
			"pivot":              str("经哪个跳板（可选）"),
			"username":           str("用户名；省略用凭据登记的 username。Windows域账号可写 DOMAIN\\user或 user@domain"),
			"port":               intp("端口；SSH默认22，数据库按类型3306/5432/6379/1433，smb默认445，winrm默认5985；HTTP由 URL决定"),
			"database":           str("数据库名；省略时取 URL路径，再回退到 db_inspect默认库；smb/winrm忽略"),
			"username_field":     str("HTTP 用户名字段名，默认 username"),
			"password_field":     str("HTTP 口令字段名，默认 password"),
			"extra_fields":       map[string]any{"type": "object", "description": "HTTP 附加表单字段"},
			"session":            str("HTTP Cookie 会话名，默认 default"),
			"method":             str("HTTP 方法，默认 POST；不允许 GET、HEAD 或 CONNECT"),
			"totp_field":         str("HTTP 动态口令字段名"),
			"totp_credential_id": idp("HTTP TOTP 种子凭据 id"),
			"token_field":        str("可选：响应 JSON 顶层字段名；字段值仅登记为可注入请求头的凭据，不证明认证成功"),
			"token_header":       str("令牌注入请求头名，默认 Authorization"),
			"token_prefix":       str("令牌前缀，默认 Authorization 使用 Bearer"),
			"verify_url":         str("可选：需要登录才能访问的验证地址，必须与登录目标同源（协议、主机与端口一致）；匿名请求返回 401/403 后，Cookie 与令牌分别单独访问，只有成功的对应能力才记为已验证"),
			"insecure_tls":       map[string]any{"type": "boolean", "description": "HTTP或 winrm5986跳过 TLS校验"},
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
			zone, err := db.NormalizeTaskNetworkZone(t.taskID, a.NetworkZone)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			a.NetworkZone = zone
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
				// HTTP logins always submit the registered username; SSH and
				// databases accept an override, which is a different subject.
				identity := strings.TrimSpace(cred.Username)
				if protocol != "http" && protocol != "https" {
					if explicit := strings.TrimSpace(a.Username); explicit != "" {
						identity = explicit
					}
				}
				t.seedCredentialUntestedDetail(a.CredentialID, identity, inferred.host, inferred.port,
					credentialMatrixProtocol(protocol, target), a.NetworkZone)
			}
			switch protocol {
			case "http", "https":
				return t.verifyCredentialHTTP(ctx, a, target)

			case "ssh":
				return t.verifyCredentialSSH(ctx, cred, a, target)

			case "mysql", "postgres", "redis", "mssql":
				return t.verifyCredentialDB(ctx, cred, a, target, protocol)
			case "smb", "winrm":
				return t.verifyCredentialWindows(ctx, cred, a, target, protocol)
			default:
				return actool.Errorf(fmt.Sprintf("不支持的核验协议：%s（可用 auto/http/https/ssh/mysql/postgres/redis/mssql/smb/winrm）", protocol)), nil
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
		NetworkZone:      a.NetworkZone,
		Endpoint:         u.String(),
		Pivot:            a.Pivot,
		Session:          a.Session,
		Method:           a.Method,
		UsernameField:    a.UsernameField,
		PasswordField:    a.PasswordField,
		ExtraFields:      a.ExtraFields,
		TOTPField:        a.TOTPField,
		TOTPCredentialID: a.TOTPCredentialID,
		TokenField:       a.TokenField,
		TokenHeader:      a.TokenHeader,
		TokenPrefix:      a.TokenPrefix,
		VerifyURL:        a.VerifyURL,
		TimeoutSec:       a.TimeoutSec,
		InsecureTLS:      a.InsecureTLS,
		ParsedURL:        u,
	})
}

func (t *ToolSet) verifyCredentialSSH(ctx context.Context, cred *db.TaskCredential, a credentialVerifyInput, target string) (result actool.Result, resultErr error) {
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
	budget, err := t.reserveCredentialAttempt(a.CredentialID, username, host, port, "ssh", a.NetworkZone)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer func() { result = budget.abandonResult(result) }()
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
	if err := t.checkEgress(ctx, pivotName, host, port, ""); err != nil {
		// The credential was never sent; a local policy refusal is not an
		// authentication attempt and must not consume the target budget.
		return actool.Errorf("credential_verify 被出站检查拒绝：" + err.Error()), nil
	}
	keyAuth := strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN")
	client, allowedMethods, err := t.verifySSHCredential(ctx, pivotName, host, port, username, secret, time.Duration(timeout)*time.Second)
	if err != nil {
		var local *sshLocalAuthError
		if errors.As(err, &local) {
			// The private key could not be parsed locally, so no authentication
			// was launched and the reserved attempt is refunded.
			if rerr := budget.release(); rerr != nil {
				return actool.Errorf("SSH 私钥无法在本地解析，未发起认证：" + local.Error() + "；" + rerr.Error()), nil
			}
			return actool.Errorf("SSH 私钥无法在本地解析，未发起认证：" + local.Error()), nil
		}
		status, detail := classifySSHFailureWithMethods(err, allowedMethods, !keyAuth, keyAuth)
		if serr := budget.settle(status, sshAttemptErrorKind(status), detail, !failedBeforeAuth(err)); serr != nil {
			return actool.Errorf("SSH 认证核验失败：" + err.Error() + "；" + serr.Error()), nil
		}
		return actool.Errorf("SSH 认证核验失败：" + err.Error()), nil
	}
	_ = client.Close()
	out := map[string]any{
		"credential_id": a.CredentialID,
		"protocol":      "ssh",
		"target":        net.JoinHostPort(host, strconv.Itoa(port)),
		"username":      username,
		"status":        db.AttemptOK,
		"health":        "ok",
	}
	// Register before recording success: recordAuthProgress anchors the auth_ok
	// fact through the assets that exist at write time.
	reg, regErr := t.registerControlPoint(controlPoint{
		Kind: "ssh", Host: host, Port: port, Service: "ssh", Username: username,
		Privilege: "user", Pivot: pivotName, PivotEpoch: t.pivotInstanceEpoch(pivotName),
		Fingerprint: sshEntryFingerprint(username, host, port), Note: "SSH 认证核验成功",
		CredentialID: a.CredentialID,
	})
	if regErr != nil {
		log.Printf("[credential] SSH 控制点登记失败 task_id=%d host=%s port=%d: %v", t.taskID, host, port, regErr)
		out["foothold_registered"] = false
		out["foothold_error"] = regErr.Error()
	} else {
		out["foothold_registered"] = true
		out["foothold_id"] = reg.FootholdID
		out["network_zone"] = reg.NetworkZone
		if reg.ViaFootholdID > 0 {
			out["via_foothold_id"] = reg.ViaFootholdID
		}
		applyControlPointCapability(out, reg)
	}
	if serr := budget.settle(db.AttemptOK, "", "", true); serr != nil {
		return actool.Errorf(fmt.Sprintf("SSH 认证已成功但结果未记录：%s", serr.Error())), nil
	}
	return jsonResult(out)
}

// verifyCredentialWindows performs one SMB/WinRM NTLMv2 handshake through the
// same egress, pivot, attempt-budget and matrix writeback paths as SSH and
// database verification. It never accepts hash/pass-the-hash credentials.
func (t *ToolSet) verifyCredentialWindows(ctx context.Context, cred *db.TaskCredential, a credentialVerifyInput, target, kind string) (result actool.Result, resultErr error) {
	var host string
	var port int
	defaultPort := defaultPortForProtocol(kind)
	if u, err := url.Parse(target); err == nil && strings.Contains(target, "://") && u.Hostname() != "" {
		host = u.Hostname()
		port = defaultPort
		if p := u.Port(); p != "" {
			parsed, perr := strconv.Atoi(p)
			if perr != nil || parsed < 1 || parsed > 65535 {
				return actool.Errorf("Windows 认证目标端口无效"), nil
			}
			port = parsed
		}
	} else if h, text, err := net.SplitHostPort(target); err == nil {
		parsed, perr := strconv.Atoi(text)
		if perr != nil || parsed < 1 || parsed > 65535 {
			return actool.Errorf("Windows 认证目标端口无效"), nil
		}
		host, port = h, parsed
	} else {
		host = strings.TrimSpace(target)
		if host == "" {
			return actool.Errorf("Windows 认证缺少 target"), nil
		}
		port = defaultPort
	}
	if a.Port > 0 {
		port = a.Port
	}
	if strings.EqualFold(strings.TrimSpace(cred.Kind), "hash") {
		return actool.Errorf(fmt.Sprintf("%s认证握手只支持明文口令；该凭据是哈希，哈希传递（pass-the-hash）不在本能力边界内", kind)), nil
	}
	username := strings.TrimSpace(a.Username)
	if username == "" {
		username = strings.TrimSpace(cred.Username)
	}
	if username == "" {
		return actool.Errorf(fmt.Sprintf("%s认证需要 username（域账号可写 DOMAIN\\user或 user@domain）", kind)), nil
	}
	secret, _, err := t.creds.Decrypt(t.taskID, a.CredentialID)
	if err != nil {
		return actool.Errorf("解密凭据失败：" + err.Error()), nil
	}
	if strings.TrimSpace(secret) == "" {
		return actool.Errorf(fmt.Sprintf("%s认证需要口令；当前凭据没有可用口令", kind)), nil
	}
	timeout := a.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	if timeout > 60 {
		timeout = 60
	}
	pivotName := strings.TrimSpace(a.Pivot)
	rawURL := kind + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	if err := t.checkEgress(ctx, pivotName, host, port, rawURL); err != nil {
		return actool.Errorf("credential_verify 被出站检查拒绝：" + err.Error()), nil
	}
	budget, err := t.reserveCredentialAttempt(a.CredentialID, username, host, port, kind, a.NetworkZone)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer func() { result = budget.abandonResult(result) }()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return t.dialTarget(ctx, pivotName, network, addr, rawURL)
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	out, runErr := windowsAuthenticate(runCtx, dial, host, port, kind, username, secret, a.InsecureTLS)
	if runErr != nil {
		if serr := settleDBAttempt(budget, runErr); serr != nil {
			return actool.Errorf(fmt.Sprintf("credential_verify %s 的认证结算或退回失败：%s；本次失败：%s",
				kind, serr.Error(), classifyDBError(runErr))), nil
		}
		res, err := jsonResult(map[string]any{
			"ref": dbInspectRef(kind, host, port, ""), "kind": kind, "host": host, "port": port,
			"error_kind": classifyDBErrorKind(runErr), "error": classifyDBError(runErr),
		})
		res.IsError = true
		return res, err
	}
	reg, regErr := t.registerControlPoint(controlPoint{
		Kind: kind, Host: host, Port: port, Service: kind,
		Username: username, Privilege: "user",
		Pivot: pivotName, PivotEpoch: t.pivotInstanceEpoch(pivotName),
		Fingerprint: dbEntryFingerprint(kind, username, host, port),
		Note:        kind + "认证成功", CredentialID: a.CredentialID,
	})
	if regErr != nil {
		log.Printf("[credential] %s 控制点登记失败 task_id=%d host=%s port=%d: %v", kind, t.taskID, host, port, regErr)
		out["foothold_registered"] = false
		out["foothold_error"] = regErr.Error()
	} else {
		out["foothold_registered"] = true
		out["foothold_id"] = reg.FootholdID
		out["network_zone"] = reg.NetworkZone
		if reg.ViaFootholdID > 0 {
			out["via_foothold_id"] = reg.ViaFootholdID
		}
		applyControlPointCapability(out, reg)
	}
	if serr := budget.settle(db.AttemptOK, "", "", true); serr != nil {
		return actool.Errorf(fmt.Sprintf("credential_verify %s 认证已成功但结果未记录：%s", kind, serr.Error())), nil
	}
	out["credential_id"] = a.CredentialID
	out["protocol"] = kind
	out["target"] = net.JoinHostPort(host, strconv.Itoa(port))
	out["status"] = db.AttemptOK
	out["health"] = "ok"
	out["ref"] = dbInspectRef(kind, host, port, "")
	return jsonResult(out)
}

// sshAttemptErrorKind maps an SSH failure status onto the stable matrix error
// class. Transport failures are not authentication rejections.
func sshAttemptErrorKind(status string) string {
	switch status {
	case db.AttemptFail:
		return db.AttemptErrorAuthRejected
	case db.AttemptMethodUnsupported:
		return db.AttemptErrorMethodUnsupported
	case db.AttemptUnknown:
		return db.AttemptErrorTargetDenied
	default:
		return db.AttemptErrorTransport
	}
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
	case "https", "ssh", "mysql", "redis", "mssql", "smb", "winrm":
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
	case 445:
		return "smb"
	case 5985, 5986:
		return "winrm"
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
	case "smb":
		return 445
	case "winrm":
		return 5985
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
func (t *ToolSet) verifyCredentialDB(ctx context.Context, cred *db.TaskCredential, a credentialVerifyInput, target, kind string) (actool.Result, error) {
	host, port, database, err := databaseTarget(target, kind, a.Port)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if explicit := strings.TrimSpace(a.Database); explicit != "" {
		database = explicit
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
	if zone := strings.TrimSpace(a.NetworkZone); zone != "" {
		input["network_zone"] = zone
	}
	if a.InsecureTLS {
		input["insecure_tls"] = true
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
