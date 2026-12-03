package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/vault"
	actool "github.com/Autumn-27/norma/tool"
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
					"credential_id": c.ID, "role": c.Role, "kind": c.Kind,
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

func (t *ToolSet) credentialAdd() actool.CoreTool {
	return writeTool("credential_add",
		"登记一条凭据候选：可显式给 source_ref（activity:<id>）或 source_activity_id；省略来源时自动检索本意图最近 20 条执行步骤与产物文件，逐字核对后加密写入。不接受任何明文秘密参数。",
		obj(map[string]any{
			"source_ref":         str("来源引用，目前支持 activity:<id>"),
			"source_activity_id": idp("来源执行步骤 id"),
			"role":               str("用途角色，如 admin/db/ssh"),
			"kind":               str("类型：password/ssh_key/token/hash/totp/cookie"),
			"username":           str("登录用户名"),
			"endpoint":           str("登录地址或目标端点"),
			"protocol":           str("协议：http/ssh/mysql/redis 等"),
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
				Role: strings.TrimSpace(a.Role), Kind: strings.TrimSpace(a.Kind),
				Username: strings.TrimSpace(a.Username), Endpoint: strings.TrimSpace(a.Endpoint),
				Protocol: strings.TrimSpace(a.Protocol),
			}
			if activityID > 0 {
				cred, err := t.creds.AddReferenced(ctx, t.taskID, db.TaskCredential{
					Role: fields.Role, Kind: fields.Kind,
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

func (t *ToolSet) sessionLogin() actool.CoreTool {
	return writeTool("session_login",
		"用任务账本凭据发起一次受控登录：校验 endpoint 与凭据绑定，按连续两次 401/403 熔断、成功一次标记 ok，可选 TOTP（单独的 totp_credential_id），登录得到的 Cookie 写入任务 Netscape cookie jar 供后续 http_request 复用。口令不出现在结果里。",
		obj(map[string]any{
			"credential_id":      idp("任务账本凭据 id"),
			"endpoint":           str("登录地址，必须与凭据的 endpoint 同主机"),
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
			if t.creds == nil {
				return actool.Errorf("session_login 需要任务凭据服务；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("session_login 需要任务上下文"), nil
			}
			var a struct {
				CredentialID     int64           `json:"credential_id"`
				Endpoint         string          `json:"endpoint"`
				Session          string          `json:"session"`
				Method           string          `json:"method"`
				UsernameField    string          `json:"username_field"`
				PasswordField    string          `json:"password_field"`
				TOTPField        string          `json:"totp_field"`
				TOTPCredentialID int64           `json:"totp_credential_id"`
				ExtraFields      json.RawMessage `json:"extra_fields"`
				TimeoutSec       int             `json:"timeout_sec"`
				InsecureTLS      bool            `json:"insecure_tls"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("session_login 参数不是合法 JSON：" + err.Error()), nil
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
			u, err := parseHTTPURL(a.Endpoint)
			if err != nil {
				return actool.Errorf(err.Error()), nil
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
				if json.Unmarshal(a.ExtraFields, &extra) == nil {
					for k, v := range extra {
						form.Set(k, fmt.Sprint(v))
					}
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
				loginHost, loginPort := u.Hostname(), 80
				if u.Scheme == "https" {
					loginPort = 443
				}
				if p := u.Port(); p != "" {
					if parsed, err := strconv.Atoi(p); err == nil {
						loginPort = parsed
					}
				}
				t.recordCredentialOutcome(a.CredentialID, loginHost, loginPort, u.Scheme, db.AttemptNetErr, "登录请求失败")
				return actool.Errorf("登录请求失败"), nil
			}
			defer resp.Body.Close()
			status := resp.StatusCode
			out := map[string]any{
				"credential_id": a.CredentialID,
				"status":        status, "cookies_saved": jar.savedNames(),
			}
			loginHost, loginPort := u.Hostname(), 80
			if u.Scheme == "https" {
				loginPort = 443
			}
			if p := u.Port(); p != "" {
				if parsed, err := strconv.Atoi(p); err == nil {
					loginPort = parsed
				}
			}
			switch {
			case status == http.StatusUnauthorized || status == http.StatusForbidden:
				t.recordCredentialOutcome(a.CredentialID, loginHost, loginPort, u.Scheme, db.AttemptFail, fmt.Sprintf("HTTP %d", status))
				out["health"] = "auth_failed"
			case status >= 200 && status < 300:
				t.recordCredentialOutcome(a.CredentialID, loginHost, loginPort, u.Scheme, db.AttemptOK, "")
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
		})
}

// endpointBound enforces the credential's endpoint binding: a credential issued
// for one host must not be replayed against another host by passing a different
// URL.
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
