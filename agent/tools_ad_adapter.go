package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	adAdapterDefaultTimeoutMS = 60000
	adAdapterMinTimeoutMS     = 1000
	adAdapterMaxTimeoutMS     = 180000
	adAdapterMaxOutputBytes   = 1 << 20
)

// adAdapterLookPath and adAdapterCommand are test seams. Production resolves
// executables from PATH and runs exec.CommandContext with an explicit argv slice
// (never a shell string).
var (
	adAdapterLookPath = exec.LookPath
	adAdapterCommand  = runADAdapterProcess
)

type adAdapterRunResult struct {
	ExitCode int
	TimedOut bool
	Started  bool
	Err      error
}

type adAdapterSpec struct {
	Action         string
	Commands       []string
	Port           int
	Protocol       string
	RequiresDomain bool
	NXCService     string
	NXCListFlag    string
}

type adAdapterInput struct {
	Action       string `json:"action"`
	Target       string `json:"target"`
	CredentialID int64  `json:"credential_id"`
	Domain       string `json:"domain"`
	TimeoutMS    int    `json:"timeout_ms"`
}

func adAdapterSpecFor(action string) (adAdapterSpec, error) {
	switch action {
	case "nxc_smb_users":
		return adAdapterSpec{
			Action: action, Commands: []string{"nxc", "netexec"}, Port: 445, Protocol: "smb",
			NXCService: "smb", NXCListFlag: "--users",
		}, nil
	case "nxc_smb_groups":
		return adAdapterSpec{
			Action: action, Commands: []string{"nxc", "netexec"}, Port: 445, Protocol: "smb",
			NXCService: "smb", NXCListFlag: "--groups",
		}, nil
	case "nxc_ldap_users":
		return adAdapterSpec{
			Action: action, Commands: []string{"nxc", "netexec"}, Port: 389, Protocol: "ldap",
			NXCService: "ldap", NXCListFlag: "--users",
		}, nil
	case "impacket_getadusers":
		return adAdapterSpec{
			Action: action, Commands: []string{"impacket-GetADUsers"}, Port: 389, Protocol: "ldap",
			RequiresDomain: true,
		}, nil
	case "impacket_getuserspns":
		return adAdapterSpec{
			Action: action, Commands: []string{"impacket-GetUserSPNs"}, Port: 389, Protocol: "kerberos",
			RequiresDomain: true,
		}, nil
	case "certipy_find":
		return adAdapterSpec{
			Action: action, Commands: []string{"certipy"}, Port: 389, Protocol: "adcs",
			RequiresDomain: true,
		}, nil
	default:
		return adAdapterSpec{}, fmt.Errorf("action 必须是 nxc_smb_users、nxc_smb_groups、nxc_ldap_users、impacket_getadusers、impacket_getuserspns 或 certipy_find")
	}
}

// adAdapter exposes a small set of high-level read-only AD enumeration commands
// backed by task-ledger credentials. It never creates findings, assets, identity
// facts or written files and never accepts plaintext secrets.
func (t *ToolSet) adAdapter() actool.CoreTool {
	return writeTool("ad_adapter",
		"使用任务账本 credential_id（password 类型）调用本机 NetExec/Impacket/Certipy 执行面向域控的只读 AD 域枚举：SMB/LDAP 域用户与组、GetADUsers、Kerberos SPN（GetUserSPNs，不申请 TGT）、ADCS Certipy find（不申请证书、不写文件到任意路径）。动作只返回脱敏后的候选文本，不自动写 finding、资产或身份图，需结合 identity_ingest 或人工复核。执行前通过出站门禁，复用尝试预算与熔断；不使用 shell 拼接，不接受明文 username/password 参数。NetExec/Impacket/Certipy 缺失时返回错误，不在运行时安装。",
		obj(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"description": "只读枚举动作：nxc_smb_users/nxc_smb_groups 枚举 SMB 域用户/组；nxc_ldap_users 枚举 LDAP 域用户；impacket_getadusers 查询域用户；impacket_getuserspns 查询 SPN（不申请票据）；certipy_find 执行 ADCS 只读发现",
				"enum": []string{
					"nxc_smb_users", "nxc_smb_groups", "nxc_ldap_users",
					"impacket_getadusers", "impacket_getuserspns", "certipy_find",
				},
			},
			"target":        str("目标主机名或 IP（必填，只填写主机，不接受 URL、路径、空格、控制字符或 host:port；端口由动作决定）"),
			"credential_id": idp("任务账本中的凭据 id（必填正整数，kind 必须为 password）"),
			"domain":        str("可选：AD 域；为空时从凭据 Username（DOMAIN\\user 或 user@domain）推导。Impacket/Certipy 动作仍为空时返回错误，不猜测域名"),
			"timeout_ms": map[string]any{
				"type":        "integer",
				"description": "子进程超时毫秒数，默认 60000，范围 1000-180000",
				"default":     adAdapterDefaultTimeoutMS,
				"minimum":     adAdapterMinTimeoutMS,
				"maximum":     adAdapterMaxTimeoutMS,
			},
		}, "action", "target", "credential_id"),
		func(ctx context.Context, in json.RawMessage) (result actool.Result, resultErr error) {
			if t.creds == nil {
				return actool.Errorf("ad_adapter 需要任务凭据服务；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("ad_adapter 需要任务上下文"), nil
			}
			var rawKeys map[string]json.RawMessage
			if err := json.Unmarshal(in, &rawKeys); err != nil {
				return actool.Errorf("ad_adapter 参数不是合法 JSON：" + err.Error()), nil
			}
			for _, key := range []string{"username", "password", "secret", "passwd"} {
				if _, ok := rawKeys[key]; ok {
					return actool.Errorf("ad_adapter 不接受明文 username/password 等秘密参数；请使用任务账本中的 credential_id"), nil
				}
			}
			var a adAdapterInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("ad_adapter 参数不是合法 JSON：" + err.Error()), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			spec, err := adAdapterSpecFor(action)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.CredentialID <= 0 {
				return actool.Errorf("credential_id 必填且必须为正整数"), nil
			}
			target, err := normalizeADAdapterTarget(a.Target)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			timeoutMS := a.TimeoutMS
			if timeoutMS == 0 {
				timeoutMS = adAdapterDefaultTimeoutMS
			}
			if timeoutMS < adAdapterMinTimeoutMS || timeoutMS > adAdapterMaxTimeoutMS {
				return actool.Errorf(fmt.Sprintf("timeout_ms 取值范围为 %d-%d 毫秒", adAdapterMinTimeoutMS, adAdapterMaxTimeoutMS)), nil
			}

			cred, err := t.creds.Get(t.taskID, a.CredentialID)
			if err != nil {
				return actool.Errorf("读取凭据失败：" + err.Error()), nil
			}
			if cred == nil || (cred.TaskID > 0 && cred.TaskID != t.taskID) {
				return actool.Errorf("凭据不存在或不属于本任务"), nil
			}
			if !strings.EqualFold(strings.TrimSpace(cred.Kind), "password") {
				kind := strings.TrimSpace(cred.Kind)
				if kind == "" {
					kind = "未登记"
				}
				return actool.Errorf(fmt.Sprintf("ad_adapter 需要 kind=password 的凭据，当前凭据类型为 %s；不尝试交互式口令输入", kind)), nil
			}
			allowed, why, err := t.creds.CheckBreaker(t.taskID, a.CredentialID, time.Now())
			if err != nil {
				return actool.Errorf("检查凭据熔断状态失败：" + err.Error()), nil
			}
			if !allowed {
				return actool.Errorf("凭据已熔断：" + why), nil
			}
			username, domain, err := normalizeADAdapterIdentity(cred.Username, a.Domain)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if spec.RequiresDomain && domain == "" {
				return actool.Errorf(fmt.Sprintf("%s 动作需要域：请在 domain 参数提供，或使用 DOMAIN\\user / user@domain 形式的凭据用户名；ad_adapter 不会猜测域名", spec.Action)), nil
			}
			secret, _, err := t.creds.Decrypt(t.taskID, a.CredentialID)
			if err != nil {
				return actool.Errorf("解密凭据失败，无法读取口令；未执行 ad_adapter 命令"), nil
			}
			if secret == "" || strings.TrimSpace(secret) == "" {
				return actool.Errorf("凭据口令为空，无法执行 ad_adapter"), nil
			}
			if strings.IndexByte(secret, 0) >= 0 {
				return actool.Errorf("凭据口令包含 NUL 字符，无法作为子进程参数"), nil
			}

			if err := t.checkEgress(ctx, "", target, spec.Port, ""); err != nil {
				return actool.Errorf("ad_adapter 被出站检查拒绝：" + err.Error()), nil
			}
			executable, err := resolveADAdapterExecutable(spec.Commands)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			workDir, cleanup, err := t.adAdapterWorkDir(action)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer cleanup()

			budget, err := t.reserveCredentialAttempt(a.CredentialID, username, target, spec.Port, spec.Protocol, "")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer func() { result = budget.abandonResult(result) }()

			argv := buildADAdapterArgv(spec, target, username, domain, secret)
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
			defer cancel()
			var output adAdapterOutputBuffer
			output.limit = adAdapterMaxOutputBytes
			runRes := adAdapterCommand(runCtx, executable, argv, workDir, &output)
			if !runRes.Started {
				if runRes.Err != nil {
					return actool.Errorf("启动 ad_adapter 命令失败：" + redactADAdapterText(runRes.Err.Error(), secret)), nil
				}
				return actool.Errorf("启动 ad_adapter 命令失败：未返回进程状态"), nil
			}

			status, errorKind, detail, success := classifyADAdapterCommand(runRes, output.rawString())
			if settleErr := budget.settle(status, errorKind, detail, true); settleErr != nil {
				return actool.Errorf("ad_adapter 命令已结束但凭据预算结算失败：" + redactADAdapterText(settleErr.Error(), secret)), nil
			}
			safeOutput := redactADAdapterText(output.string(), secret)
			limit := t.credentialAttemptLimit
			if limit <= 0 {
				limit = db.DefaultCredentialPolicy.MaxAttemptsPerTarget
			}
			out := map[string]any{
				"action":        spec.Action,
				"target":        target,
				"credential_id": a.CredentialID,
				"username":      username,
				"domain":        domain,
				"protocol":      spec.Protocol,
				"port":          spec.Port,
				"exit_code":     runRes.ExitCode,
				"success":       success,
				"timed_out":     runRes.TimedOut,
				"truncated":     output.truncated(),
				"output":        safeOutput,
				"status":        status,
				"error_kind":    errorKind,
				"budget": map[string]any{
					"reserved":   true,
					"settled":    true,
					"status":     status,
					"error_kind": errorKind,
					"consumed":   true,
					"limit":      limit,
				},
				"note": "只读枚举输出仅为候选观察文本，不是漏洞、身份或权限事实；不会自动写入资产、发现或身份图，需结合 identity_ingest、证据核对或人工复核后再使用。",
			}
			if !success {
				out["error"] = detail
			}
			res, err := jsonResult(out)
			if !success {
				res.IsError = true
			}
			return res, err
		})
}

func resolveADAdapterExecutable(commands []string) (string, error) {
	for _, command := range commands {
		if path, err := adAdapterLookPath(command); err == nil && strings.TrimSpace(path) != "" {
			return path, nil
		}
	}
	return "", fmt.Errorf("未找到 %s 可执行文件：请安装 NetExec/Impacket/Certipy 并确保可执行文件在 PATH 中；ad_adapter 不会在运行时安装工具", strings.Join(commands, " 或 "))
}

func buildADAdapterArgv(spec adAdapterSpec, target, username, domain, secret string) []string {
	switch spec.Action {
	case "nxc_smb_users", "nxc_smb_groups", "nxc_ldap_users":
		args := []string{spec.NXCService, target, "-u", username, "-p", secret}
		if domain != "" {
			args = append(args, "-d", domain)
		}
		return append(args, spec.NXCListFlag)
	case "impacket_getadusers":
		return []string{domain + "/" + username + ":" + secret, "-all", "-dc-ip", target}
	case "impacket_getuserspns":
		return []string{domain + "/" + username + ":" + secret, "-dc-ip", target}
	case "certipy_find":
		return []string{"find", "-u", username + "@" + domain, "-p", secret, "-dc-ip", target}
	default:
		return nil
	}
}

// runADAdapterProcess is the production runner. It invokes exec.CommandContext
// directly with argv, merges stdout/stderr into the bounded writer, and relies
// on context cancellation to terminate a timed-out child.
func runADAdapterProcess(ctx context.Context, path string, args []string, dir string, out io.Writer) adAdapterRunResult {
	cmd := exec.CommandContext(ctx, path, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return adAdapterRunResult{ExitCode: -1, Started: false, Err: err}
	}
	err := cmd.Wait()
	res := adAdapterRunResult{Started: true, ExitCode: 0, Err: err}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
	}
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.Err = ctx.Err()
	}
	return res
}

func normalizeADAdapterTarget(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("target 必填")
	}
	if raw != strings.TrimSpace(raw) {
		return "", errors.New("target 不能包含首尾空格")
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", errors.New("target 只填写主机名或 IP，不能包含空格或控制字符")
		}
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, `/\?#@`) {
		return "", errors.New("target 只填写主机名或 IP，不接受 URL、路径或其他修饰")
	}
	if strings.ContainsAny(raw, "[]") {
		return "", errors.New("target 只填写主机名或 IP；IPv6 请直接填写地址，不要加方括号")
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String(), nil
	}
	if strings.Contains(raw, ":") {
		if _, _, err := net.SplitHostPort(raw); err == nil {
			return "", errors.New("target 只填写主机或 IP，不要填写 host:port；端口由动作按协议决定")
		}
		return "", errors.New("target 只填写主机或 IP，不要包含端口或冒号")
	}
	host := strings.TrimSuffix(strings.ToLower(raw), ".")
	if host == "" {
		return "", errors.New("target 主机无效")
	}
	if len(host) > 253 {
		return "", errors.New("target 主机名过长")
	}
	for _, r := range host {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return "", fmt.Errorf("target 主机名包含非法字符 %q", r)
		}
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return "", errors.New("target 主机名包含空标签")
		}
		if len(label) > 63 {
			return "", errors.New("target 主机名标签过长")
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("target 主机名标签不能以连字符开头或结尾")
		}
	}
	return host, nil
}

func normalizeADAdapterIdentity(rawUser, rawDomain string) (username, domain string, err error) {
	user := strings.TrimSpace(rawUser)
	if user == "" {
		return "", "", errors.New("凭据未登记用户名，ad_adapter 需要用户名")
	}
	derivedDomain := ""
	if i := strings.LastIndex(user, `\`); i > 0 && i < len(user)-1 {
		derivedDomain = strings.TrimSpace(user[:i])
		user = strings.TrimSpace(user[i+1:])
	} else if strings.Contains(user, `\`) {
		return "", "", errors.New("凭据用户名格式无效：DOMAIN\\user 形式缺少域名或用户名")
	}
	if i := strings.LastIndex(user, "@"); i > 0 && i < len(user)-1 {
		if derivedDomain == "" {
			derivedDomain = strings.TrimSpace(user[i+1:])
		}
		user = strings.TrimSpace(user[:i])
	} else if strings.Contains(user, "@") {
		return "", "", errors.New("凭据用户名格式无效：user@domain 形式缺少用户名或域名")
	}
	if user == "" {
		return "", "", errors.New("凭据用户名为空，ad_adapter 需要用户名")
	}
	for _, r := range user {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) || r == ':' || r == '/' || r == '\\' || r == '@' {
			return "", "", errors.New("凭据用户名包含不允许的空白、控制字符或分隔符")
		}
	}
	domainSource := strings.TrimSpace(rawDomain)
	if domainSource == "" {
		domainSource = derivedDomain
	}
	domain, err = normalizeADAdapterDomain(domainSource)
	if err != nil {
		return "", "", err
	}
	return user, domain, nil
}

func normalizeADAdapterDomain(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if value == "" {
		return "", errors.New("domain 无效")
	}
	if len(value) > 253 {
		return "", errors.New("domain 过长")
	}
	for _, r := range value {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune(`/\:@?#[]`, r) {
			return "", errors.New("domain 只填写域名或域 NetBIOS 名，不接受路径、URL 或账号信息")
		}
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return "", fmt.Errorf("domain 包含非法字符 %q", r)
		}
	}
	if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
		return "", errors.New("domain 包含空标签")
	}
	return value, nil
}

func (t *ToolSet) adAdapterWorkDir(action string) (string, func(), error) {
	if action != "certipy_find" {
		return "", func() {}, nil
	}
	if root := t.taskRoot(); root != "" {
		base := filepath.Join(root, "shared", "ad-adapter")
		if err := os.MkdirAll(base, 0o700); err != nil {
			return "", nil, fmt.Errorf("准备 ad_adapter 工作目录失败：%w", err)
		}
		dir, err := os.MkdirTemp(base, "certipy-")
		if err != nil {
			return "", nil, fmt.Errorf("准备 ad_adapter 工作目录失败：%w", err)
		}
		return dir, func() { _ = os.RemoveAll(dir) }, nil
	}
	dir, err := os.MkdirTemp("", "artex-ad-adapter-")
	if err != nil {
		return "", nil, fmt.Errorf("准备 ad_adapter 临时工作目录失败：%w", err)
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

type adAdapterOutputBuffer struct {
	mu            sync.Mutex
	buf           bytes.Buffer
	limit         int
	truncatedFlag bool
}

func (b *adAdapterOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		b.limit = adAdapterMaxOutputBytes
	}
	if b.buf.Len() >= b.limit {
		if len(p) > 0 {
			b.truncatedFlag = true
		}
		return len(p), nil
	}
	remain := b.limit - b.buf.Len()
	if len(p) > remain {
		_, _ = b.buf.Write(p[:remain])
		b.truncatedFlag = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *adAdapterOutputBuffer) truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncatedFlag
}

func (b *adAdapterOutputBuffer) rawString() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.ToValidUTF8(b.buf.String(), "\uFFFD")
}

func (b *adAdapterOutputBuffer) string() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	text := strings.ToValidUTF8(b.buf.String(), "\uFFFD")
	if b.truncatedFlag {
		limit := b.limit
		if limit <= 0 {
			limit = adAdapterMaxOutputBytes
		}
		marker := fmt.Sprintf("\n[输出已截断：上限 %d 字节]", limit)
		max := limit - len(marker)
		if max < 0 {
			max = 0
		}
		if len(text) > max {
			text = text[:max]
		}
		text = strings.ToValidUTF8(text, "") + marker
	}
	return text
}

func redactADAdapterText(text, secret string) string {
	if text == "" {
		return text
	}
	text = intercept.RedactSecrets(text)
	if secret != "" {
		text = strings.ReplaceAll(text, secret, "[REDACTED]")
	}
	return text
}

var adAdapterLockedMarkers = []string{
	"status_account_locked_out", "account locked", "account is locked", "locked out", "kdc_err_client_revoked",
}

var adAdapterAuthRejectedMarkers = []string{
	"status_logon_failure", "logon failure", "invalidcredentials", "invalid credentials",
	"kdc_err_preauth_failed", "kdc_err_c_principal_unknown", "authentication failed",
	"failed to authenticate", "authenticationerror", "wrong password", "invalid password", "bad password",
}

var adAdapterTransportMarkers = []string{
	"connection refused", "connection reset", "timed out", "timeout", "no route to host",
	"network is unreachable", "name or service not known", "getaddrinfo", "nodename nor servname",
	"failed to resolve", "socket.gaierror", "socket error", "unable to connect", "connection error",
	"tls handshake", "kdc_err_cannot_contact_kdc", "kdc_unreachable", "cannot contact",
}

func containsADAdapterMarker(text string, markers []string) bool {
	for _, marker := range markers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func classifyADAdapterCommand(run adAdapterRunResult, output string) (status, errorKind, detail string, success bool) {
	if run.TimedOut {
		return db.AttemptNetErr, db.AttemptErrorTransport, "ad_adapter 子进程超时", false
	}
	lower := strings.ToLower(output)
	if containsADAdapterMarker(lower, adAdapterLockedMarkers) {
		return db.AttemptLocked, db.AttemptErrorAuthRejected, "ad_adapter 输出命中账号锁定标记", false
	}
	if containsADAdapterMarker(lower, adAdapterAuthRejectedMarkers) {
		return db.AttemptFail, db.AttemptErrorAuthRejected, "ad_adapter 输出命中认证拒绝标记", false
	}
	if run.ExitCode == 0 && run.Err == nil {
		return db.AttemptOK, "", "", true
	}
	if containsADAdapterMarker(lower, adAdapterTransportMarkers) ||
		errors.Is(run.Err, context.DeadlineExceeded) || errors.Is(run.Err, context.Canceled) {
		return db.AttemptNetErr, db.AttemptErrorTransport, "ad_adapter 命令未完成连接或认证", false
	}
	detail = fmt.Sprintf("ad_adapter 命令退出码 %d，未给出可判定认证结果", run.ExitCode)
	if run.ExitCode == 0 {
		detail = "ad_adapter 命令执行失败，未给出可判定认证结果"
	}
	return db.AttemptUnknown, db.AttemptErrorUnknown, detail, false
}
