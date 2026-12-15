package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	"github.com/Autumn-27/artex/traffic"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// HTTPRequestConfig tunes the in-process http_request tool. Each worker run
// supplies its own proxy tag, MITM CA and task-level cookie/artifact dirs; the
// zero value sends direct requests with no cookie persistence.
type HTTPRequestConfig struct {
	// Proxy, when set, routes requests through this http(s) proxy (typically
	// traffic.ProxyURLWithTag so :8788 records the call under the task/intent).
	Proxy string
	// CACert is a PEM CA certificate trusted in addition to the system roots,
	// so HTTPS re-signed by the MITM recorder verifies normally.
	CACert string
	// CookieDir holds one Netscape cookie file per session. Empty disables
	// persistence (memory-only jar per call).
	CookieDir string
	// ArtifactDir receives full response bodies whose inline display is truncated.
	ArtifactDir string
	// WorkDir is the host workspace path checked against outbound query and body
	// payloads for accidental host identity exfiltration.
	WorkDir string
	// OnExfil, when non-nil, is invoked when an outbound request carries the
	// local host name or WorkDir path toward a non-self target.
	OnExfil func(feature, targetURL string)
	// OnResponse, when non-nil, is invoked after receiving a real HTTP service
	// response so task-scoped callers can register newly discovered origins.
	OnResponse func(finalURL *url.URL, statusCode int, headers http.Header, body []byte, pivot string)
	// BeforeRedirect, when non-nil, is invoked for each followed redirect before
	// the next request is sent. Task runs use it to acquire any additional host
	// mutation lease required by a redirect target.
	BeforeRedirect func(ctx context.Context, req *http.Request) error
	// Intranet wiring for pivot routing and raw request-target mode. nil keeps
	// ordinary direct HTTP; raw_path refuses without a guard and recorder.
	TaskID      int64
	IntentID    int64
	Pivots      *pivot.Manager
	Credentials CredentialService
	Egress      *egress.Guard
	// RequireEgress additionally forces a nil guard to be an error. It can only
	// tighten the check; a nil guard is refused for task runs and external targets
	// regardless of this field.
	RequireEgress bool
	AuthLimiter   *egress.AuthLimiter
	RawRecorder   RawTrafficRecorder
	// AutoPivotScope / PivotCloudMetadata are the task's outbound policy. Callers
	// that construct this config directly must pass the task values; zero is the
	// safe default (no observation shortcut, no cloud metadata).
	AutoPivotScope     bool
	PivotCloudMetadata bool
	// Defenses enables the task WAF preflight, per-target pacing and response
	// blocking counters. nil leaves ordinary request behavior unchanged.
	Defenses *ServiceDefenses
	// SkipDefenseCheck marks the tracker's own probe request so it never
	// recurses into preflight, pacing or response attribution.
	SkipDefenseCheck bool
	// DefenseProbe marks a low-risk WAF preflight request. The recording proxy
	// strips the marker and does not start another preflight.
	DefenseProbe bool
}

// HTTPConfigFor, when set by the host, supplies the runtime HTTP config for
// tool sets that carry no per-run config of their own (server-level domain
// tools used by chat agents). nil = direct requests, no cookie persistence.
var HTTPConfigFor func(context.Context) HTTPRequestConfig

// SessionStateCheck, when set by the host, refuses expired or invalidated
// operator session metadata before a stored cookie file is sent. nil keeps the
// existing behavior for callers without a session ledger.
var SessionStateCheck func(taskID int64, session string) error

var localHostName = sync.OnceValues(os.Hostname)

func notifyHostIdentityExfil(cfg HTTPRequestConfig, target *url.URL, queryOrPath string, body []byte) {
	if target == nil {
		return
	}
	hostName, _ := localHostName()
	if hostName != "" && strings.EqualFold(target.Hostname(), hostName) {
		return
	}
	var payload strings.Builder
	payload.WriteString(queryOrPath)
	if decoded, err := url.QueryUnescape(queryOrPath); err == nil && decoded != queryOrPath {
		payload.WriteByte('\n')
		payload.WriteString(decoded)
	}
	if len(body) > 0 {
		payload.WriteByte('\n')
		payload.Write(body)
	}
	if hit, feature := egress.CheckHostIdentityExfil(hostName, "", cfg.WorkDir, []byte(payload.String())); hit && cfg.OnExfil != nil {
		cfg.OnExfil(feature, target.String())
	}
}

const (
	httpToolName        = "http_request"
	maxHTTPResponseSize = 2 << 20 // 2 MiB
	maxInlineBodyRunes  = 8000
	// defaultHTTPUserAgent is a mainstream desktop browser string. A tool-specific
	// agent is a fingerprint of its own and gets filtered by WAFs before the target
	// behaviour is visible; callers can still override it through the headers map.
	defaultHTTPUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// NewHTTPRequestTool builds the http_request tool with a fixed configuration.
func NewHTTPRequestTool(cfg HTTPRequestConfig) actool.CoreTool {
	return newHTTPRequestTool(func(context.Context) HTTPRequestConfig { return cfg })
}

// NewHTTPRequestToolDynamic builds http_request whose proxy/cookie/artifact
// configuration is resolved per call, so the worker can tag traffic with the
// task and intent that own the current run.
func NewHTTPRequestToolDynamic(resolve func(context.Context) HTTPRequestConfig) actool.CoreTool {
	return newHTTPRequestTool(resolve)
}

func newHTTPRequestTool(resolve func(context.Context) HTTPRequestConfig) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        httpToolName,
		Description: "发送一次 HTTP(S) 请求，返回状态码、最终 URL、Location、耗时、已保存的 Cookie 名、关键响应头和响应体。支持自定义方法、请求头、查询参数、原始请求体、JSON 请求体或 multipart 表单/文件上传；上传本地文件时路径限制在任务工作目录内。会话 Cookie 写入与 curl 共用的 Netscape cookies.txt，登录态可被后续调用和 Bash 复用。follow_redirects 默认关闭，保留 301/302/307、Location 与 Set-Cookie 现场；http_version 可设为 1.1 禁用 HTTP/2 以复现网关协议解析差异；响应体超过 8000 字符时截断展示，完整内容写入产物目录。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":     map[string]any{"type": "string", "description": "请求地址，必须以 http:// 或 https:// 开头"},
				"method":  map[string]any{"type": "string", "description": "HTTP 方法：GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS；省略时 multipart 请求默认 POST，其他请求默认 GET"},
				"headers": map[string]any{"type": "object", "description": "请求头；Host 会生效，Cookie 与 Authorization 按给定值发送"},
				"query":   map[string]any{"type": "object", "description": "追加到 URL 的查询参数"},
				"body":    map[string]any{"type": "string", "description": "原始请求体"},
				"json":    map[string]any{"description": "请求体 JSON，可传对象或数组；body 为空时序列化为请求体，未显式设置 Content-Type 时自动使用 application/json"},
				"multipart": map[string]any{
					"type":        "object",
					"description": "multipart/form-data 请求体，与 body/json 互斥；省略 method 时默认 POST。files 每项提供 field，且 content 与 path 二选一",
					"properties": map[string]any{
						"fields": map[string]any{"type": "object", "description": "普通表单字段（字符串或标量）"},
						"files": map[string]any{
							"type": "array", "description": "文件部分列表",
							"items": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"field":        map[string]any{"type": "string", "description": "文件字段名"},
									"filename":     map[string]any{"type": "string", "description": "上传文件名；path 模式省略时取文件基名"},
									"content":      map[string]any{"type": "string", "description": "文件内容（文本或二进制字符串），与 path 二选一"},
									"content_type": map[string]any{"type": "string", "description": "文件部分 Content-Type，默认 application/octet-stream"},
									"path":         map[string]any{"type": "string", "description": "任务工作目录内相对路径，与 content 二选一；禁止绝对路径与 .. 穿越"},
								},
								"required": []any{"field"},
							},
						},
					},
				},
				"session":           map[string]any{"type": "string", "default": "default", "description": "Cookie 会话名，仅支持字母、数字、下划线和连字符；传 none 表示不持久化 Cookie"},
				"follow_redirects":  map[string]any{"type": "boolean", "default": false, "description": "是否跟随最多 5 次重定向；关闭时直接返回重定向响应"},
				"insecure_tls":      map[string]any{"type": "boolean", "default": false, "description": "是否跳过 TLS 证书校验"},
				"timeout_sec":       map[string]any{"type": "integer", "default": 15, "description": "请求超时秒数，取值 1 到 60"},
				"http_version":      map[string]any{"type": "string", "enum": []string{"auto", "1.1", "2"}, "default": "auto", "description": "协议版本：auto（默认，按目标协商）| 1.1（禁用 HTTP/2，便于复现网关协议解析差异）| 2（要求 HTTP/2 优先协商）"},
				"pivot":             str("跳板名称（可选）：普通请求仍进入 :8788 完成录制，出口标记该跳板；raw_path 模式直接经该跳板拨号"),
				"raw_path":          str("保留原始 request-target（如 /a/../b;x%2f//admin）；该模式绕过 :8788 与 URL 归一化，先过 EgressGuard 与认证风暴限流，再直写原始 HTTP/1.1 请求行并录制为 traffic:<id>"),
				"credential_id":     intp("任务凭据 id（可选）：由服务端解密后注入请求头，工具结果不返回明文"),
				"credential_header": str("凭据注入的请求头名；省略时使用凭据登记的 header_name"),
			},
			"required": []any{"url"},
		},
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return runHTTPRequest(ctx, in, resolve(ctx))
		},
	})
}

type httpRequestInput struct {
	URL              string          `json:"url"`
	Method           string          `json:"method"`
	Headers          json.RawMessage `json:"headers"`
	Query            json.RawMessage `json:"query"`
	Body             string          `json:"body"`
	JSON             json.RawMessage `json:"json"`
	Session          string          `json:"session"`
	FollowRedirects  bool            `json:"follow_redirects"`
	InsecureTLS      bool            `json:"insecure_tls"`
	TimeoutSec       int             `json:"timeout_sec"`
	HTTPVersion      string          `json:"http_version"`
	Pivot            string          `json:"pivot"`
	RawPath          string          `json:"raw_path"`
	CredentialID     int64           `json:"credential_id"`
	CredentialHeader string          `json:"credential_header"`
	Multipart        json.RawMessage `json:"multipart"`
}

type httpMultipartInput struct {
	Fields map[string]any      `json:"fields"`
	Files  []httpMultipartFile `json:"files"`
}

type httpMultipartFile struct {
	Field       string  `json:"field"`
	Filename    string  `json:"filename"`
	Content     *string `json:"content"`
	ContentType string  `json:"content_type"`
	Path        string  `json:"path"`
}

func runHTTPRequest(ctx context.Context, raw json.RawMessage, cfg HTTPRequestConfig) (actool.Result, error) {
	var in httpRequestInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("http_request 入参不是合法 JSON: " + err.Error()), nil
	}
	u, err := parseHTTPURL(in.URL)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if in.CredentialID > 0 && in.FollowRedirects {
		return actool.Errorf("带凭据的请求不能跟随重定向，请显式检查 Location 后再发下一次请求"), nil
	}
	method, err := httpMethod(in.Method)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if strings.TrimSpace(in.Method) == "" && hasMultipart(&in) {
		method = http.MethodPost
	}
	queryMap, err := parseObjectOrStringJSON(in.Query, "query")
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	headerMap, err := parseObjectOrStringJSON(in.Headers, "headers")
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if headerMap == nil {
		headerMap = map[string]any{}
	}
	if _, err := applyCredentialHeader(cfg, in.CredentialID, in.CredentialHeader, headerMap); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	target := buildRequestURL(u, queryMap)
	bodyBytes, contentType, err := requestBody(&in, cfg)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	timeout := in.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	if timeout < 1 {
		timeout = 1
	}
	if timeout > 60 {
		timeout = 60
	}
	httpVersion, err := normalizeHTTPVersion(in.HTTPVersion)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if strings.TrimSpace(in.RawPath) != "" {
		return runRawHTTPRequest(ctx, cfg, in, u, method, headerMap, queryMap, bodyBytes, contentType)
	}
	ex, err := executeHTTPExchange(ctx, cfg, in, target, method, headerMap, bodyBytes, contentType, httpVersion, timeout)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d %s\n", ex.StatusCode, http.StatusText(ex.StatusCode))
	fmt.Fprintf(&b, "url: %s\n", target.String())
	if loc := ex.Headers.Get("Location"); loc != "" {
		fmt.Fprintf(&b, "location: %s\n", loc)
	}
	fmt.Fprintf(&b, "elapsed_ms: %d\n", ex.ElapsedMS)
	if len(ex.SavedCookies) > 0 {
		fmt.Fprintf(&b, "cookies_saved: %s\n", strings.Join(ex.SavedCookies, ", "))
	}
	fmt.Fprintf(&b, "response_headers:\n%s", renderKeyHeaders(ex.Headers))

	runes := []rune(string(ex.Body))
	truncated := len(runes) > maxInlineBodyRunes
	shown := runes
	if truncated {
		shown = runes[:maxInlineBodyRunes]
	}
	b.WriteString("body:\n")
	b.WriteString(string(shown))
	if truncated {
		fmt.Fprintf(&b, "\n[body truncated: showing %d of %d characters]", maxInlineBodyRunes, len(runes))
		artifactName, aerr := writeHTTPArtifact(cfg.ArtifactDir, ex.StatusCode, ex.Body)
		switch {
		case aerr != nil:
			fmt.Fprintf(&b, "\nartifact_error: %s", aerr.Error())
		case artifactName != "":
			// Filename relative to ArtifactDir; prefix with artifact: for evidence_refs.
			fmt.Fprintf(&b, "\nartifact_path: %s", artifactName)
		}
	}
	if ex.SaveErr != nil {
		fmt.Fprintf(&b, "\ncookie_save_error: %s", ex.SaveErr.Error())
	}
	return actool.Text(b.String()), nil
}

// httpExchangeResult is one completed HTTP exchange. The http_request formatter
// and the internal response diff library share it so both paths keep the cookie
// jar, proxy recording, outbound gate and asset callback behaviour identical.
type httpExchangeResult struct {
	StatusCode   int
	Headers      http.Header
	Body         []byte
	ElapsedMS    int64
	SavedCookies []string
	SaveErr      error
}

func executeHTTPExchange(ctx context.Context, cfg HTTPRequestConfig, in httpRequestInput, target *url.URL, method string, headerMap map[string]any, bodyBytes []byte, contentType, httpVersion string, timeout int) (*httpExchangeResult, error) {
	notifyHostIdentityExfil(cfg, target, target.RawQuery, bodyBytes)
	pivotName := strings.TrimSpace(in.Pivot)
	mode := egress.ModeDirect
	var pivotEpoch int64
	if pivotName != "" {
		if cfg.Pivots == nil {
			return nil, fmt.Errorf("http_request 选择了 pivot，但当前运行未配置跳板管理器")
		}
		sess, ok := cfg.Pivots.Get(pivotName)
		if !ok || sess == nil {
			return nil, fmt.Errorf("跳板 %q 不存在（先用 pivot_open 或 pivot_list 查看）", pivotName)
		}
		if cfg.Proxy == "" {
			return nil, fmt.Errorf("未配置录制代理，已拒绝转发请求")
		}
		mode, pivotEpoch = egress.ModePivot, sess.StartedAt.UnixNano()
		cfg.Proxy = traffic.ProxyURLWithPivot(cfg.Proxy, cfg.TaskID, cfg.IntentID, sess.Index)
	}
	if _, err := checkHTTPEgress(ctx, cfg, target, pivotName, mode, pivotEpoch); err != nil {
		return nil, err
	}
	// 首次访问某目标前做一次任务级 WAF 预检；已有未过期记录直接复用。
	// 预检失败只影响提示，不阻断实际请求。
	releaseDefense := func() {}
	if cfg.Defenses != nil && cfg.TaskID > 0 && !cfg.SkipDefenseCheck {
		defense, _ := cfg.Defenses.Preflight(ctx, cfg, target, sanitizeSession(in.Session), strings.TrimSpace(in.Pivot), false)
		releaseDefense = cfg.Defenses.Acquire(ctx, cfg.TaskID, ServiceTargetKey(target), defense)
	}
	defer releaseDefense()

	session := sanitizeSession(in.Session)
	if cfg.CookieDir != "" && session != "none" && cfg.TaskID > 0 && SessionStateCheck != nil {
		if err := SessionStateCheck(cfg.TaskID, session); err != nil {
			return nil, err
		}
	}
	cookiePath := ""
	var jar *recordingCookieJar
	var unlock func()
	if cfg.CookieDir != "" && session != "none" {
		cookiePath = filepath.Join(cfg.CookieDir, session+".cookies")
		unlock = lockCookieFile(cookiePath)
	} else {
		unlock = func() {}
	}
	defer unlock()

	jar = newRecordingCookieJar()
	if cookiePath != "" {
		if err := jar.load(cookiePath); err != nil {
			return nil, fmt.Errorf("读取 Cookie 文件失败: %w", err)
		}
	}
	jar.beginCall()

	reqCtx, cancel := context.WithTimeout(withHTTPProxyURL(ctx, cfg.Proxy), time.Duration(timeout)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, target.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("构造请求失败: %w", err)
	}
	applyHeaders(req, headerMap)
	if contentType != "" && !hasHeader(req.Header, "Content-Type") {
		req.Header.Set("Content-Type", contentType)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", defaultHTTPUserAgent)
	}
	if cfg.DefenseProbe && cfg.Proxy != "" {
		req.Header.Set(traffic.DefenseProbeHeader, "1")
	} else if cfg.Defenses != nil && cfg.TaskID > 0 && !cfg.SkipDefenseCheck && cfg.Proxy != "" {
		req.Header.Set(traffic.DefenseManagedHeader, "1")
	}

	client := newHTTPClient(cfg, in.InsecureTLS, in.FollowRedirects, jar, httpVersion, func(next *http.Request) error {
		_, err := checkHTTPEgress(ctx, cfg, next.URL, pivotName, mode, pivotEpoch)
		if err != nil {
			return err
		}
		if cfg.BeforeRedirect != nil {
			return cfg.BeforeRedirect(ctx, next)
		}
		return nil
	})
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if cfg.Defenses != nil && cfg.TaskID > 0 && !cfg.SkipDefenseCheck {
			cfg.Defenses.ObserveError(ctx, cfg.TaskID, cfg.IntentID, target, err)
		}
		return nil, fmt.Errorf("请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseSize))
	elapsed := time.Since(start).Milliseconds()

	finalURL := target
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
	}
	// 平台录制代理的出口拦截提示与代理无法连通上游时的网关报错都不代表目标服务
	// 存活，不能据此登记资产。
	syntheticBody := bytes.HasPrefix(body, []byte("【ARTEX 平台管控·非目标防御】"))
	proxyGatewayError := cfg.Proxy != "" &&
		(resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusGatewayTimeout) &&
		resp.Header.Get("Server") == "" && resp.Header.Get("Date") == ""
	// 平台管控响应与代理网关错误不是目标防护，不能计入 WAF/封禁观察。
	if cfg.Defenses != nil && cfg.TaskID > 0 && !cfg.SkipDefenseCheck && !syntheticBody && !proxyGatewayError {
		cfg.Defenses.ObserveResponse(ctx, cfg.TaskID, cfg.IntentID, target, resp.StatusCode, resp.Header, body)
	}
	if cfg.OnResponse != nil && !syntheticBody && !proxyGatewayError &&
		resp.StatusCode >= 100 && resp.StatusCode < 600 {
		cfg.OnResponse(finalURL, resp.StatusCode, resp.Header, body, strings.TrimSpace(in.Pivot))
	}

	var saveErr error
	if cookiePath != "" {
		saveErr = jar.save(cookiePath)
	}
	return &httpExchangeResult{
		StatusCode: resp.StatusCode, Headers: resp.Header, Body: body,
		ElapsedMS: elapsed, SavedCookies: jar.savedNames(), SaveErr: saveErr,
	}, nil
}

// parseHTTPURL rejects anything that is not an absolute http(s) URL. It runs
// before any jar or transport is touched, so empty input stays a tool error.
func parseHTTPURL(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("url 必填，且必须以 http:// 或 https:// 开头")
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return nil, fmt.Errorf("url 必填，且必须以 http:// 或 https:// 开头")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url 解析失败: %v", err)
	}
	return u, nil
}

var allowedHTTPMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodDelete: true, http.MethodPatch: true, http.MethodHead: true,
	http.MethodOptions: true,
}

func httpMethod(raw string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if m == "" {
		return http.MethodGet, nil
	}
	if !allowedHTTPMethods[m] {
		return "", fmt.Errorf("不支持的 HTTP 方法 %q（可用 GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS）", raw)
	}
	return m, nil
}

func parseObjectOrStringJSON(raw json.RawMessage, field string) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		return obj, nil
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		str = strings.TrimSpace(str)
		if str == "" {
			return nil, nil
		}
		if err := json.Unmarshal([]byte(str), &obj); err == nil {
			return obj, nil
		}
	}
	return nil, fmt.Errorf("%s 入参必须是 JSON 对象", field)
}

func buildRequestURL(u *url.URL, query map[string]any) *url.URL {
	if len(query) > 0 {
		q := u.Query()
		for k, v := range query {
			q.Add(k, scalarString(v))
		}
		u.RawQuery = q.Encode()
	}
	return u
}

const (
	maxHTTPMultipartBytes     = 16 << 20
	maxHTTPMultipartFileBytes = 8 << 20
)

func hasMultipart(in *httpRequestInput) bool {
	return len(in.Multipart) > 0 && strings.TrimSpace(string(in.Multipart)) != "null"
}

// requestBody returns the body bytes and the Content-Type to apply when the
// caller did not set one explicitly.
func requestBody(in *httpRequestInput, cfg HTTPRequestConfig) ([]byte, string, error) {
	if hasMultipart(in) {
		if in.Body != "" || (len(in.JSON) > 0 && string(in.JSON) != "null") {
			return nil, "", fmt.Errorf("multipart 与 body/json 互斥，只能选择一种请求体")
		}
		var mp httpMultipartInput
		if err := json.Unmarshal(in.Multipart, &mp); err != nil {
			return nil, "", fmt.Errorf("multipart 入参不是合法 JSON: %v", err)
		}
		return buildHTTPMultipartBody(&mp, cfg)
	}
	if in.Body != "" {
		return []byte(in.Body), "", nil
	}
	if len(in.JSON) > 0 && string(in.JSON) != "null" {
		var v any
		if err := json.Unmarshal(in.JSON, &v); err != nil {
			return nil, "", fmt.Errorf("json 入参不是合法 JSON: %v", err)
		}
		encoded, err := json.Marshal(v)
		if err != nil {
			return nil, "", fmt.Errorf("json 入参序列化失败: %v", err)
		}
		return encoded, "application/json", nil
	}
	return nil, "", nil
}

func httpMultipartRoot(cfg HTTPRequestConfig) string {
	workDir := strings.TrimSpace(cfg.WorkDir)
	if workDir == "" || cfg.TaskID <= 0 {
		return ""
	}
	return filepath.Join(workDir, "tasks", strconv.FormatInt(cfg.TaskID, 10))
}

func readHTTPMultipartFile(cfg HTTPRequestConfig, rawPath string) ([]byte, error) {
	root := httpMultipartRoot(cfg)
	if root == "" {
		return nil, fmt.Errorf("本地文件上传需要任务上下文与工作目录")
	}
	rel, err := db.ValidateArtifactPath(rawPath)
	if err != nil {
		return nil, err
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("打开任务工作目录失败：%w", err)
	}
	defer dir.Close()
	f, err := dir.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path 必须是任务工作目录内的普通文件")
	}
	if info.Size() > maxHTTPMultipartFileBytes {
		return nil, fmt.Errorf("上传文件超过 8 MiB 上限")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxHTTPMultipartFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxHTTPMultipartFileBytes {
		return nil, fmt.Errorf("上传文件超过 8 MiB 上限")
	}
	return data, nil
}

func sanitizeMultipartFilename(name string) string {
	name = strings.TrimSpace(name)
	name = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(name)
	return name
}

func buildHTTPMultipartBody(mp *httpMultipartInput, cfg HTTPRequestConfig) ([]byte, string, error) {
	if len(mp.Fields) == 0 && len(mp.Files) == 0 {
		return nil, "", fmt.Errorf("multipart 至少需要 fields 或 files 之一")
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	total := 0
	keys := make([]string, 0, len(mp.Fields))
	for key := range mp.Fields {
		if strings.TrimSpace(key) == "" {
			return nil, "", fmt.Errorf("multipart.fields 字段名不能为空")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := scalarString(mp.Fields[key])
		total += len(key) + len(value)
		if total > maxHTTPMultipartBytes {
			return nil, "", fmt.Errorf("multipart 请求体超过 16 MiB 上限")
		}
		if err := writer.WriteField(key, value); err != nil {
			return nil, "", err
		}
	}
	for index, file := range mp.Files {
		field := strings.TrimSpace(file.Field)
		if field == "" {
			return nil, "", fmt.Errorf("multipart.files[%d].field 必填", index)
		}
		hasContent := file.Content != nil
		hasPath := strings.TrimSpace(file.Path) != ""
		if hasContent == hasPath {
			return nil, "", fmt.Errorf("multipart.files[%d] 必须且只能提供 content 或 path", index)
		}
		var (
			data     []byte
			filename = sanitizeMultipartFilename(file.Filename)
		)
		if hasContent {
			data = []byte(*file.Content)
		} else {
			loaded, err := readHTTPMultipartFile(cfg, file.Path)
			if err != nil {
				return nil, "", fmt.Errorf("multipart.files[%d] 读取文件失败：%s", index, err.Error())
			}
			data = loaded
			if filename == "" {
				filename = filepath.Base(strings.ReplaceAll(strings.TrimSpace(file.Path), "\\", "/"))
			}
		}
		if filename == "" {
			filename = "blob"
		}
		contentType := strings.TrimSpace(file.ContentType)
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		if _, _, err := mime.ParseMediaType(contentType); err != nil {
			return nil, "", fmt.Errorf("multipart.files[%d].content_type 无效：%s", index, contentType)
		}
		total += len(data)
		if total > maxHTTPMultipartBytes {
			return nil, "", fmt.Errorf("multipart 请求体超过 16 MiB 上限")
		}
		header := make(textproto.MIMEHeader)
		header.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{
			"name": field, "filename": filename,
		}))
		header.Set("Content-Type", contentType)
		part, err := writer.CreatePart(header)
		if err != nil {
			return nil, "", err
		}
		if _, err := part.Write(data); err != nil {
			return nil, "", err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, "", err
	}
	return body.Bytes(), writer.FormDataContentType(), nil
}

func applyHeaders(req *http.Request, headers map[string]any) {
	for k, v := range headers {
		if k == "" {
			continue
		}
		val := scalarString(v)
		// Go ignores Header.Set("Host"); the request field is the only honored path.
		if strings.EqualFold(k, "Host") {
			req.Host = val
			continue
		}
		req.Header.Set(k, val)
	}
}

// scalarString renders a header/query value. Objects and arrays become compact
// JSON so a structured value is still transmitted predictably.
func scalarString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	default:
		enc, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return string(enc)
	}
}

func hasHeader(h http.Header, key string) bool {
	for k := range h {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

type httpProxyCtxKey struct{}

func withHTTPProxyURL(ctx context.Context, raw string) context.Context {
	if strings.TrimSpace(raw) == "" {
		return ctx
	}
	pu, err := url.Parse(raw)
	if err != nil {
		return ctx
	}
	return context.WithValue(ctx, httpProxyCtxKey{}, pu)
}

// httpTransportKey identifies one reusable transport by its TLS verification
// policy. Per-run proxy credentials travel on the request context so finished
// intents never accumulate distinct *http.Transport instances, while Go's
// connectMethodKey still isolates pooled connections per proxy userinfo.
type httpTransportKey struct {
	caCert     string
	caMtime    int64
	insecure   bool
	forceHTTP1 bool
}

var httpTransportCache sync.Map

func normalizeHTTPVersion(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto", nil
	case "1.1", "http/1.1", "http1.1":
		return "1.1", nil
	case "2", "h2", "http/2", "http2":
		return "2", nil
	default:
		return "", fmt.Errorf("http_version 只接受 auto、1.1 或 2")
	}
}

func newHTTPClient(cfg HTTPRequestConfig, insecureTLS, followRedirects bool, jar *recordingCookieJar, httpVersion string, checkRedirect func(*http.Request) error) *http.Client {
	tr := httpTransportFor(cfg, insecureTLS, httpVersion == "1.1")
	c := &http.Client{Transport: tr, Jar: jar}
	if followRedirects {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if checkRedirect != nil {
				return checkRedirect(req)
			}
			return nil
		}
	} else {
		c.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return c
}

func httpTransportFor(cfg HTTPRequestConfig, insecureTLS, forceHTTP1 bool) *http.Transport {
	key := httpTransportKey{caCert: cfg.CACert, insecure: insecureTLS, forceHTTP1: forceHTTP1}
	if cfg.CACert != "" {
		if fi, err := os.Stat(cfg.CACert); err == nil {
			key.caMtime = fi.ModTime().UnixNano()
		}
	}
	if cached, ok := httpTransportCache.Load(key); ok {
		return cached.(*http.Transport)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = 64
	tr.MaxIdleConnsPerHost = 8
	tr.IdleConnTimeout = 60 * time.Second
	if forceHTTP1 {
		// A gateway that parses the upgraded request differently from HTTP/1.1 is
		// only reproducible when the connection stays on HTTP/1.1.
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		if pu, ok := req.Context().Value(httpProxyCtxKey{}).(*url.URL); ok {
			return pu, nil
		}
		return nil, nil
	}
	switch {
	case insecureTLS:
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	case cfg.CACert != "":
		if pem, err := os.ReadFile(cfg.CACert); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	actual, _ := httpTransportCache.LoadOrStore(key, tr)
	return actual.(*http.Transport)
}

var keyResponseHeaders = []string{
	"Content-Type", "Content-Length", "Server", "Location",
	"WWW-Authenticate", "Allow", "X-Powered-By",
}

func renderKeyHeaders(h http.Header) string {
	var b strings.Builder
	for _, k := range keyResponseHeaders {
		if v := h.Values(k); len(v) > 0 {
			fmt.Fprintf(&b, "  %s: %s\n", k, strings.Join(v, ", "))
		}
	}
	return b.String()
}

func writeHTTPArtifact(dir string, statusCode int, body []byte) (string, error) {
	if dir == "" {
		return "", nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	// 状态码写进文件名后，核验无需依赖最近 100 条快照也能识别错误页产物。
	name := fmt.Sprintf("http-%d.body", time.Now().UnixNano())
	if statusCode > 0 {
		name = fmt.Sprintf("http-%d-%d.body", time.Now().UnixNano(), statusCode)
	}
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		return "", err
	}
	return name, nil
}

// sanitizeSession keeps a session name path-safe and maps an absent/illegal
// name to "default". "none" is preserved as the stateless marker.
func sanitizeSession(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "default"
	}
	if strings.EqualFold(s, "none") {
		return "none"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

// --- Netscape cookie session ---

// netscapeCookie is one row of a curl cookies.txt file.
type netscapeCookie struct {
	Domain      string // without the leading dot; includeSubdomains says whether it applies to subdomains
	IncludeSubs bool
	Path        string
	Secure      bool
	Expires     int64 // unix seconds; 0 = session cookie
	Name        string
	Value       string
	HTTPOnly    bool
}

func (c netscapeCookie) key() string {
	return c.Domain + "\x00" + c.Path + "\x00" + c.Name
}

// recordingCookieJar wraps cookiejar (domain/path/expiry rules, public suffix
// checks) and keeps the serializable entry set so Set-Cookie results can be
// written back to a Netscape file.
type recordingCookieJar struct {
	jar     *cookiejar.Jar
	mu      sync.Mutex
	entries map[string]netscapeCookie
	touched []string
}

func newRecordingCookieJar() *recordingCookieJar {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	return &recordingCookieJar{jar: jar, entries: map[string]netscapeCookie{}}
}

func (j *recordingCookieJar) beginCall() {
	j.mu.Lock()
	j.touched = j.touched[:0]
	j.mu.Unlock()
}

func (j *recordingCookieJar) Cookies(u *url.URL) []*http.Cookie {
	return j.jar.Cookies(cookieJarURL(u))
}

// defaultCookiePath mirrors the cookiejar rule for a Set-Cookie without Path:
// the request path up to, but not including, its last slash.
func defaultCookiePath(requestPath string) string {
	if requestPath == "" || requestPath[0] != '/' {
		return "/"
	}
	dir := requestPath[:strings.LastIndex(requestPath, "/")]
	if dir == "" {
		return "/"
	}
	return dir
}

func cookieJarURL(u *url.URL) *url.URL {
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !strings.Contains(host, ":") {
		return u
	}
	copy := *u
	copy.Host = cookieURLHost(ip.String())
	return &copy
}

func cookieURLHost(host string) string {
	if strings.Contains(host, ":") {
		// cookiejar strips IPv6 brackets only when the host includes a port.
		return net.JoinHostPort(host, "80")
	}
	return host
}

// accepted reports whether cookiejar kept the cookie for the request URL. It is
// the persistence filter for Set-Cookie: rejected domains never reach the file.
func (j *recordingCookieJar) accepted(u *url.URL, c *http.Cookie) bool {
	host := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.Domain)), ".")
	if host == "" {
		host = u.Hostname()
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "http"
	}
	if c.Secure {
		scheme = "https"
	}
	path := c.Path
	if path == "" {
		path = defaultCookiePath(u.Path)
	}
	probe := &url.URL{Scheme: scheme, Host: cookieURLHost(host), Path: path}
	for _, got := range j.jar.Cookies(probe) {
		if got.Name == c.Name && got.Value == c.Value {
			return true
		}
	}
	return false
}

func (j *recordingCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u.Scheme != "http" && u.Scheme != "https" {
		return
	}
	u = cookieJarURL(u)
	host := strings.TrimSuffix(u.Hostname(), ".")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		var err error
		host, err = idna.Lookup.ToASCII(host)
		if err != nil {
			return
		}
		host = strings.ToLower(host)
	}
	now := time.Now()
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, c := range cookies {
		if c.Name == "" {
			continue
		}
		domain := host
		if c.Domain != "" {
			domain = strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		}
		path := c.Path
		if path == "" || path[0] != '/' {
			path = defaultCookiePath(u.Path)
		}
		// Probe an isolated jar with a live cookie so invalid domains cannot
		// delete existing entries and same-name cookies cannot mask rejection.
		probe := newRecordingCookieJar()
		candidate := *c
		candidate.MaxAge = 0
		candidate.Expires = time.Time{}
		candidate.Path = path
		probe.jar.SetCookies(u, []*http.Cookie{&candidate})
		if !probe.accepted(u, &candidate) {
			continue
		}
		includeSubs := c.Domain != "" && net.ParseIP(host) == nil && publicsuffix.List.PublicSuffix(domain) != domain
		key := domain + "\x00" + path + "\x00" + c.Name
		j.jar.SetCookies(u, []*http.Cookie{c})
		if c.MaxAge < 0 || (c.MaxAge == 0 && !c.Expires.IsZero() && !c.Expires.After(now)) {
			delete(j.entries, key)
			continue
		}
		var expires int64
		switch {
		case c.MaxAge > 0:
			expires = now.Add(time.Duration(c.MaxAge) * time.Second).Unix()
		case !c.Expires.IsZero():
			expires = c.Expires.Unix()
		}
		j.entries[key] = netscapeCookie{
			Domain: domain, IncludeSubs: includeSubs, Path: path,
			Secure: c.Secure, Expires: expires, Name: c.Name, Value: c.Value,
			HTTPOnly: c.HttpOnly,
		}
		j.touched = append(j.touched, c.Name)
	}
}

// mergeSetCookies applies verified response cookies using their own scopes.
func (j *recordingCookieJar) mergeSetCookies(u *url.URL, cookies []*http.Cookie) {
	j.SetCookies(u, cookies)
}

func (j *recordingCookieJar) savedNames() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, n := range j.touched {
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (j *recordingCookieJar) load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	now := time.Now().Unix()
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		entry, ok := parseNetscapeLine(line)
		if !ok {
			continue
		}
		if ip := net.ParseIP(entry.Domain); ip != nil {
			entry.Domain = ip.String()
		}
		if entry.Expires != 0 && entry.Expires <= now {
			continue
		}
		if entry.Path == "" {
			entry.Path = "/"
		}
		cookie := &http.Cookie{
			Name: entry.Name, Value: entry.Value, Path: entry.Path,
			Secure: entry.Secure, HttpOnly: entry.HTTPOnly,
		}
		if entry.IncludeSubs {
			cookie.Domain = entry.Domain
		}
		if entry.Expires != 0 {
			cookie.Expires = time.Unix(entry.Expires, 0)
		}
		scheme := "http"
		if entry.Secure {
			scheme = "https"
		}
		cookieURL := &url.URL{Scheme: scheme, Host: cookieURLHost(entry.Domain)}
		j.jar.SetCookies(cookieURL, []*http.Cookie{cookie})
		if !j.accepted(cookieURL, cookie) {
			continue
		}
		j.mu.Lock()
		j.entries[entry.key()] = entry
		j.mu.Unlock()
	}
	return nil
}

func (j *recordingCookieJar) save(path string) error {
	j.mu.Lock()
	rows := make([]netscapeCookie, 0, len(j.entries))
	for _, e := range j.entries {
		rows = append(rows, e)
	}
	j.mu.Unlock()
	sort.Slice(rows, func(a, b int) bool {
		if rows[a].Domain != rows[b].Domain {
			return rows[a].Domain < rows[b].Domain
		}
		if rows[a].Path != rows[b].Path {
			return rows[a].Path < rows[b].Path
		}
		return rows[a].Name < rows[b].Name
	})

	var b strings.Builder
	b.WriteString("# Netscape HTTP Cookie File\n")
	b.WriteString("# https://curl.se/docs/http-cookies.html\n")
	b.WriteString("# This file was generated by artex http_request. Edit at your own risk.\n\n")
	for _, e := range rows {
		domain := e.Domain
		if e.IncludeSubs {
			domain = "." + domain
		}
		if e.HTTPOnly {
			domain = "#HttpOnly_" + domain
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			domain, strings.ToUpper(strconv.FormatBool(e.IncludeSubs)),
			cleanCookieField(e.Path), strings.ToUpper(strconv.FormatBool(e.Secure)),
			e.Expires, cleanCookieField(e.Name), cleanCookieField(e.Value))
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cookies-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

// parseNetscapeLine accepts the 7-column format curl reads and writes, including
// the "#HttpOnly_" domain prefix in any letter case. A trailing empty value that
// left only six columns after the trailing tab was stripped is completed. Comment
// lines that are not HttpOnly rows are ignored.
func parseNetscapeLine(line string) (netscapeCookie, bool) {
	var e netscapeCookie
	httpOnly := false
	const httpOnlyPrefix = "#HttpOnly_"
	if len(line) >= len(httpOnlyPrefix) && strings.EqualFold(line[:len(httpOnlyPrefix)], httpOnlyPrefix) {
		httpOnly = true
		line = line[len(httpOnlyPrefix):]
	} else if strings.HasPrefix(line, "#") {
		return e, false
	}
	cols := strings.Split(line, "\t")
	if len(cols) == 6 {
		cols = append(cols, "")
	}
	if len(cols) != 7 {
		return e, false
	}
	domain := strings.TrimSpace(cols[0])
	includeSubs := strings.EqualFold(strings.TrimSpace(cols[1]), "TRUE")
	secure := strings.EqualFold(strings.TrimSpace(cols[3]), "TRUE")
	expires, err := strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64)
	if err != nil {
		return e, false
	}
	if domain == "" || cols[5] == "" {
		return e, false
	}
	e.Domain = strings.TrimPrefix(domain, ".")
	e.IncludeSubs = includeSubs || strings.HasPrefix(domain, ".")
	e.Path = cols[2]
	e.Secure = secure
	e.Expires = expires
	e.Name = cols[5]
	e.Value = cols[6]
	e.HTTPOnly = httpOnly
	return e, true
}

func cleanCookieField(s string) string {
	return strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(s)
}

var cookieFileLocks sync.Map // absolute cookie file path -> *sync.Mutex

// lockCookieFile serializes load→send→save for one cookie file so concurrent
// calls in the same session cannot overwrite each other's Set-Cookie results.
func lockCookieFile(path string) func() {
	v, _ := cookieFileLocks.LoadOrStore(filepath.Clean(path), &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// loopbackDestination reports a host-local target. It identifies the only
// destination a standalone caller (no task run, no wired egress guard) may reach
// directly.
func loopbackDestination(target *url.URL) bool {
	if target == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(target.Hostname()))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkHTTPEgress resolves the target and applies the task's outbound policy
// before a normal HTTP exchange. Raw-path requests share it so the direct path
// cannot bypass scope, pacing, time-window or emergency-stop checks.
func checkHTTPEgress(ctx context.Context, cfg HTTPRequestConfig, target *url.URL, pivotName, mode string, pivotEpoch int64) ([]net.IP, error) {
	if cfg.Egress == nil {
		// A nil guard is never allowed to tunnel to a target. The only remaining
		// path is a standalone, non-task caller reaching its own loopback interface
		// (the fixed-config tool and its unit tests). Task runs and every external
		// destination are refused rather than silently dialed.
		if cfg.RequireEgress || RunInfoFrom(ctx).TaskID > 0 || !loopbackDestination(target) {
			return nil, fmt.Errorf("任务 HTTP 请求缺少出站检查实例")
		}
		return nil, nil
	}
	host := target.Hostname()
	port := target.Port()
	if port == "" {
		if strings.EqualFold(target.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	portNum, err := strconv.Atoi(port)
	if err != nil {
		return nil, fmt.Errorf("目标端口无效：%s", port)
	}
	ips, err := cfg.Egress.ResolveHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("解析目标 %s 失败：%w", host, err)
	}
	checkReq := egress.CheckRequest{
		Mode:               mode,
		TaskID:             cfg.TaskID,
		Host:               host,
		Port:               portNum,
		RawURL:             target.String(),
		AutoPivotScope:     cfg.AutoPivotScope,
		PivotCloudMetadata: cfg.PivotCloudMetadata,
		PivotName:          pivotName,
		PivotEpoch:         pivotEpoch,
		ResolvedIPs:        ips,
	}
	decision, checked := cfg.Egress.ResolveAndCheck(ctx, checkReq)
	if !decision.Allowed {
		return nil, fmt.Errorf("出站检查拒绝：%s", decision.Reason)
	}
	if len(checked) == 0 {
		checked = ips
	}
	checkReq.ResolvedIPs = checked
	paced, err := cfg.Egress.Wait(ctx, cfg.TaskID)
	if err != nil {
		return nil, fmt.Errorf("任务执行速率等待失败：%w", err)
	}
	if paced {
		if after := cfg.Egress.Check(checkReq); !after.Allowed {
			return nil, fmt.Errorf("限速等待后出站复核拒绝：%s", after.Reason)
		}
	}
	return checked, nil
}

// runRawHTTPRequest writes a raw HTTP/1.1 request line. It deliberately bypasses
// :8788 and net/url rewriting so ../, ;params, %xx and // survive to the target.
func runRawHTTPRequest(ctx context.Context, cfg HTTPRequestConfig, in httpRequestInput, u *url.URL, method string, headerMap, queryMap map[string]any, body []byte, contentType string) (actool.Result, error) {
	if cfg.Egress == nil {
		return actool.Errorf("raw_path 模式需要出站保护实例；当前运行未配置"), nil
	}
	target := buildRequestURL(u, queryMap)
	host := target.Hostname()
	port := target.Port()
	if port == "" {
		if strings.EqualFold(target.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := in.RawPath
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if target.RawQuery != "" && !strings.Contains(path, "?") {
		path += "?" + target.RawQuery
	}
	notifyHostIdentityExfil(cfg, target, path, body)
	pivotName := strings.TrimSpace(in.Pivot)
	mode := egress.ModeDirect
	var session *pivot.Session
	var pivotEpoch int64
	if pivotName != "" {
		if cfg.Pivots == nil {
			return actool.Errorf("raw_path 选择了 pivot，但当前运行未配置跳板管理器"), nil
		}
		var ok bool
		session, ok = cfg.Pivots.Get(pivotName)
		if !ok || !session.IsHealthy() || session.Driver() == nil {
			return actool.Errorf(fmt.Sprintf("跳板 %q 不可用", pivotName)), nil
		}
		mode, pivotEpoch = egress.ModePivot, session.StartedAt.UnixNano()
	}
	// Resolve locally, check every address, and dial a checked address. A pivot
	// must not resolve the name on the remote side after this decision.
	checked, egressErr := checkHTTPEgress(ctx, cfg, target, pivotName, mode, pivotEpoch)
	if egressErr != nil {
		return actool.Errorf(egressErr.Error()), nil
	}
	if cfg.AuthLimiter != nil {
		allowed, why := cfg.AuthLimiter.Check(cfg.TaskID, host, path)
		if !allowed {
			return actool.Errorf("认证风暴限流拒绝：" + why), nil
		}
	}
	timeout := in.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	timeout = minInt(timeout, 60)
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	// Dial the addresses the policy approved, not a fresh DNS answer for the name.
	addr := net.JoinHostPort(host, port)
	var conn net.Conn
	var lastErr error
	for _, ip := range checked {
		targetAddr := net.JoinHostPort(ip.String(), port)
		if session != nil {
			conn, lastErr = session.Driver().DialContext(runCtx, "tcp", targetAddr)
		} else {
			d := net.Dialer{}
			conn, lastErr = d.DialContext(runCtx, "tcp", targetAddr)
		}
		if lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		return actool.Errorf("连接 " + addr + " 失败：" + lastErr.Error()), nil
	}
	defer conn.Close()
	if strings.EqualFold(target.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: in.InsecureTLS})
		if err := tlsConn.HandshakeContext(runCtx); err != nil {
			return actool.Errorf("TLS 握手失败：" + err.Error()), nil
		}
		conn = tlsConn
	}
	_ = conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))

	var req strings.Builder
	req.WriteString(method + " " + path + " HTTP/1.1\r\n")
	req.WriteString("Host: " + target.Host + "\r\n")
	keys := make([]string, 0, len(headerMap))
	for k := range headerMap {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Connection") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		req.WriteString(k + ": " + strings.TrimSpace(fmt.Sprint(headerMap[k])) + "\r\n")
	}
	if len(body) > 0 {
		if contentType != "" && !hasHeaderValue(headerMap, "Content-Type") {
			req.WriteString("Content-Type: " + contentType + "\r\n")
		}
		req.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	}
	if !hasHeaderValue(headerMap, "User-Agent") {
		req.WriteString("User-Agent: " + defaultHTTPUserAgent + "\r\n")
	}
	req.WriteString("Connection: close\r\n\r\n")
	rawReq := append([]byte(req.String()), body...)
	if _, err := conn.Write(rawReq); err != nil {
		return actool.Errorf("写入原始请求失败：" + err.Error()), nil
	}
	rawResp, readErr := io.ReadAll(io.LimitReader(conn, maxHTTPResponseSize+1))
	if readErr != nil && len(rawResp) == 0 {
		return actool.Errorf("读取响应失败：" + readErr.Error()), nil
	}
	truncated := len(rawResp) > maxHTTPResponseSize
	if truncated {
		rawResp = rawResp[:maxHTTPResponseSize]
	}
	status := 0
	if line, _, ok := strings.Cut(string(rawResp), "\n"); ok {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 {
			status, _ = strconv.Atoi(fields[1])
		}
	}
	trafficRef := ""
	if cfg.RawRecorder != nil {
		id, rerr := cfg.RawRecorder.RecordRawExchange(cfg.TaskID, cfg.IntentID, target.String(), rawReq, rawResp)
		if rerr != nil {
			return actool.Errorf("原始交互录制失败：" + rerr.Error()), nil
		}
		trafficRef = id
	}
	if cfg.AuthLimiter != nil && status > 0 {
		cfg.AuthLimiter.Record(cfg.TaskID, host, path, status, int64(len(rawResp)))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "raw_path: %s\nstatus: %d\ntraffic: %s\nelapsed_ms: unknown\n", path, status, trafficRef)
	if truncated {
		fmt.Fprintf(&b, "truncated: true (limit %d bytes)\n", maxHTTPResponseSize)
	}
	b.WriteString("response:\n")
	b.WriteString(string([]rune(string(rawResp))[:minInt(len([]rune(string(rawResp))), maxInlineBodyRunes)]))
	return actool.Text(b.String()), nil
}

// applyCredentialHeader decrypts a task credential for one request and injects it
// as an HTTP header. The plaintext never leaves this call: it is not returned,
// logged or echoed by the tool.
func applyCredentialHeader(cfg HTTPRequestConfig, credentialID int64, requested string, headers map[string]any) (string, error) {
	if credentialID <= 0 {
		return "", nil
	}
	if cfg.TaskID <= 0 || cfg.Credentials == nil {
		return "", fmt.Errorf("credential_id 需要任务凭据服务；当前运行未配置")
	}
	secret, meta, err := cfg.Credentials.Decrypt(cfg.TaskID, credentialID)
	if err != nil {
		return "", fmt.Errorf("读取凭据失败：%w", err)
	}
	name := strings.TrimSpace(requested)
	if name == "" && meta != nil {
		name = strings.TrimSpace(meta.HeaderName)
	}
	if name == "" {
		return "", fmt.Errorf("凭据 #%d 未登记 header_name，请传 credential_header", credentialID)
	}
	if strings.ContainsAny(name, "\r\n:") {
		return "", fmt.Errorf("credential_header 不是合法请求头名")
	}
	switch strings.ToLower(name) {
	case "host", "content-length", "connection", "transfer-encoding":
		return "", fmt.Errorf("credential_header 不能覆盖 %s", name)
	}
	for key := range headers {
		if strings.EqualFold(key, name) {
			return "", fmt.Errorf("headers 已包含 %s；凭据注入不能与显式请求头同名", name)
		}
	}
	headers[name] = secret
	return name, nil
}

func hasHeaderValue(headers map[string]any, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
