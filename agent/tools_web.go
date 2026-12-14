package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	webReconMaxRequests = 40
	webReconMaxBody     = 1 << 20
)

var (
	webReconScriptSrc   = regexp.MustCompile(`(?is)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	webReconSourceMap   = regexp.MustCompile(`(?m)sourceMappingURL=([^\s*]+)`)
	webReconEndpoint    = regexp.MustCompile(`["'](/[A-Za-z0-9_\-./?=&%:;{}$@!~+,*]+)["']`)
	webReconConnString  = regexp.MustCompile(`(?i)\b(jdbc:[a-z0-9]+://[^\s"'<>]+|redis://[^\s"'<>]+|mongodb://[^\s"'<>]+|postgres(?:ql)?://[^\s"'<>]+|mysql://[^\s"'<>]+)`)
	webReconSecretValue = regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|token|access[_-]?key|api[_-]?key)[\\"']*\s*[:=]\s*["']([^"']{4,256})["']`)
)

var webReconDefaultPaths = []string{
	"/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/v2/api-docs",
	"/swagger-resources", "/doc.html", "/actuator", "/actuator/env", "/actuator/mappings",
}

type webReconEndpointInfo struct {
	Path    string   `json:"path"`
	Methods []string `json:"methods"`
	Params  []string `json:"params,omitempty"`
	Auth    bool     `json:"auth"`
	Source  string   `json:"source"`
}

func (t *ToolSet) webRecon() actool.CoreTool {
	return writeTool("web_recon",
		"纯 Go 探测 OpenAPI/Swagger/Actuator/Knife4j 与前端 .js/.js.map，展开 $ref、枚举与 multipart 参数骨架，保留分号路径参数，提取端点、方法、鉴权标记与连接串/密钥线索。只做读取与解析，不发送业务请求；清单写入任务产物目录并返回摘要。",
		obj(map[string]any{
			"base_url":     str("站点根地址，如 http://10.0.0.5:8080"),
			"paths":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "额外探测路径（可选）"},
			"pivot":        str("跳板名称（可选）"),
			"insecure_tls": map[string]any{"type": "boolean", "description": "跳过 TLS 证书校验"},
			"timeout_ms":   intp("单请求超时毫秒数，默认 8000"),
			"max_js":       intp("最多解析多少个前端脚本，默认 10，上限 20"),
		}, "base_url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				BaseURL     string   `json:"base_url"`
				Paths       []string `json:"paths"`
				Pivot       string   `json:"pivot"`
				InsecureTLS bool     `json:"insecure_tls"`
				TimeoutMS   int      `json:"timeout_ms"`
				MaxJS       int      `json:"max_js"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("web_recon 参数不是合法 JSON：" + err.Error()), nil
			}
			base, err := parseHTTPURL(a.BaseURL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pivotName := strings.TrimSpace(a.Pivot)
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = 8 * time.Second
			}
			maxJS := a.MaxJS
			if maxJS <= 0 {
				maxJS = 10
			}
			if maxJS > 20 {
				maxJS = 20
			}
			// One run issues many requests, so pacing and the destination check run
			// per request here. A pooled connection outlives the DNS answer and the
			// policy that authorized it: after a rule change or a DNS change it may
			// still point at an address the current policy forbids. Keep-alive is
			// therefore off, and every request dials the address dialTarget resolves
			// and authorizes at that moment.
			client := &http.Client{
				Timeout: timeout,
				Transport: &webEgressTransport{
					base: &http.Transport{
						DisableKeepAlives: true,
						DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
							rawURL, _ := ctx.Value(webDialURLKey{}).(string)
							return t.dialTarget(ctx, pivotName, network, addr, rawURL)
						},
						TLSClientConfig: &tls.Config{InsecureSkipVerify: a.InsecureTLS},
					},
					check: func(ctx context.Context, req *http.Request) error {
						if err := t.checkEgress(ctx, pivotName, req.URL.Hostname(), webURLPort(req.URL), req.URL.String()); err != nil {
							return &webEgressDeniedError{err: err}
						}
						return nil
					},
				},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			budget := webReconMaxRequests
			type fetchResult struct {
				path  string
				url   string
				body  []byte
				code  int
				ctype string
			}
			var fetched []fetchResult
			paths := append(append([]string{}, webReconDefaultPaths...), a.Paths...)
			seen := map[string]bool{}
			for _, p := range paths {
				if budget <= 0 {
					break
				}
				p = strings.TrimSpace(p)
				if p == "" || seen[p] {
					continue
				}
				seen[p] = true
				budget--
				u := *base
				if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
					pu, perr := url.Parse(p)
					if perr != nil {
						continue
					}
					u = *pu
				} else {
					u.Path = strings.TrimRight(base.Path, "/") + "/" + strings.TrimLeft(p, "/")
					u.RawQuery = ""
					if i := strings.Index(p, "?"); i >= 0 {
						u.Path = strings.TrimRight(base.Path, "/") + "/" + strings.TrimLeft(p[:i], "/")
						u.RawQuery = p[i+1:]
					}
				}
				body, code, ctype, ferr := webReconFetch(ctx, client, u.String(), base.String())
				if ferr != nil {
					if reason, denied := webEgressDenial(ferr); denied && strings.EqualFold(u.Hostname(), base.Hostname()) {
						return actool.Errorf("web_recon 被出站检查拒绝：" + reason), nil
					}
					continue
				}
				fetched = append(fetched, fetchResult{path: u.Path, url: u.String(), body: body, code: code, ctype: ctype})
			}
			endpoints := make([]webReconEndpointInfo, 0)
			clues := make([]map[string]any, 0)
			specFiles := make([]string, 0)
			jsFiles := make([]string, 0)
			scripts := map[string]bool{}
			for _, f := range fetched {
				if f.code != http.StatusOK || len(f.body) == 0 {
					continue
				}
				trimmed := strings.TrimSpace(string(f.body))
				if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
					if eps, ok := parseOpenAPIDocument(f.body, f.url); ok {
						endpoints = append(endpoints, eps...)
						specFiles = append(specFiles, f.url)
						continue
					}
				}
				if strings.Contains(strings.ToLower(f.ctype), "html") {
					for _, m := range webReconScriptSrc.FindAllSubmatch(f.body, -1) {
						src := strings.TrimSpace(string(m[1]))
						if src == "" || strings.HasPrefix(src, "data:") {
							continue
						}
						abs := resolveWebReconURL(base, src)
						if abs == "" || scripts[abs] {
							continue
						}
						scripts[abs] = true
						if len(jsFiles) >= maxJS || budget <= 0 {
							continue
						}
						budget--
						body, code, _, jerr := webReconFetch(ctx, client, abs, base.String())
						if jerr != nil || code != http.StatusOK || len(body) == 0 {
							continue
						}
						jsFiles = append(jsFiles, abs)
						endpoints = append(endpoints, parseJSEndpoints(body, abs)...)
						clues = append(clues, parseJSClues(body, abs)...)
						if sm := webReconSourceMap.FindSubmatch(body); sm != nil {
							smURL := resolveWebReconURL(base, strings.TrimSpace(string(sm[1])))
							if smURL != "" && budget > 0 {
								budget--
								if smBody, smCode, _, serr := webReconFetch(ctx, client, smURL, base.String()); serr == nil && smCode == http.StatusOK {
									jsFiles = append(jsFiles, smURL)
									endpoints = append(endpoints, parseJSEndpoints(smBody, smURL)...)
									clues = append(clues, parseJSClues(smBody, smURL)...)
								}
							}
						}
					}
				}
			}
			endpoints = dedupeWebEndpoints(endpoints)
			clues = dedupeWebClues(clues)
			captured := t.captureWebReconClues(base.String(), clues)
			inventory := map[string]any{
				"base_url": base.String(), "spec_files": specFiles, "js_files": jsFiles,
				"endpoints": endpoints, "clues": clues, "captured_credentials": captured,
			}
			raw, _ := json.MarshalIndent(inventory, "", "  ")
			artifact := t.writeIntranetArtifact("web-recon", raw)
			summary := map[string]any{
				"base_url": base.String(), "endpoint_count": len(endpoints),
				"spec_files": specFiles, "js_count": len(jsFiles),
				"clue_count": len(clues), "captured_credentials": captured,
				"endpoints_sample": firstWebEndpoints(endpoints, 40),
				"clues_sample":     firstWebClues(clues, 20),
			}
			if artifact != "" {
				summary["artifact"] = artifact
			}
			return jsonResult(summary)
		})
}

// webDialURLKey carries the request URL from RoundTrip to the transport's dial,
// so the dial-time policy check sees the same URL rules as the request check.
type webDialURLKey struct{}

// webEgressTransport runs the task's egress check once per HTTP request, before
// the request is sent. One web_recon run issues dozens of requests; checking only
// at entry would pace and authorize a fraction of them.
type webEgressTransport struct {
	base  http.RoundTripper
	check func(ctx context.Context, req *http.Request) error
}

func (p *webEgressTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := p.check(req.Context(), req); err != nil {
		return nil, err
	}
	ctx := context.WithValue(req.Context(), webDialURLKey{}, req.URL.String())
	return p.base.RoundTrip(req.WithContext(ctx))
}

// webEgressDeniedError marks one request refused by the task's egress policy, so
// the tool reports the refusal instead of silently skipping the URL.
type webEgressDeniedError struct{ err error }

func (e *webEgressDeniedError) Error() string { return e.err.Error() }
func (e *webEgressDeniedError) Unwrap() error { return e.err }

func webEgressDenial(err error) (string, bool) {
	var denied *webEgressDeniedError
	if errors.As(err, &denied) {
		return denied.err.Error(), true
	}
	return "", false
}

// webURLPort returns the port the request is sent to, using the scheme default
// when the URL omits it.
func webURLPort(u *url.URL) int {
	if u == nil {
		return 0
	}
	if text := u.Port(); text != "" {
		port, err := strconv.Atoi(text)
		if err == nil {
			return port
		}
		return 0
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443
	}
	return 80
}

func webReconFetch(ctx context.Context, client *http.Client, target, referer string) ([]byte, int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, "", err
	}
	req.Header.Set("User-Agent", defaultHTTPUserAgent)
	req.Header.Set("Accept", "*/*")
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, webReconMaxBody))
	return body, resp.StatusCode, resp.Header.Get("Content-Type"), nil
}

func resolveWebReconURL(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ru).String()
}

// parseOpenAPIDocument expands local $ref parameter skeletons and keeps methods,
// parameters and auth flags. It accepts Swagger 2 and OpenAPI 3 shapes.
func parseOpenAPIDocument(body []byte, source string) ([]webReconEndpointInfo, bool) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, false
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok || len(paths) == 0 {
		return nil, false
	}
	components := doc["components"]
	globalSecurity := doc["security"] != nil
	refResolver := newOpenAPIRefResolver(doc, components)
	out := make([]webReconEndpointInfo, 0, len(paths))
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		pathParams := openAPIParams(item["parameters"], refResolver)
		for _, method := range []string{"get", "post", "put", "delete", "patch", "head", "options"} {
			op, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			params := append([]string{}, pathParams...)
			params = append(params, openAPIParams(op["parameters"], refResolver)...)
			auth := globalSecurity || op["security"] != nil
			if rb, ok := op["requestBody"].(map[string]any); ok {
				params = append(params, openAPIBodyParams(rb, refResolver)...)
			}
			out = append(out, webReconEndpointInfo{
				Path: path, Methods: []string{strings.ToUpper(method)},
				Params: dedupeStrings(params), Auth: auth, Source: source,
			})
		}
	}
	return out, true
}

type openAPIRefResolver struct {
	doc        map[string]any
	components any
}

func newOpenAPIRefResolver(doc map[string]any, components any) openAPIRefResolver {
	return openAPIRefResolver{doc: doc, components: components}
}

func (r openAPIRefResolver) resolve(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	ref, _ := m["$ref"].(string)
	if ref == "" || !strings.HasPrefix(ref, "#/") {
		return v
	}
	var cur any = r.doc
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return v
		}
		cur = obj[part]
	}
	return cur
}

func openAPIParams(raw any, resolver openAPIRefResolver) []string {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		resolved := resolver.resolve(item)
		m, ok := resolved.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if name == "" {
			continue
		}
		in, _ := m["in"].(string)
		if in == "" {
			out = append(out, name)
			continue
		}
		out = append(out, in+":"+name)
	}
	return out
}

func openAPIBodyParams(rb map[string]any, resolver openAPIRefResolver) []string {
	content, ok := rb["content"].(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	for ctype, raw := range content {
		m, ok := resolver.resolve(raw).(map[string]any)
		if !ok {
			continue
		}
		schema, _ := resolver.resolve(m["schema"]).(map[string]any)
		if schema == nil {
			continue
		}
		if typ, _ := schema["type"].(string); typ == "object" || schema["properties"] != nil {
			if props, ok := schema["properties"].(map[string]any); ok {
				names := make([]string, 0, len(props))
				for name := range props {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					out = append(out, "body:"+ctype+":"+name)
				}
				continue
			}
		}
		out = append(out, "body:"+ctype)
	}
	return out
}

func parseJSEndpoints(body []byte, source string) []webReconEndpointInfo {
	seen := map[string]bool{}
	var out []webReconEndpointInfo
	for _, m := range webReconEndpoint.FindAllSubmatch(body, -1) {
		p := string(m[1])
		if len(p) < 2 || seen[p] || strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".css") || strings.HasSuffix(p, ".png") {
			continue
		}
		seen[p] = true
		out = append(out, webReconEndpointInfo{Path: p, Methods: []string{"GET"}, Source: source})
	}
	return out
}

func parseJSClues(body []byte, source string) []map[string]any {
	var out []map[string]any
	for _, m := range webReconConnString.FindAllSubmatch(body, -1) {
		out = append(out, map[string]any{"kind": "connection_string", "value": truncateRunesBytes(string(m[1]), 1024), "source": source})
	}
	for _, m := range webReconSecretValue.FindAllSubmatch(body, -1) {
		value := strings.TrimSpace(string(m[1]))
		if value == "" || strings.Contains(strings.ToLower(value), "example") || strings.Contains(value, "your_") {
			continue
		}
		name := ""
		if mm := regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|access[_-]?key|api[_-]?key)`).FindSubmatch(m[0]); mm != nil {
			name = strings.ToLower(string(mm[1]))
		}
		out = append(out, map[string]any{"kind": "secret_like", "field": name, "value": truncateRunesBytes(value, 512), "source": source})
	}
	return out
}

func dedupeWebEndpoints(in []webReconEndpointInfo) []webReconEndpointInfo {
	index := map[string]int{}
	out := make([]webReconEndpointInfo, 0, len(in))
	for _, ep := range in {
		key := ep.Path
		if i, ok := index[key]; ok {
			out[i].Methods = dedupeStrings(append(out[i].Methods, ep.Methods...))
			out[i].Params = dedupeStrings(append(out[i].Params, ep.Params...))
			out[i].Auth = out[i].Auth || ep.Auth
			continue
		}
		ep.Methods = dedupeStrings(ep.Methods)
		ep.Params = dedupeStrings(ep.Params)
		index[key] = len(out)
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func dedupeWebClues(in []map[string]any) []map[string]any {
	seen := map[string]bool{}
	out := make([]map[string]any, 0, len(in))
	for _, c := range in {
		key := fmt.Sprint(c["kind"]) + "|" + fmt.Sprint(c["value"])
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func firstWebEndpoints(in []webReconEndpointInfo, limit int) []webReconEndpointInfo {
	if len(in) > limit {
		return in[:limit]
	}
	return in
}

func firstWebClues(in []map[string]any, limit int) []map[string]any {
	if len(in) > limit {
		return in[:limit]
	}
	return in
}

// webConnectionClue is one parsed connection string. Redacted always carries a
// masked userinfo so artifacts and summaries never hold the plaintext password.
type webConnectionClue struct {
	Redacted  string
	Username  string
	Password  string
	Scheme    string
	Endpoint  string
	HasSecret bool
}

func parseWebConnectionString(value string) (webConnectionClue, bool) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return webConnectionClue{}, false
	}
	prefix := ""
	if strings.HasPrefix(strings.ToLower(raw), "jdbc:") {
		prefix = raw[:len("jdbc:")]
		raw = raw[len("jdbc:"):]
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return webConnectionClue{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if i := strings.IndexByte(scheme, '-'); i > 0 {
		scheme = scheme[:i]
	}
	clue := webConnectionClue{Redacted: prefix + u.String(), Scheme: scheme, Endpoint: u.Host}
	if u.User == nil {
		return clue, true
	}
	clue.Username = u.User.Username()
	password, ok := u.User.Password()
	if !ok || password == "" {
		return clue, true
	}
	masked := *u
	masked.User = url.UserPassword(clue.Username, "***")
	redacted := masked.String()
	redacted = strings.NewReplacer("%2A%2A%2A", "***", "%2a%2a%2a", "***").Replace(redacted)
	clue.Redacted = prefix + redacted
	clue.Password = password
	clue.HasSecret = true
	return clue, true
}

// captureWebReconClues stores secret-like clues and connection-string userinfo
// as credential candidates. Every connection string is replaced with its masked
// form before the caller writes the artifact, including when no credential
// service is available.
func (t *ToolSet) captureWebReconClues(endpoint string, clues []map[string]any) int {
	captured := 0
	for _, c := range clues {
		switch c["kind"] {
		case "secret_like":
			captured += t.captureWebSecretClue(endpoint, c)
		case "connection_string":
			captured += t.captureWebConnectionClue(endpoint, c)
		}
	}
	return captured
}

func (t *ToolSet) captureWebSecretClue(endpoint string, c map[string]any) int {
	if t.creds == nil || t.taskID <= 0 {
		return 0
	}
	value, _ := c["value"].(string)
	if value == "" || !db.VerifyCredentialInSourceText(value, value) {
		return 0
	}
	field, _ := c["field"].(string)
	stored, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
		Role: "web", Kind: "token", Username: "", Endpoint: endpoint,
		Protocol: "http", Health: "unknown",
	}, value)
	if err != nil {
		return 0
	}
	c["captured_as_credential"] = true
	c["credential_id"] = stored.ID
	c["secret_hint"] = stored.SecretHint
	c["field"] = field
	// The plaintext must not travel to the model or the artifact once the
	// ledger holds the encrypted value.
	delete(c, "value")
	return 1
}

func (t *ToolSet) captureWebConnectionClue(endpoint string, c map[string]any) int {
	value, _ := c["value"].(string)
	parsed, ok := parseWebConnectionString(value)
	if !ok || !parsed.HasSecret {
		return 0
	}
	c["value"] = parsed.Redacted
	c["connection_scheme"] = parsed.Scheme
	if t.creds == nil || t.taskID <= 0 {
		return 0
	}
	stored, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
		Role: "web", Kind: "password", Username: parsed.Username,
		Endpoint: parsed.Endpoint, Protocol: parsed.Scheme, Health: "unknown",
	}, parsed.Password)
	if err != nil {
		return 0
	}
	c["captured_as_credential"] = true
	c["credential_id"] = stored.ID
	c["secret_hint"] = stored.SecretHint
	return 1
}
