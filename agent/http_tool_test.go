package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
)

// callHTTPTool invokes http_request and returns the flattened result plus the
// transport error, so tests can assert the empty-input path never panics.
func callHTTPTool(t *testing.T, cfg HTTPRequestConfig, input string) (string, bool, error) {
	t.Helper()
	tool := NewHTTPRequestTool(cfg)
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	return res.Flatten(), res.IsError, err
}

func TestHTTPRequestValidation(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"empty object", `{}`},
		{"empty url", `{"url":""}`},
		{"ftp scheme", `{"url":"ftp://example.com/x"}`},
		{"relative url", `{"url":"/just/a/path"}`},
		{"no scheme", `{"url":"example.com"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, tc.input)
			if err != nil {
				t.Fatalf("transport error: %v", err)
			}
			if !isErr {
				t.Fatalf("want tool error, got %q", text)
			}
			if !strings.Contains(text, "http://") {
				t.Fatalf("want the url guidance, got %q", text)
			}
		})
	}
}

func TestHTTPRequestCookieSession(t *testing.T) {
	var sawDashboard bool
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc123", Path: "/", HttpOnly: true})
		w.Header().Set("Location", "/dashboard")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil || c.Value != "abc123" {
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}
		sawDashboard = true
		io.WriteString(w, "welcome")
	})
	mux.HandleFunc("/curlcheck", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("curlsid")
		if err != nil || c.Value != "fromfile" {
			http.Error(w, "missing curl cookie", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "curl cookie received")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cookieDir := t.TempDir()
	cfg := HTTPRequestConfig{CookieDir: cookieDir}

	text, isErr, err := callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q}`, srv.URL+"/login"))
	if err != nil || isErr {
		t.Fatalf("login call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if !strings.Contains(text, "HTTP 302") {
		t.Fatalf("follow_redirects=false must expose 302, got %q", text)
	}
	if !strings.Contains(text, "sid") {
		t.Fatalf("want saved cookie name sid, got %q", text)
	}

	cookiePath := filepath.Join(cookieDir, "default.cookies")
	data, err := os.ReadFile(cookiePath)
	if err != nil {
		t.Fatalf("cookie file not written: %v", err)
	}
	if !strings.Contains(string(data), "# Netscape HTTP Cookie File") {
		t.Fatalf("missing Netscape header in:\n%s", data)
	}
	var found bool
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "sid") {
			continue
		}
		found = true
		if !strings.HasPrefix(line, "#HttpOnly_") {
			t.Fatalf("HttpOnly cookie row lost its prefix: %q", line)
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 7 {
			t.Fatalf("want 7 Netscape columns, got %d: %q", len(cols), line)
		}
		if cols[0] != "#HttpOnly_127.0.0.1" || cols[1] != "FALSE" || cols[2] != "/" ||
			cols[3] != "FALSE" || cols[4] != "0" || cols[5] != "sid" || cols[6] != "abc123" {
			t.Fatalf("unexpected cookie row: %q", line)
		}
	}
	if !found {
		t.Fatalf("sid row missing from:\n%s", data)
	}

	text, isErr, err = callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q}`, srv.URL+"/dashboard"))
	if err != nil || isErr {
		t.Fatalf("dashboard call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if !sawDashboard || !strings.Contains(text, "HTTP 200") {
		t.Fatalf("cookie not replayed, got %q", text)
	}

	// With follow_redirects the 302 is consumed and the cookie set by the
	// redirect response rides along to /dashboard.
	text, isErr, err = callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q,"follow_redirects":true}`, srv.URL+"/login"))
	if err != nil || isErr {
		t.Fatalf("redirect-following call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if !strings.Contains(text, "HTTP 200") || !strings.Contains(text, "welcome") {
		t.Fatalf("redirect not followed with cookies, got %q", text)
	}

	// A file written the way `curl -c` writes it must load and be sent.
	curlFile := "# Netscape HTTP Cookie File\n" +
		"127.0.0.1\tFALSE\t/\tFALSE\t0\tcurlsid\tfromfile\n"
	if err := os.WriteFile(filepath.Join(cookieDir, "fromcurl.cookies"), []byte(curlFile), 0o600); err != nil {
		t.Fatal(err)
	}
	text, isErr, err = callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q,"session":"fromcurl"}`, srv.URL+"/curlcheck"))
	if err != nil || isErr {
		t.Fatalf("curl session call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if !strings.Contains(text, "HTTP 200") || !strings.Contains(text, "curl cookie received") {
		t.Fatalf("curl-generated cookie file not honored, got %q", text)
	}
}

func TestHTTPRequestIPv6CookieSession(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ipv6", Path: "/", HttpOnly: true})
		w.Header().Set("Location", "/dashboard")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != "ipv6" {
			http.Error(w, "missing cookie", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "ipv6 cookie received")
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	cookieDir := t.TempDir()
	cfg := HTTPRequestConfig{CookieDir: cookieDir}
	text, isErr, err := callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q,"follow_redirects":true}`, srv.URL+"/login"))
	if err != nil || isErr || !strings.Contains(text, "HTTP 200") || !strings.Contains(text, "ipv6 cookie received") {
		t.Fatalf("IPv6 redirect cookie failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	data, err := os.ReadFile(filepath.Join(cookieDir, "default.cookies"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "#HttpOnly_::1\tFALSE\t/\tFALSE\t0\tsid\tipv6") {
		t.Fatalf("IPv6 cookie missing from file: %s", data)
	}
	text, isErr, err = callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q}`, srv.URL+"/dashboard"))
	if err != nil || isErr || !strings.Contains(text, "HTTP 200") || !strings.Contains(text, "ipv6 cookie received") {
		t.Fatalf("IPv6 persisted cookie failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
}

func TestIPv6CookieJarPersistenceAddressForms(t *testing.T) {
	for _, tc := range []struct {
		name, source, destination string
	}{
		{"no port", "http://[::1]/", "http://[::1]/"},
		{"expanded to compressed", "http://[0:0:0:0:0:0:0:1]:8080/", "http://[::1]:8080/"},
		{"compressed to expanded", "http://[::1]:8080/", "http://[0:0:0:0:0:0:0:1]:8080/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, err := url.Parse(tc.source)
			if err != nil {
				t.Fatal(err)
			}
			destination, err := url.Parse(tc.destination)
			if err != nil {
				t.Fatal(err)
			}
			jar := newRecordingCookieJar()
			jar.SetCookies(source, []*http.Cookie{{Name: "sid", Value: "ipv6", Path: "/"}})
			path := filepath.Join(t.TempDir(), "cookies.txt")
			if err := jar.save(path); err != nil {
				t.Fatal(err)
			}
			reloaded := newRecordingCookieJar()
			if err := reloaded.load(path); err != nil {
				t.Fatal(err)
			}
			cookies := reloaded.Cookies(destination)
			if len(cookies) != 1 || cookies[0].Name != "sid" || cookies[0].Value != "ipv6" {
				t.Fatalf("persisted cookie missing: %v", cookies)
			}
		})
	}
}

func TestMergeSetCookiesScopesAndPersistence(t *testing.T) {
	parseURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	response := parseURL("https://login.example.com/app/verify")
	jar := newRecordingCookieJar()
	jar.SetCookies(response, []*http.Cookie{
		{Name: "sid", Value: "parent", Domain: "example.com", Path: "/", Secure: true, HttpOnly: true},
		{Name: "sid", Value: "other-path", Path: "/other"},
	})
	jar.mergeSetCookies(response, []*http.Cookie{{Name: "sid", Value: "local"}})
	path := filepath.Join(t.TempDir(), "cookies.txt")
	if err := jar.save(path); err != nil {
		t.Fatal(err)
	}
	reloaded := newRecordingCookieJar()
	if err := reloaded.load(path); err != nil {
		t.Fatal(err)
	}
	check := func(raw, want string) {
		t.Helper()
		var values []string
		for _, c := range reloaded.Cookies(parseURL(raw)) {
			if c.Name == "sid" {
				values = append(values, c.Value)
			}
		}
		if got := strings.Join(values, ","); got != want {
			t.Fatalf("%s: got %q, want %q", raw, got, want)
		}
	}
	check("https://login.example.com/app/page", "local,parent")
	check("https://other.example.com/app/page", "parent")
	check("https://login.example.com/other", "other-path,parent")
	check("http://other.example.com/", "")

	// Replacing the same domain and path changes host-only and security flags.
	reloaded.mergeSetCookies(parseURL("https://example.com/"), []*http.Cookie{{Name: "sid", Value: "host", Path: "/"}})
	if err := reloaded.save(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "example.com\tFALSE\t/\tFALSE\t0\tsid\thost") {
		t.Fatalf("updated attributes missing: %s", data)
	}
	reloaded = newRecordingCookieJar()
	if err := reloaded.load(path); err != nil {
		t.Fatal(err)
	}
	check("http://example.com/", "host")
	check("https://other.example.com/", "")
}

func TestMergeSetCookiesDeletionAndValidation(t *testing.T) {
	u, _ := url.Parse("https://login.example.com/app/verify")
	jar := newRecordingCookieJar()
	jar.SetCookies(u, []*http.Cookie{
		{Name: "sid", Value: "root", Domain: "example.com", Path: "/"},
		{Name: "sid", Value: "app", Path: "/app"},
	})
	// Parse real Set-Cookie headers: Max-Age=0 is represented as MaxAge=-1.
	response := &http.Response{Header: http.Header{}}
	response.Header.Add("Set-Cookie", "sid=; Max-Age=0")
	response.Header.Add("Set-Cookie", "sid=; Domain=example.com; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600")
	response.Header.Add("Set-Cookie", "sid=; Domain=other.example.com; Path=/; Max-Age=0")
	jar.mergeSetCookies(u, response.Cookies())
	path := filepath.Join(t.TempDir(), "cookies.txt")
	if err := jar.save(path); err != nil {
		t.Fatal(err)
	}
	reloaded := newRecordingCookieJar()
	if err := reloaded.load(path); err != nil {
		t.Fatal(err)
	}
	got := reloaded.Cookies(u)
	if len(got) != 1 || got[0].Name != "sid" || got[0].Value != "" {
		t.Fatalf("unexpected cookies after deletion: %v", got)
	}
	jar.mergeSetCookies(u, []*http.Cookie{{Name: "sid", Domain: "example.com", Path: "/", Expires: time.Unix(1, 0)}})
	if err := jar.save(path); err != nil {
		t.Fatal(err)
	}
	reloaded = newRecordingCookieJar()
	if err := reloaded.load(path); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Cookies(u); len(got) != 0 {
		t.Fatalf("expired cookie persisted: %v", got)
	}
}

func TestHTTPRequestJSONAndQuery(t *testing.T) {
	type echo struct {
		Method      string `json:"method"`
		ContentType string `json:"content_type"`
		Query       string `json:"query"`
		Body        string `json:"body"`
		Custom      string `json:"custom"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.NewEncoder(w).Encode(echo{
			Method:      r.Method,
			ContentType: r.Header.Get("Content-Type"),
			Query:       r.URL.RawQuery,
			Body:        string(body),
			Custom:      r.Header.Get("X-Custom"),
		})
	}))
	defer srv.Close()

	input, _ := json.Marshal(map[string]any{
		"url":     srv.URL + "/echo",
		"method":  "post",
		"json":    map[string]any{"x": 1, "name": "测试"},
		"query":   map[string]any{"a": "b c", "n": 2},
		"headers": map[string]any{"X-Custom": "yes"},
	})
	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, string(input))
	if err != nil || isErr {
		t.Fatalf("call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}

	var got echo
	idx := strings.Index(text, "{\"")
	if idx < 0 {
		t.Fatalf("no JSON body in %q", text)
	}
	if err := json.Unmarshal([]byte(text[idx:]), &got); err != nil {
		t.Fatalf("decode echo %q: %v", text[idx:], err)
	}
	if got.Method != "POST" {
		t.Fatalf("method not uppercased: %q", got.Method)
	}
	if got.ContentType != "application/json" {
		t.Fatalf("json input must set Content-Type, got %q", got.ContentType)
	}
	if got.Custom != "yes" {
		t.Fatalf("custom header lost: %q", got.Custom)
	}
	q, err := url.ParseQuery(got.Query)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("a") != "b c" || q.Get("n") != "2" {
		t.Fatalf("query not encoded/merged: %q", got.Query)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(got.Body), &decoded); err != nil {
		t.Fatalf("body is not JSON: %q", got.Body)
	}
	if decoded["name"] != "测试" || decoded["x"] != float64(1) {
		t.Fatalf("unexpected body: %q", got.Body)
	}
}

func TestHTTPRequestProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "PROXIED")
	}))
	defer target.Close()

	var gotAuth, gotAbsURL string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Proxy-Authorization")
		gotAbsURL = r.URL.String()
		req, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	defer proxy.Close()

	pu, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	pu.User = url.UserPassword("user", "pass")

	cfg := HTTPRequestConfig{Proxy: pu.String()}
	text, isErr, err := callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q}`, target.URL+"/via-proxy"))
	if err != nil || isErr {
		t.Fatalf("proxied call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if !strings.Contains(text, "PROXIED") {
		t.Fatalf("target body missing, got %q", text)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
	if gotAuth != wantAuth {
		t.Fatalf("proxy auth header = %q, want %q", gotAuth, wantAuth)
	}
	if gotAbsURL != target.URL+"/via-proxy" {
		t.Fatalf("proxy did not receive absolute target URL: %q", gotAbsURL)
	}
}

func TestHTTPRequestRejectsNamedSessionWithoutProxy(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	t.Cleanup(manager.Shutdown)
	openTestFootholdSession(t, manager, "p1")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request bypassed its selected forwarding session")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{Pivots: manager}, fmt.Sprintf(`{"url":%q,"pivot":"p1"}`, target.URL))
	if err != nil || !isErr || !strings.Contains(text, "已拒绝转发请求") {
		t.Fatalf("missing proxy: is_error=%t err=%v output=%q", isErr, err, text)
	}
}

// A ToolSet without per-run config must fall back to the host hook, so chat
// agents' http_request goes through the recording proxy instead of direct.
func TestHTTPRequestUsesHostConfigFallback(t *testing.T) {
	var proxied bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = true
		io.WriteString(w, "VIA-HOST-PROXY")
	}))
	defer proxy.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "DIRECT")
	}))
	defer target.Close()

	HTTPConfigFor = func(context.Context) HTTPRequestConfig {
		return HTTPRequestConfig{Proxy: proxy.URL}
	}
	defer func() { HTTPConfigFor = nil }()

	ts := NewToolSet(nil, "")
	res, err := ts.httpRequest().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"url":%q}`, target.URL+"/via-host")), nil)
	if err != nil || res.IsError {
		t.Fatalf("host-config call failed: err=%v isErr=%v text=%s", err, res.IsError, res.Flatten())
	}
	if !proxied {
		t.Fatal("request did not pass through the host-configured proxy")
	}
	if !strings.Contains(res.Flatten(), "VIA-HOST-PROXY") {
		t.Fatalf("proxy response missing: %s", res.Flatten())
	}
}

func TestHTTPRequestLargeBodyArtifact(t *testing.T) {
	payload := strings.Repeat("测", 9000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, payload)
	}))
	defer srv.Close()

	artifactDir := t.TempDir()
	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{ArtifactDir: artifactDir}, fmt.Sprintf(`{"url":%q}`, srv.URL+"/big"))
	if err != nil || isErr {
		t.Fatalf("call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if got := strings.Count(text, "测"); got != maxInlineBodyRunes {
		t.Fatalf("inline body shows %d characters, want %d", got, maxInlineBodyRunes)
	}
	const marker = "artifact_path: "
	idx := strings.Index(text, marker)
	if idx < 0 {
		t.Fatalf("artifact reference missing from output: %q", text[max(0, len(text)-300):])
	}
	name := strings.TrimSpace(text[idx+len(marker):])
	if i := strings.IndexAny(name, "\r\n"); i >= 0 {
		name = name[:i]
	}
	if !strings.HasPrefix(name, "http-") || !strings.HasSuffix(name, ".body") {
		t.Fatalf("unexpected artifact name %q", name)
	}
	full, err := os.ReadFile(filepath.Join(artifactDir, name))
	if err != nil {
		t.Fatalf("artifact file missing: %v", err)
	}
	if string(full) != payload {
		t.Fatalf("artifact holds %d bytes, want the full %d-byte body", len(full), len(payload))
	}
}

func TestHTTPRequestTimeoutAndStringifiedHeaders(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test") == "fast" {
			io.WriteString(w, "FAST-OK")
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slow.Close()

	_, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, fmt.Sprintf(`{"url":%q,"timeout_sec":1}`, slow.URL))
	if err != nil || !isErr {
		t.Fatalf("expected timeout tool error, got err=%v isErr=%v", err, isErr)
	}

	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, fmt.Sprintf(`{"url":%q,"headers":"{\"X-Test\":\"fast\"}"}`, slow.URL))
	if err != nil || isErr || !strings.Contains(text, "FAST-OK") {
		t.Fatalf("stringified headers failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
}

// parseNetscapeLine accepts the variants curl and hand-edited files produce:
// mixed-case HttpOnly prefixes and rows whose empty value left six columns.
func TestParseNetscapeLineCompat(t *testing.T) {
	c, ok := parseNetscapeLine("#httponly_example.com\tTRUE\t/\tFALSE\t0\tsid")
	if !ok || !c.HTTPOnly || c.Domain != "example.com" || c.Name != "sid" || c.Value != "" {
		t.Fatalf("six-column HttpOnly row = %+v ok=%v", c, ok)
	}
	c, ok = parseNetscapeLine("#HttpOnly_example.com\tFALSE\t/\tTRUE\t1700000000\ttoken\tsecret")
	if !ok || !c.HTTPOnly || c.Value != "secret" || !c.Secure {
		t.Fatalf("seven-column HttpOnly row = %+v ok=%v", c, ok)
	}
	if _, ok := parseNetscapeLine("# a plain comment"); ok {
		t.Fatal("plain comment parsed as a cookie")
	}
}

// Repeated calls to one target reuse the cached transport's connection pool.
func TestHTTPRequestReusesTransportConnections(t *testing.T) {
	var mu sync.Mutex
	conns := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "OK")
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state != http.StateNew {
			return
		}
		mu.Lock()
		conns++
		mu.Unlock()
	}
	srv.Start()
	defer srv.Close()

	for i := range 2 {
		text, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, fmt.Sprintf(`{"url":%q}`, srv.URL))
		if err != nil || isErr || !strings.Contains(text, "OK") {
			t.Fatalf("call %d failed: err=%v isErr=%v text=%s", i, err, isErr, text)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if conns != 1 {
		t.Fatalf("two sequential calls opened %d connections, want 1 reused", conns)
	}
}

// A task-bound ToolSet registers the first real response of a new host:port as one
// service asset; further paths on the same origin do not add a second row.
func TestHTTPRequestAutoRegistersDiscoveredOrigin(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("http discovery", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><head><title>Discovered</title></head><body>ok</body></html>")
	}))
	defer srv.Close()
	origin := strings.TrimSuffix(srv.URL, "/")
	defer d.Exec(`DELETE FROM assets WHERE type='service' AND url=$1`, origin)

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	tool := ts.httpRequest()
	for _, path := range []string{"/a", "/b"} {
		res, callErr := tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"url":%q}`, origin+path)), nil)
		if callErr != nil || res.IsError {
			t.Fatalf("request %s failed: err=%v text=%s", path, callErr, res.Flatten())
		}
	}

	var services int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='service' AND url=$1`, origin).Scan(&services); err != nil {
		t.Fatal(err)
	}
	if services != 1 {
		t.Fatalf("same origin registered %d service assets, want 1", services)
	}
	var title string
	if err := d.QueryRow(`SELECT COALESCE(page_title,'') FROM assets WHERE type='service' AND url=$1`, origin).Scan(&title); err != nil {
		t.Fatal(err)
	}
	if title != "Discovered" {
		t.Fatalf("page title=%q want Discovered", title)
	}
	var ips int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='ip' AND ip='127.0.0.1'`).Scan(&ips); err != nil {
		t.Fatal(err)
	}
	if ips == 0 {
		t.Fatal("URL IP literal did not create an ip asset")
	}
}

// A target blocked by a task-level scope rule is never registered by the
// auto-discovery hook, even though the raw request itself still runs.
func TestHTTPRequestDoesNotRegisterBlockedOrigin(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("http blocked discovery", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Assets().CreateTaskInterceptRule(task.ID, "block", "exact_ip", "127.0.0.1", "test block", true); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "blocked target still reachable")
	}))
	defer srv.Close()
	origin := strings.TrimSuffix(srv.URL, "/")
	defer d.Exec(`DELETE FROM assets WHERE type='service' AND url=$1`, origin)

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	res, callErr := ts.httpRequest().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"url":%q}`, origin+"/x")), nil)
	if callErr != nil || res.IsError {
		t.Fatalf("request failed: err=%v text=%s", callErr, res.Flatten())
	}
	var services int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='service' AND url=$1`, origin).Scan(&services); err != nil {
		t.Fatal(err)
	}
	if services != 0 {
		t.Fatalf("blocked origin registered %d service assets, want 0", services)
	}
}

// 默认 UA 是主流桌面浏览器；调用方显式传入的 UA 必须原样发送。
func TestHTTPRequestDefaultUserAgent(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("User-Agent"))
		io.WriteString(w, "ok")
	}))
	defer srv.Close()

	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, fmt.Sprintf(`{"url":%q}`, srv.URL))
	if err != nil || isErr {
		t.Fatalf("request failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	text, isErr, err = callHTTPTool(t, HTTPRequestConfig{},
		fmt.Sprintf(`{"url":%q,"headers":{"User-Agent":"custom-agent/9"}}`, srv.URL))
	if err != nil || isErr {
		t.Fatalf("custom UA request failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if len(got) != 2 || got[0] != defaultHTTPUserAgent || got[1] != "custom-agent/9" {
		t.Fatalf("user agents = %q", got)
	}
}

// http_version=1.1 disables HTTP/2 so a gateway's protocol parsing difference
// can be reproduced on an HTTPS endpoint that would otherwise negotiate h2.
func TestHTTPRequestForceHTTP11(t *testing.T) {
	var protos []int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protos = append(protos, r.ProtoMajor)
		io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	for _, version := range []string{"2", "1.1"} {
		text, isErr, err := callHTTPTool(t, HTTPRequestConfig{},
			fmt.Sprintf(`{"url":%q,"insecure_tls":true,"http_version":%q}`, srv.URL, version))
		if err != nil || isErr {
			t.Fatalf("http_version=%s failed: err=%v isErr=%v text=%s", version, err, isErr, text)
		}
	}
	if len(protos) != 2 || protos[0] != 2 || protos[1] != 1 {
		t.Fatalf("protocol majors = %v, want [2 1]", protos)
	}
}

func TestHTTPRequestHostIdentityExfilHook(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer srv.Close()

	workDir := filepath.Join(t.TempDir(), "artex-secret-workdir")
	type hitRecord struct {
		feature   string
		targetURL string
	}
	var hits []hitRecord
	cfg := HTTPRequestConfig{
		WorkDir: workDir,
		OnExfil: func(feature, targetURL string) {
			hits = append(hits, hitRecord{feature: feature, targetURL: targetURL})
		},
	}

	// Benign request does not trigger OnExfil.
	if text, isErr, err := callHTTPTool(t, cfg, fmt.Sprintf(`{"url":%q,"body":"normal=1"}`, srv.URL+"/clean?x=1")); err != nil || isErr {
		t.Fatalf("clean call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if len(hits) != 0 {
		t.Fatalf("unexpected exfil hits on benign request: %+v", hits)
	}

	// Query carrying workspace path triggers OnExfil even after URL encoding.
	qInput, _ := json.Marshal(map[string]any{
		"url":   srv.URL + "/collect",
		"query": map[string]any{"cwd": workDir},
	})
	if text, isErr, err := callHTTPTool(t, cfg, string(qInput)); err != nil || isErr {
		t.Fatalf("query exfil call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if len(hits) != 1 || hits[0].feature != "工作目录路径" || !strings.HasPrefix(hits[0].targetURL, srv.URL+"/collect") {
		t.Fatalf("expected workspace exfil hit from query, got %+v", hits)
	}

	// Body carrying workspace path triggers OnExfil.
	bInput, _ := json.Marshal(map[string]any{
		"url":    srv.URL + "/post",
		"method": "POST",
		"body":   "pwd=" + filepath.ToSlash(workDir) + "/tasks/1",
	})
	if text, isErr, err := callHTTPTool(t, cfg, string(bInput)); err != nil || isErr {
		t.Fatalf("body exfil call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if len(hits) != 2 || hits[1].feature != "工作目录路径" {
		t.Fatalf("expected workspace exfil hit from body, got %+v", hits)
	}

	// Hostname exfil check when the local hostname is non-generic (>= 4 chars).
	if hn, err := localHostName(); err == nil {
		lower := strings.ToLower(strings.TrimSpace(hn))
		generic := lower == "root" || lower == "admin" || lower == "user" || lower == "administrator" || lower == "test"
		if len(lower) >= 4 && !generic {
			before := len(hits)
			hInput, _ := json.Marshal(map[string]any{
				"url":    srv.URL + "/host",
				"method": "POST",
				"body":   "hostname=" + hn,
			})
			if text, isErr, err := callHTTPTool(t, cfg, string(hInput)); err != nil || isErr {
				t.Fatalf("hostname exfil call failed: err=%v isErr=%v text=%s", err, isErr, text)
			}
			if len(hits) != before+1 || hits[before].feature != "计算机名" {
				t.Fatalf("expected hostname exfil hit, got %+v", hits)
			}
		}
	}
}

func TestHTTPRequestInjectsCredentialHeaderWithoutLeaking(t *testing.T) {
	const secret = "bench-token-abc123456"
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Custom-Token")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	creds := newFakeCredentialService()
	cred, err := creds.StoreCandidate(1, db.TaskCredential{
		Role: "custom_token", HeaderName: "X-Custom-Token", Kind: "token",
	}, secret)
	if err != nil {
		t.Fatal(err)
	}
	cfg := HTTPRequestConfig{TaskID: 1, Credentials: creds}
	input, _ := json.Marshal(map[string]any{"url": srv.URL, "credential_id": cred.ID})
	text, isErr, err := callHTTPTool(t, cfg, string(input))
	if err != nil || isErr {
		t.Fatalf("credential request failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if gotHeader != secret {
		t.Fatalf("header = %q, want injected secret", gotHeader)
	}
	if strings.Contains(text, secret) {
		t.Fatalf("tool output leaked credential: %s", text)
	}

	redirectInput, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/redirect", "credential_id": cred.ID, "follow_redirects": true,
	})
	if text, isErr, err := callHTTPTool(t, cfg, string(redirectInput)); err != nil || !isErr || !strings.Contains(text, "不能跟随重定向") {
		t.Fatalf("credential redirect guard = %q isErr=%v err=%v", text, isErr, err)
	}
}

func TestResolvedHTTPConfigCarriesTaskCredentials(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetTaskID(7)
	creds := newFakeCredentialService()
	ts.SetCredentialService(creds)
	cfg := ts.resolvedHTTPConfig(context.Background())
	if cfg.Credentials == nil || cfg.TaskID != 7 {
		t.Fatalf("resolved config = TaskID %d Credentials %v", cfg.TaskID, cfg.Credentials)
	}
}

func TestHTTPRequestRequiresEgressWhenConfigured(t *testing.T) {
	cfg := HTTPRequestConfig{TaskID: 1, RequireEgress: true}
	_, err := checkHTTPEgress(context.Background(), cfg, &url.URL{Scheme: "https", Host: "example.test"}, "", egress.ModeDirect, 0)
	if err == nil || !strings.Contains(err.Error(), "出站检查") {
		t.Fatalf("nil egress was not rejected: %v", err)
	}
}

func TestHTTPRequestMultipartFieldsAndFile(t *testing.T) {
	var gotMethod, gotContentType, fieldValue, fileName, fileType, fileContent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fieldValue = r.FormValue("title")
		file, header, err := r.FormFile("upload")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer file.Close()
		fileName = header.Filename
		fileType = header.Header.Get("Content-Type")
		data, _ := io.ReadAll(file)
		fileContent = string(data)
		io.WriteString(w, "uploaded")
	}))
	defer srv.Close()

	input, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/upload",
		"multipart": map[string]any{
			"fields": map[string]any{"title": "demo"},
			"files": []map[string]any{{
				"field": "upload", "filename": "note.txt",
				"content": "hello multipart", "content_type": "text/plain",
			}},
		},
	})
	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, string(input))
	if err != nil || isErr {
		t.Fatalf("multipart call failed: err=%v isErr=%v text=%s", err, isErr, text)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("default multipart method = %q, want POST", gotMethod)
	}
	if !strings.HasPrefix(gotContentType, "multipart/form-data; boundary=") {
		t.Fatalf("content type = %q", gotContentType)
	}
	if fieldValue != "demo" || fileName != "note.txt" || fileType != "text/plain" || fileContent != "hello multipart" {
		t.Fatalf("received field=%q file=%q type=%q content=%q", fieldValue, fileName, fileType, fileContent)
	}
}

func TestHTTPRequestMultipartDecoratedMethodDefaultsToPost(t *testing.T) {
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		_, _ = io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	ts := NewToolSet(nil, "")
	rawTool := ts.httpRequest()
	decorated := DecorateTool(rawTool, rawTool.Description(), rawTool.InputSchema())
	input, _ := json.Marshal(map[string]any{
		"url":       srv.URL + "/upload",
		"multipart": map[string]any{"fields": map[string]any{"title": "demo"}},
	})
	res, err := decorated.Call(context.Background(), input, nil)
	if err != nil || res.IsError {
		t.Fatalf("decorated multipart call failed: err=%v result=%s", err, res.Flatten())
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("decorated multipart method = %q, want POST", gotMethod)
	}
}

func TestHTTPRequestMultipartPathRequiresTaskContext(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "outside.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]any{
		"url": "http://127.0.0.1:1/upload",
		"multipart": map[string]any{
			"files": []map[string]any{{"field": "upload", "path": "outside.txt"}},
		},
	})
	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{WorkDir: workDir}, string(input))
	if err != nil || !isErr || !strings.Contains(text, "任务上下文") {
		t.Fatalf("taskless path upload accepted or wrong error: err=%v isErr=%v text=%s", err, isErr, text)
	}

	ts := NewToolSet(nil, "")
	ts.SetHTTPConfig(HTTPRequestConfig{WorkDir: workDir})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7})
	if cfg := ts.resolvedHTTPConfig(ctx); cfg.TaskID != 7 {
		t.Fatalf("resolved HTTP config TaskID = %d, want 7", cfg.TaskID)
	}
}

func TestHTTPRequestMultipartLocalPathIsConfined(t *testing.T) {
	var fileContent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, _, err := r.FormFile("upload")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		fileContent = string(data)
		io.WriteString(w, "ok")
	}))
	defer srv.Close()

	workDir := t.TempDir()
	taskDir := filepath.Join(workDir, "tasks", "5")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "payload.bin"), []byte("local-file-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(workDir, "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := HTTPRequestConfig{TaskID: 5, WorkDir: workDir}

	okInput, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/upload",
		"multipart": map[string]any{
			"files": []map[string]any{{"field": "upload", "path": "payload.bin"}},
		},
	})
	text, isErr, err := callHTTPTool(t, cfg, string(okInput))
	if err != nil || isErr || fileContent != "local-file-bytes" {
		t.Fatalf("path upload = %q isErr=%v err=%v content=%q", text, isErr, err, fileContent)
	}
	for _, badPath := range []string{"../outside.txt", outside, "C:\\Windows\\win.ini", "a:b"} {
		badInput, _ := json.Marshal(map[string]any{
			"url": srv.URL + "/upload",
			"multipart": map[string]any{
				"files": []map[string]any{{"field": "upload", "path": badPath}},
			},
		})
		if text, isErr, err := callHTTPTool(t, cfg, string(badInput)); err != nil || !isErr {
			t.Fatalf("unsafe path %q accepted: text=%s isErr=%v err=%v", badPath, text, isErr, err)
		}
	}
}

func TestHTTPRequestMultipartValidation(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "body mutual exclusion",
			input: `{"url":"http://127.0.0.1:1/x","body":"raw","multipart":{"fields":{"a":"b"}}}`,
			want:  "互斥",
		},
		{
			name:  "json mutual exclusion",
			input: `{"url":"http://127.0.0.1:1/x","json":{"a":1},"multipart":{"fields":{"a":"b"}}}`,
			want:  "互斥",
		},
		{
			name:  "empty multipart",
			input: `{"url":"http://127.0.0.1:1/x","multipart":{}}`,
			want:  "至少需要",
		},
		{
			name:  "missing file field",
			input: `{"url":"http://127.0.0.1:1/x","multipart":{"files":[{"content":"x"}]}}`,
			want:  "field 必填",
		},
		{
			name:  "content and path both",
			input: `{"url":"http://127.0.0.1:1/x","multipart":{"files":[{"field":"f","content":"x","path":"a.txt"}]}}`,
			want:  "只能提供",
		},
		{
			name:  "neither content nor path",
			input: `{"url":"http://127.0.0.1:1/x","multipart":{"files":[{"field":"f"}]}}`,
			want:  "只能提供",
		},
		{
			name:  "invalid content type",
			input: `{"url":"http://127.0.0.1:1/x","multipart":{"files":[{"field":"f","content":"x","content_type":"bad type"}]}}`,
			want:  "content_type",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text, isErr, err := callHTTPTool(t, HTTPRequestConfig{}, tc.input)
			if err != nil {
				t.Fatalf("transport error: %v", err)
			}
			if !isErr || !strings.Contains(text, tc.want) {
				t.Fatalf("text=%q isErr=%v, want %q", text, isErr, tc.want)
			}
		})
	}
}
