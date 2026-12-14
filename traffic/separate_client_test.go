package traffic

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// startRecordingTraffic brings up a real proxy that records into a temporary
// index and returns it with its listen address.
func startRecordingTraffic(t *testing.T) (*Traffic, string) {
	return startRecordingTrafficWithAddons(t)
}

// startRecordingTrafficWithAddons registers the addons before the listener
// starts, which is the only point the library safely accepts them: AddAddon
// appends to the slice the accept loop reads.
func startRecordingTrafficWithAddons(t *testing.T, addons ...mproxy.Addon) (*Traffic, string) {
	t.Helper()
	addr := freeLoopbackAddr(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("启动记录代理：%v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	tr.SetRecording(true)
	for _, addon := range addons {
		tr.proxy.AddAddon(addon)
	}
	go func() { _ = tr.Start() }()
	waitListening(t, addr)
	return tr, addr
}

// newKeepAliveProxyClient builds the client shape a worker uses: one proxy URL
// and a keep-alive transport that may park several idle connections per host.
func newKeepAliveProxyClient(t *testing.T, proxyAddr string) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatalf("解析代理地址：%v", err)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			MaxIdleConnsPerHost: 4,
		},
	}
}

func getBody(t *testing.T, client *http.Client, rawURL string) string {
	t.Helper()
	resp, err := client.Get(rawURL)
	if err != nil {
		t.Fatalf("经代理请求 %s：%v", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取 %s 的响应：%v", rawURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s 返回 %d：%s", rawURL, resp.StatusCode, body)
	}
	return string(body)
}

// 客户端在同一条代理连接上依次访问多个明文 HTTP 目标主机，期间还取消一次慢请求。
// 每次响应正文必须来自对应的目标主机，且两个目标主机都被录制。
func TestPlainHTTPClientCrossTargetNoStreaming(t *testing.T) {
	serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "body-from-A")
	}))
	defer serverA.Close()
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "body-from-B")
	}))
	defer serverB.Close()

	tr, addr := startRecordingTraffic(t)
	client := newKeepAliveProxyClient(t, addr)

	for round := range 3 {
		if got := getBody(t, client, serverA.URL+"/a"); got != "body-from-A" {
			t.Fatalf("第 %d 轮 A 响应串流：%q", round, got)
		}
		if got := getBody(t, client, serverB.URL+"/b"); got != "body-from-B" {
			t.Fatalf("第 %d 轮 B 响应串流：%q", round, got)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	slowReq, err := http.NewRequestWithContext(ctx, http.MethodGet, serverA.URL+"/slow", nil)
	if err != nil {
		cancel()
		t.Fatalf("构造慢请求：%v", err)
	}
	if _, err := client.Do(slowReq); err == nil {
		cancel()
		t.Fatal("慢请求未被取消")
	}
	cancel()

	if got := getBody(t, client, serverA.URL+"/a"); got != "body-from-A" {
		t.Fatalf("取消后 A 响应串流：%q", got)
	}
	if got := getBody(t, client, serverB.URL+"/b"); got != "body-from-B" {
		t.Fatalf("取消后 B 响应串流：%q", got)
	}

	hostA := mustHost(t, serverA.URL)
	hostB := mustHost(t, serverB.URL)
	rowsA := waitRecorded(t, tr, queryFilter{Host: hostA, Contains: "/a"})
	rowsB := waitRecorded(t, tr, queryFilter{Host: hostB, Contains: "/b"})
	if rowsA[0].Status != http.StatusOK || rowsB[0].Status != http.StatusOK {
		t.Fatalf("录制状态异常：A=%d B=%d", rowsA[0].Status, rowsB[0].Status)
	}
	for _, c := range []struct {
		name string
		rows []ExchangeMeta
		want string
	}{
		{"A", rowsA, "body-from-A"},
		{"B", rowsB, "body-from-B"},
	} {
		_, resp, err := tr.Get(c.rows[0].ID)
		if err != nil {
			t.Fatalf("读取 %s 的录制正文：%v", c.name, err)
		}
		if !strings.Contains(resp, c.want) {
			t.Fatalf("%s 的录制正文不匹配：%q", c.name, resp)
		}
	}
}

// 同一条客户端到代理的 TCP 连接上连续发送两个不同目标主机的明文请求，代理必须
// 为每条请求挑选目标主机自己的上游连接，不能把第二个响应从首个主机的套接字读回。
// Go 客户端默认按目标主机隔离代理连接，因此这里直接写套接字复现真实串流路径。
func TestPlainHTTPSharedConnectionCrossTarget(t *testing.T) {
	serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "11")
		_, _ = io.WriteString(w, "body-from-A")
	}))
	defer serverA.Close()
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "11")
		_, _ = io.WriteString(w, "body-from-B")
	}))
	defer serverB.Close()

	_, addr := startRecordingTraffic(t)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("连接代理：%v", err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)

	hostA := mustHost(t, serverA.URL)
	hostB := mustHost(t, serverB.URL)
	for round := range 3 {
		for _, tc := range []struct {
			host string
			path string
			want string
		}{
			{hostA, "/a", "body-from-A"},
			{hostB, "/b", "body-from-B"},
		} {
			request := fmt.Sprintf("GET http://%s%s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", tc.host, tc.path, tc.host)
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatalf("向代理写入请求：%v", err)
			}
			resp, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatalf("第 %d 轮读取 %s 的响应：%v", round, tc.host, err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("第 %d 轮读取 %s 的响应正文：%v", round, tc.host, err)
			}
			if string(body) != tc.want {
				t.Fatalf("第 %d 轮 %s 响应串流：got %q want %q", round, tc.path, body, tc.want)
			}
		}
	}
}

// 独立上游连接池不得绕过出口门禁：被拒绝的目标主机实际收到零请求。
func TestEgressGateAppliesToSeparateClient(t *testing.T) {
	var hitsA, hitsB atomic.Int64
	serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA.Add(1)
		_, _ = io.WriteString(w, "body-from-A")
	}))
	defer serverA.Close()
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB.Add(1)
		_, _ = io.WriteString(w, "body-from-B")
	}))
	defer serverB.Close()

	tr, addr := startRecordingTraffic(t)
	blockedHost := mustHost(t, serverB.URL)
	tr.SetEgressGate(func(_ int64, host string, req *http.Request) (bool, string) {
		if req != nil && req.URL != nil && req.URL.Host == blockedHost {
			return false, "命中测试拦截规则"
		}
		return true, ""
	})
	client := newKeepAliveProxyClient(t, addr)

	if got := getBody(t, client, serverA.URL+"/a"); got != "body-from-A" {
		t.Fatalf("放行目标响应异常：%q", got)
	}
	resp, err := client.Get(serverB.URL + "/b")
	if err != nil {
		t.Fatalf("被拦截请求应返回响应：%v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("被拦截请求状态码 = %d，正文 %q", resp.StatusCode, body)
	}
	if !containsPlatformNotice(string(body)) {
		t.Fatalf("拦截正文未标明平台：%q", body)
	}
	if got := hitsB.Load(); got != 0 {
		t.Fatalf("被拦截目标实际收到 %d 次请求", got)
	}
	if got := hitsA.Load(); got != 1 {
		t.Fatalf("放行目标收到 %d 次请求，want 1", got)
	}
}

// 同一条到代理的明文 keep-alive 连接上，第 1 条请求携带运行标签，第 2 条不携带。
// 第 2 条不得继承前一条请求的 (TaskID, IntentID)。
func TestPlainHTTPReusedConnectionDoesNotInheritTag(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	tr, addr := startRecordingTraffic(t)
	var seenMu sync.Mutex
	seenTasks := map[string]int64{}
	tr.SetEgressGate(func(taskID int64, _ string, req *http.Request) (bool, string) {
		if req != nil && req.URL != nil {
			seenMu.Lock()
			seenTasks[req.URL.Path] = taskID
			seenMu.Unlock()
		}
		return true, ""
	})
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("连接代理：%v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	host := mustHost(t, target.URL)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("artex:"+TagCredential(42, 7)))

	for _, tc := range []struct {
		path string
		auth string
	}{
		{"/first-tagged", auth},
		{"/second-untagged", ""},
	} {
		request := fmt.Sprintf("GET http://%s%s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n", host, tc.path, host)
		if tc.auth != "" {
			request += proxyAuthHeader + ": " + tc.auth + "\r\n"
		}
		request += "\r\n"
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatalf("向代理写入 %s：%v", tc.path, err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("读取 %s 的响应：%v", tc.path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	seenMu.Lock()
	firstTask, firstSeen := seenTasks["/first-tagged"]
	secondTask, secondSeen := seenTasks["/second-untagged"]
	seenMu.Unlock()
	if !firstSeen || firstTask != 42 {
		t.Fatalf("带标签请求的出口门禁 task=%d seen=%v，want 42", firstTask, firstSeen)
	}
	if !secondSeen || secondTask != 0 {
		t.Fatalf("无标签请求的出口门禁 task=%d seen=%v，want 0", secondTask, secondSeen)
	}
	first := waitRecorded(t, tr, queryFilter{Host: host, Contains: "/first-tagged"})
	second := waitRecorded(t, tr, queryFilter{Host: host, Contains: "/second-untagged"})
	if first[0].TaskID != 42 || first[0].IntentID != 7 {
		t.Fatalf("带标签请求记录为 task=%d intent=%d，want 42/7", first[0].TaskID, first[0].IntentID)
	}
	if second[0].TaskID != 0 || second[0].IntentID != 0 {
		t.Fatalf("无标签请求继承了前一条标签：task=%d intent=%d", second[0].TaskID, second[0].IntentID)
	}
}

func TestHostOnlyUnbracketsIPv6(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"[::1]", "::1"},
		{"[fd00::1]:443", "fd00::1"},
		{"target.test:443", "target.test"},
		{"target.test", "target.test"},
	} {
		if got := hostOnly(tc.in); got != tc.want {
			t.Errorf("hostOnly(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// 无端口 IPv6 CONNECT 同样必须经过 IP/CIDR 出口门禁：拒绝 ::1 时不能拨号上游。
func TestEgressGateRejectsBracketedIPv6Connect(t *testing.T) {
	tr, addr := startRecordingTraffic(t)
	var (
		seenMu    sync.Mutex
		seenHosts []string
	)
	tr.SetEgressGate(func(_ int64, host string, _ *http.Request) (bool, string) {
		seenMu.Lock()
		seenHosts = append(seenHosts, host)
		seenMu.Unlock()
		if host == "::1" {
			return false, "IPv6 回环不在授权范围"
		}
		return true, ""
	})

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("连接代理：%v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := "CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("写入 CONNECT：%v", err)
	}
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Fatalf("读取 CONNECT 响应：%v", err)
	}
	seenMu.Lock()
	firstHost := ""
	if len(seenHosts) > 0 {
		firstHost = seenHosts[0]
	}
	seenMu.Unlock()
	// 第一次门禁调用来自 SetShouldInterceptRule -> hostOnly(req.Host)；
	// 若该处回退为带方括号的主机，这里会立即收到 "[::1]"。
	if firstHost != "::1" {
		t.Fatalf("出口门禁首次收到主机 %q，want ::1", firstHost)
	}
	// 修复前主机以 "[::1]" 送达，拒绝 ::1 的规则匹配不到，拦截计数保持 0。
	if got := tr.BlockedCount(); got != 1 {
		t.Fatalf("出口门禁拦截计数 = %d，want 1", got)
	}
}

func mustHost(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("解析 %q：%v", rawURL, err)
	}
	return u.Host
}

func waitRecorded(t *testing.T, tr *Traffic, filter queryFilter) []ExchangeMeta {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := tr.query(filter, 0, 10)
		if err != nil {
			t.Fatalf("查询录制：%v", err)
		}
		if len(rows) > 0 {
			return rows
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("未录制到匹配流量：%+v", filter)
	return nil
}
