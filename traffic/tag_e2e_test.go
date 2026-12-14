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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestProxyTagEndToEnd is the full path a worker's Bash env takes: an HTTP client
// configured with `http://artex:t42_i7@<proxy>` must (1) reach the target, (2) have
// the Proxy-Authorization header stripped before the target sees it, and (3) have
// both ids recorded in the index for that exchange.
func TestProxyTagEndToEnd(t *testing.T) {
	// Upstream target: records whether the internal header leaked.
	var gotAuth string
	var hit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		gotAuth = r.Header.Get("Proxy-Authorization")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "target-body")
	}))
	defer target.Close()

	addr := freeLoopbackAddr(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	waitListening(t, addr)

	proxyURL, err := url.Parse("http://artex:t42_i7@" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get(target.URL + "/api/thing?x=1")
	if err != nil {
		t.Fatalf("proxied GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !hit || !strings.Contains(string(body), "target-body") {
		t.Fatalf("target not reached through the proxy (hit=%v body=%q)", hit, body)
	}
	if gotAuth != "" {
		t.Fatalf("internal tag leaked to the target: %q", gotAuth)
	}

	// The exchange is recorded and attributed.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := tr.query(queryFilter{Host: "127.0.0.1", TaskID: 42}, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) > 0 {
			if rows[0].IntentID != 7 {
				t.Fatalf("intent_id = %d, want 7", rows[0].IntentID)
			}
			if !strings.Contains(rows[0].URL, "/api/thing") {
				t.Fatalf("wrong exchange recorded: %s", rows[0].URL)
			}
			// And the recorded request headers carry no credential.
			req, _, err := tr.Get(rows[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(req, "Proxy-Authorization") || strings.Contains(req, "artex:t42") {
				t.Fatalf("recorded request leaks the internal credential:\n%s", req)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("exchange was not recorded with its task tag")
}

// testSocks5 is a minimal authenticated SOCKS5 CONNECT server. It records every
// destination it dialed so a test can prove which upstream carried each request.
type testSocks5 struct {
	addr, user, pass string

	mu      sync.Mutex
	targets map[string]int
}

func startTestSocks5(t *testing.T, user, pass string) *testSocks5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testSocks5{addr: ln.Addr().String(), user: user, pass: pass, targets: map[string]int{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return s
}

func (s *testSocks5) URL() string {
	return "socks5://" + s.user + ":" + s.pass + "@" + s.addr
}

func (s *testSocks5) record(target string) {
	s.mu.Lock()
	s.targets[target]++
	s.mu.Unlock()
}

func (s *testSocks5) dialed() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.targets))
	for k, v := range s.targets {
		out[k] = v
	}
	return out
}

func (s *testSocks5) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)

	greeting := make([]byte, 2)
	if _, err := io.ReadFull(br, greeting); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	authOffered := false
	for _, m := range methods {
		if m == 2 {
			authOffered = true
		}
	}
	if !authOffered {
		_, _ = c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return
	}

	verLen := make([]byte, 2)
	if _, err := io.ReadFull(br, verLen); err != nil || verLen[0] != 1 {
		return
	}
	user := make([]byte, int(verLen[1]))
	if _, err := io.ReadFull(br, user); err != nil {
		return
	}
	passLen := make([]byte, 1)
	if _, err := io.ReadFull(br, passLen); err != nil {
		return
	}
	pass := make([]byte, int(passLen[0]))
	if _, err := io.ReadFull(br, pass); err != nil {
		return
	}
	if string(user) != s.user || string(pass) != s.pass {
		_, _ = c.Write([]byte{1, 1})
		return
	}
	if _, err := c.Write([]byte{1, 0}); err != nil {
		return
	}

	request := make([]byte, 4)
	if _, err := io.ReadFull(br, request); err != nil || request[0] != 5 || request[1] != 1 {
		return
	}
	var host string
	switch request[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 3:
		n := make([]byte, 1)
		if _, err := io.ReadFull(br, n); err != nil {
			return
		}
		name := make([]byte, int(n[0]))
		if _, err := io.ReadFull(br, name); err != nil {
			return
		}
		host = string(name)
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])
	target := net.JoinHostPort(host, strconv.Itoa(port))

	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	s.record(target)
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, br)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, upstream)
		closeWrite(c)
		done <- struct{}{}
	}()
	<-done
	_ = c.Close()
	_ = upstream.Close()
	<-done
}

func pivotProxyClient(t *testing.T, addr string, task, intent int64, pivot int) *http.Client {
	t.Helper()
	u, err := url.Parse(ProxyURLWithPivot("http://"+addr, task, intent, pivot))
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: insecureTLS(),
		},
	}
}

func pivotGet(client *http.Client, rawURL string) error {
	resp, err := client.Get(rawURL)
	if err != nil {
		return fmt.Errorf("GET %s: %w", rawURL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d body %q", rawURL, resp.StatusCode, body)
	}
	return nil
}

// TestPivotTagRoutesHTTPAndHTTPSByTag sends concurrent plain and tunneled
// requests with p1 and p2 credentials and proves each pivot's authenticated
// SOCKS5 server carried only its own target.
func TestPivotTagRoutesHTTPAndHTTPSByTag(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "target-body")
	})
	targetA := httptest.NewServer(handler)
	defer targetA.Close()
	targetB := httptest.NewServer(handler)
	defer targetB.Close()
	tlsA := httptest.NewTLSServer(handler)
	defer tlsA.Close()
	tlsB := httptest.NewTLSServer(handler)
	defer tlsB.Close()

	socksA := startTestSocks5(t, "u1", "p1")
	socksB := startTestSocks5(t, "u2", "p2")

	addr := freeLoopbackAddr(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetPivotResolver(func(task, intent int64, pivot int) (*url.URL, error) {
		if task != 5 || intent != 6 {
			return nil, fmt.Errorf("意外的任务标签 %d/%d", task, intent)
		}
		switch pivot {
		case 1:
			return url.Parse(socksA.URL())
		case 2:
			return url.Parse(socksB.URL())
		default:
			return nil, fmt.Errorf("未知跳板 %d", pivot)
		}
	})
	go func() { _ = tr.Start() }()
	waitListening(t, addr)

	clientA := pivotProxyClient(t, addr, 5, 6, 1)
	clientB := pivotProxyClient(t, addr, 5, 6, 2)

	errs := make(chan error, 64)
	var wg sync.WaitGroup
	send := func(client *http.Client, urls []string) {
		for range 4 {
			for _, rawURL := range urls {
				wg.Add(1)
				go func(u string) {
					defer wg.Done()
					if err := pivotGet(client, u); err != nil {
						errs <- err
					}
				}(rawURL)
			}
		}
	}
	send(clientA, []string{targetA.URL + "/a", tlsA.URL + "/a"})
	send(clientB, []string{targetB.URL + "/b", tlsB.URL + "/b"})
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	wantA := map[string]bool{targetA.Listener.Addr().String(): true, tlsA.Listener.Addr().String(): true}
	wantB := map[string]bool{targetB.Listener.Addr().String(): true, tlsB.Listener.Addr().String(): true}
	assertOnlyTargets(t, "p1", socksA.dialed(), wantA)
	assertOnlyTargets(t, "p2", socksB.dialed(), wantB)
}

func assertOnlyTargets(t *testing.T, label string, got map[string]int, want map[string]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s 跳板拨号目标 = %v, 期望 %v", label, got, want)
	}
	for target, n := range got {
		if !want[target] || n == 0 {
			t.Fatalf("%s 跳板出现串流目标 %s (%d 次)", label, target, n)
		}
	}
}

// TestPivotTagFailsClosed: an unknown or unhealthy pivot must be refused with
// 502 before any direct dial, while the proxy keeps serving later requests.
func TestPivotTagFailsClosed(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "target-body")
	}))
	defer target.Close()

	socks := startTestSocks5(t, "u3", "p3")
	addr := freeLoopbackAddr(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetPivotResolver(func(task, intent int64, pivot int) (*url.URL, error) {
		switch pivot {
		case 1:
			return url.Parse(socks.URL())
		case 98:
			return nil, nil
		default:
			return nil, fmt.Errorf("跳板 %d 不健康", pivot)
		}
	})
	go func() { _ = tr.Start() }()
	waitListening(t, addr)

	expectBADGateway := func(pivot int) {
		t.Helper()
		resp, err := pivotProxyClient(t, addr, 5, 6, pivot).Get(target.URL + "/blocked")
		if err != nil {
			t.Fatalf("pivot %d: %v", pivot, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("pivot %d status = %d, want 502", pivot, resp.StatusCode)
		}
	}
	expectBADGateway(99)
	expectBADGateway(98)
	if got := hits.Load(); got != 0 {
		t.Fatalf("失败跳板请求到达了目标 %d 次", got)
	}

	if err := pivotGet(pivotProxyClient(t, addr, 5, 6, 1), target.URL+"/ok"); err != nil {
		t.Fatalf("失败后代理未继续服务: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("目标命中次数 = %d, want 1", got)
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("proxy never started listening on %s", addr)
}

// A CONNECT is the only request that carries the credential for an HTTPS tunnel,
// and a client can reuse one proxy connection for several CONNECTs. An untagged
// CONNECT must be judged as having no task instead of inheriting the previous
// run's tag: inheriting it would authorize and record the new tunnel under that
// run's scope.
func TestConnectWithoutTagDoesNotInheritTask(t *testing.T) {
	tr, addr := startRecordingTraffic(t)
	type seen struct {
		task int64
		host string
	}
	var mu sync.Mutex
	var gate, dial []seen
	tr.SetEgressGate(func(taskID int64, host string, req *http.Request) (bool, string) {
		mu.Lock()
		gate = append(gate, seen{taskID, host})
		mu.Unlock()
		if taskID == 0 && req != nil && req.Method == http.MethodConnect {
			return false, "该 CONNECT 未携带任务标识"
		}
		return true, ""
	})
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		mu.Lock()
		dial = append(dial, seen{taskID, host})
		mu.Unlock()
		return nil, false, "测试不连接真实目标"
	})

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("连接代理：%v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	send := func(credential, host string) *http.Response {
		t.Helper()
		head := "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n"
		if credential != "" {
			head += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(tagUser+":"+credential)) + "\r\n"
		}
		if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
			t.Fatalf("发送 CONNECT：%v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("读取 CONNECT 响应：%v", err)
		}
		return resp
	}

	first := send(TagCredential(11, 0), "first.example:443")
	firstBody, _ := io.ReadAll(first.Body)
	first.Body.Close()
	if first.StatusCode != http.StatusBadGateway {
		t.Fatalf("首个 CONNECT 状态 = %d %q，期望拨号被拒绝后的 502", first.StatusCode, firstBody)
	}

	second := send("", "second.example:443")
	secondBody, _ := io.ReadAll(second.Body)
	second.Body.Close()
	if second.StatusCode != http.StatusForbidden || !containsPlatformNotice(string(secondBody)) {
		t.Fatalf("无标签 CONNECT 响应 = %d %q，期望平台 403 并说明原因", second.StatusCode, secondBody)
	}
	if !strings.Contains(string(secondBody), "该 CONNECT 未携带任务标识") {
		t.Fatalf("无标签 CONNECT 的拒绝原因丢失：%q", secondBody)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, call := range gate {
		if call.host == "first.example" && call.task != 11 {
			t.Fatalf("首个 CONNECT 的网关判定 task=%d，期望 11", call.task)
		}
		if call.host == "second.example" && call.task != 0 {
			t.Fatalf("无标签 CONNECT 沿用了前一任务的标签 task=%d", call.task)
		}
	}
	firstSeen, secondSeen := 0, 0
	for _, call := range dial {
		switch call.host {
		case "first.example":
			firstSeen++
			if call.task != 11 {
				t.Fatalf("首个 CONNECT 的拨号判定 task=%d，期望 11", call.task)
			}
		case "second.example":
			secondSeen++
		}
	}
	if firstSeen != 1 {
		t.Fatalf("首个 CONNECT 的拨号判定 %d 次，期望 1 次", firstSeen)
	}
	if secondSeen != 0 {
		t.Fatalf("无标签 CONNECT 在网关拒绝后仍发起了 %d 次拨号判定", secondSeen)
	}
}
