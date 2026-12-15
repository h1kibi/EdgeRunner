package pivot

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func requireChiselBinary(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("chisel")
	if err != nil {
		t.Skip("本机未安装 chisel，跳过真实 Chisel 测试")
	}
	return path
}

func chiselFreeTestPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("预留测试端口失败：%v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

type chiselTestServer struct {
	addr        string
	port        int
	fingerprint string
}

func startChiselTestServer(t *testing.T, path string, extra ...string) *chiselTestServer {
	t.Helper()
	port := chiselFreeTestPort(t)
	args := []string{"server", "--socks5", "--host", "127.0.0.1", "--port", strconv.Itoa(port)}
	args = append(args, extra...)
	output := &chiselOutput{limit: 64 * 1024}
	cmd := exec.Command(path, args...)
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 chisel server 失败：%v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-done:
			t.Fatalf("chisel server 提前退出：%v，输出：%s", err, output.String())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 chisel server 就绪超时：%s，输出：%s", err, output.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	server := &chiselTestServer{addr: addr, port: port}
	for _, line := range strings.Split(output.String(), "\n") {
		if index := strings.Index(line, "Fingerprint "); index >= 0 {
			server.fingerprint = strings.TrimSpace(line[index+len("Fingerprint "):])
		}
	}
	return server
}

func waitTCPPortClosed(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return true
		}
		_ = conn.Close()
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestChiselParseServerValidation(t *testing.T) {
	valid := []struct {
		raw  string
		host string
		port int
	}{
		{"http://127.0.0.1:8080", "127.0.0.1", 8080},
		{"http://example.com", "example.com", 80},
		{"https://example.com/base", "example.com", 443},
		{"https://[::1]:8443", "::1", 8443},
	}
	for _, tc := range valid {
		host, port, err := ParseChiselServer(tc.raw)
		if err != nil {
			t.Fatalf("ParseChiselServer(%q) 失败：%v", tc.raw, err)
		}
		if host != tc.host || port != tc.port {
			t.Fatalf("ParseChiselServer(%q)=%s:%d，want %s:%d", tc.raw, host, port, tc.host, tc.port)
		}
	}
	invalid := []string{
		"",
		"ftp://example.com",
		"http://",
		"http://user:pass@example.com",
		"http://example.com:0",
		"http://example.com:70000",
		"http://example.com:abc",
		"http://example.com:",
		"http://ho st:80",
		"http://-bad.example:80",
		"http://example.com/path?x=1",
		"http://example.com/#frag",
		"http://example.com/\n80",
	}
	for _, raw := range invalid {
		if host, port, err := ParseChiselServer(raw); err == nil {
			t.Fatalf("ParseChiselServer(%q)=%s:%d，期望拒绝", raw, host, port)
		}
	}
}

func TestChiselDriverValidationAndMissingBinary(t *testing.T) {
	manager := newTestManager(t)
	ctx := context.Background()
	cases := []struct {
		name string
		spec Spec
		auth Auth
		want string
	}{
		{"missing-server", Spec{Name: "c1", Mode: ModeChisel}, Auth{}, "chisel_server"},
		{"bad-scheme", Spec{Name: "c2", Mode: ModeChisel, ChiselServer: "ftp://127.0.0.1:21"}, Auth{}, "http"},
		{"bad-host", Spec{Name: "c3", Mode: ModeChisel, ChiselServer: "http://ho st:80"}, Auth{}, "chisel_server"},
		{"control-char", Spec{Name: "c4", Mode: ModeChisel, ChiselServer: "http://127.0.0.1:80/\n"}, Auth{}, "控制字符"},
		{"user-without-password", Spec{Name: "c5", Mode: ModeChisel, ChiselServer: "http://127.0.0.1:1", User: "alice"}, Auth{}, "认证"},
		{"password-without-user", Spec{Name: "c6", Mode: ModeChisel, ChiselServer: "http://127.0.0.1:1"}, Auth{Password: "secret"}, "认证"},
		{"private-key", Spec{Name: "c7", Mode: ModeChisel, ChiselServer: "http://127.0.0.1:1", User: "alice"}, Auth{PrivateKey: []byte("key")}, "私钥"},
		{"bad-fingerprint", Spec{Name: "c8", Mode: ModeChisel, ChiselServer: "http://127.0.0.1:1", ChiselFingerprint: "bad fp"}, Auth{}, "chisel_fingerprint"},
		{"control-fingerprint", Spec{Name: "c9", Mode: ModeChisel, ChiselServer: "http://127.0.0.1:1", ChiselFingerprint: "fp\n"}, Auth{}, "chisel_fingerprint"},
	}
	for _, tc := range cases {
		_, err := manager.OpenWithAuth(ctx, tc.spec, tc.auth)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err=%v，期望包含 %q", tc.name, err, tc.want)
		}
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("非法参数留下了会话：%+v", sessions)
	}

	original := chiselLookPath
	chiselLookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	defer func() { chiselLookPath = original }()
	_, err := manager.OpenWithAuth(ctx, Spec{
		Name: "missing-binary", Mode: ModeChisel, ChiselServer: "http://127.0.0.1:1",
	}, Auth{})
	if err == nil || !strings.Contains(err.Error(), "未找到 chisel") {
		t.Fatalf("缺少 chisel 未报错：%v", err)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("缺少 chisel 留下了会话：%+v", sessions)
	}
}

func TestChiselDriverEndToEndAndClose(t *testing.T) {
	path := requireChiselBinary(t)
	server := startChiselTestServer(t, path)
	echo := startEchoServer(t)
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(httpTarget.Close)

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "chisel-e2e", Mode: ModeChisel,
		ChiselServer:      "http://" + server.addr,
		ChiselFingerprint: server.fingerprint,
	}, Auth{})
	if err != nil {
		t.Fatalf("打开 chisel 会话失败：%v", err)
	}
	if session.Mode != ModeChisel || session.TransportMode != ModeChisel {
		t.Fatalf("会话模式=%q transport=%q", session.Mode, session.TransportMode)
	}
	driver := session.Driver().(*chiselDriver)
	caps := driver.Capabilities()
	if caps.HealthStatus != HealthAlive || caps.TransportMode != ModeChisel ||
		caps.SupportsStreaming == nil || !*caps.SupportsStreaming {
		t.Fatalf("能力报告异常：%+v", caps)
	}
	if driver.MaxConcurrency() != 16 {
		t.Fatalf("chisel 并发上限=%d，want 16", driver.MaxConcurrency())
	}

	conn, err := dialProxy(t, session, echo.Addr().String())
	if err != nil {
		t.Fatalf("经 chisel 连接 echo 失败：%v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("chisel-echo")); err != nil {
		t.Fatalf("经 chisel 写入失败：%v", err)
	}
	buf := make([]byte, len("chisel-echo"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("经 chisel 读取失败：%v", err)
	}
	if string(buf) != "chisel-echo" {
		t.Fatalf("echo=%q", buf)
	}

	targetURL, err := url.Parse(httpTarget.URL)
	if err != nil {
		t.Fatal(err)
	}
	httpConn, err := dialProxy(t, session, targetURL.Host)
	if err != nil {
		t.Fatalf("经 chisel 连接 HTTP 目标失败：%v", err)
	}
	_ = httpConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(httpConn, "GET / HTTP/1.1\r\nHost: "+targetURL.Host+"\r\nConnection: close\r\n\r\n")
	httpBody, err := io.ReadAll(io.LimitReader(httpConn, 4096))
	_ = httpConn.Close()
	if err != nil || !strings.Contains(string(httpBody), "204") {
		t.Fatalf("经 chisel 的 HTTP 响应异常：err=%v body=%q", err, httpBody)
	}

	localAddr := driver.localAddr
	if _, err := manager.Close("chisel-e2e"); err != nil {
		t.Fatalf("关闭 chisel 会话失败：%v", err)
	}
	select {
	case <-driver.exited:
	default:
		t.Fatal("Close 未等待 chisel 进程退出")
	}
	if driver.cmd.ProcessState == nil {
		t.Fatal("chisel 进程退出状态为空")
	}
	if !waitTCPPortClosed(localAddr, 2*time.Second) {
		t.Fatalf("Close 后 chisel 本地 SOCKS 端口仍可连接：%s", localAddr)
	}
	if !waitTCPPortClosed(net.JoinHostPort("127.0.0.1", strconv.Itoa(session.port)), 2*time.Second) {
		t.Fatal("Close 后会话回环 SOCKS 端口仍可连接")
	}
	if len(manager.List()) != 0 {
		t.Fatalf("Close 后会话仍在列表：%+v", manager.List())
	}
}

func TestChiselDriverAuthAndFingerprint(t *testing.T) {
	path := requireChiselBinary(t)
	server := startChiselTestServer(t, path, "--auth", "alice:secret")
	manager := newTestManager(t)
	ctx := context.Background()

	_, err := manager.OpenWithAuth(ctx, Spec{
		Name: "bad-auth", Mode: ModeChisel, ChiselServer: "http://" + server.addr, User: "alice",
	}, Auth{Password: "wrong-secret"})
	if err == nil {
		t.Fatal("错误口令建立了 chisel 会话")
	}
	text := err.Error()
	if !strings.Contains(text, "认证") && !strings.Contains(text, "Authentication") {
		t.Fatalf("错误口令未报告认证失败：%v", err)
	}
	if strings.Contains(text, "wrong-secret") || strings.Contains(text, "alice:wrong-secret") {
		t.Fatalf("错误信息泄露了口令：%s", text)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("认证失败留下了会话：%+v", sessions)
	}

	session, err := manager.OpenWithAuth(ctx, Spec{
		Name: "good-auth", Mode: ModeChisel, ChiselServer: "http://" + server.addr,
		User: "alice", ChiselFingerprint: server.fingerprint,
	}, Auth{Password: "secret"})
	if err != nil {
		t.Fatalf("正确口令建立 chisel 会话失败：%v", err)
	}
	if _, err := manager.Close(session.Name); err != nil {
		t.Fatal(err)
	}

	_, err = manager.OpenWithAuth(ctx, Spec{
		Name: "bad-fp", Mode: ModeChisel, ChiselServer: "http://" + server.addr,
		User: "alice", ChiselFingerprint: strings.Repeat("A", 43) + "=",
	}, Auth{Password: "secret"})
	if err == nil {
		t.Fatal("错误指纹建立了 chisel 会话")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("指纹错误信息泄露了口令：%v", err)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("指纹失败留下了会话：%+v", sessions)
	}
}

func TestChiselDriverStartupTimeoutCleansProcess(t *testing.T) {
	requireChiselBinary(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	closed := make(chan struct{}, 16)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
				closed <- struct{}{}
			}(conn)
		}
	}()

	manager := newTestManager(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = manager.OpenWithAuth(ctx, Spec{
		Name: "chisel-timeout", Mode: ModeChisel, ChiselServer: "http://" + listener.Addr().String(),
	}, Auth{})
	if err == nil {
		t.Fatal("无响应服务端未触发 chisel 启动超时")
	}
	if !strings.Contains(err.Error(), "超时") {
		t.Fatalf("超时错误文案异常：%v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("chisel 启动超时耗时过长：%s", elapsed)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("超时后留下了会话：%+v", sessions)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("超时后 chisel client 进程未被清理")
	}
}

func TestChiselDriverViaParentProxy(t *testing.T) {
	path := requireChiselBinary(t)
	server := startChiselTestServer(t, path)
	echo := startEchoServer(t)
	manager := newTestManager(t)
	ctx := context.Background()

	parent, err := manager.OpenWithAuth(ctx, Spec{
		Name: "parent", Mode: ModePortForward, Host: "127.0.0.1", Port: server.port,
	}, Auth{})
	if err != nil {
		t.Fatalf("打开上级 port_forward 失败：%v", err)
	}
	child, err := manager.OpenWithAuth(ctx, Spec{
		Name: "child-chisel", Mode: ModeChisel, ViaPivot: "parent",
		ChiselServer: "http://" + server.addr, DialAddr: server.addr,
		ChiselFingerprint: server.fingerprint,
	}, Auth{})
	if err != nil {
		t.Fatalf("经上级跳板打开 chisel 失败：%v", err)
	}
	conn, err := dialProxy(t, child, echo.Addr().String())
	if err != nil {
		t.Fatalf("经上级 chisel 连接 echo 失败：%v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("hop"))
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("经上级 chisel 读取失败：%v", err)
	}
	_ = conn.Close()
	if string(buf) != "hop" {
		t.Fatalf("echo=%q", buf)
	}
	if parent.Stats().TotalConnections == 0 {
		t.Fatal("chisel client 未经过上级跳板 SOCKS5 代理")
	}
}
