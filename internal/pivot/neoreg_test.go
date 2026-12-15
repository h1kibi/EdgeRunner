package pivot

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const fakeNeoregScript = `
import json, os, socket, struct, sys, threading, time

def parse_args(argv):
    opts = {"headers": []}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-u", "-k", "-l", "-p", "-H", "-x", "--max-retry"):
            value = argv[i + 1] if i + 1 < len(argv) else ""
            if arg == "-H":
                opts["headers"].append(value)
            elif arg == "-u":
                opts["url"] = value
            elif arg == "-k":
                opts["key"] = value
            elif arg == "-l":
                opts["listen"] = value
            elif arg == "-p":
                opts["port"] = int(value)
            elif arg == "-x":
                opts["proxy"] = value
            elif arg == "--max-retry":
                opts["max_retry"] = value
            i += 2
        else:
            opts.setdefault("extra", []).append(arg)
            i += 1
    return opts

def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data

def pipe(src, dst):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass

def handle(client):
    upstream = None
    try:
        head = recv_exact(client, 2)
        if head[0] != 5:
            return
        recv_exact(client, head[1])
        client.sendall(b"\x05\x00")
        req = recv_exact(client, 4)
        if req[0] != 5 or req[1] != 1:
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        atyp = req[3]
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif atyp == 3:
            host = recv_exact(client, recv_exact(client, 1)[0]).decode()
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = struct.unpack("!H", recv_exact(client, 2))[0]
        upstream = socket.create_connection((host, port), timeout=5)
        upstream.settimeout(None)
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        worker = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
        worker.start()
        pipe(upstream, client)
        worker.join(timeout=1)
    except Exception:
        try:
            client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        except OSError:
            pass
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        try:
            client.close()
        except OSError:
            pass

def main():
    opts = parse_args(sys.argv[1:])
    opts["pid"] = os.getpid()
    opts["argv"] = sys.argv[1:]
    record = os.environ.get("NEOREG_FAKE_RECORD", "")
    if record:
        with open(record, "w", encoding="utf-8") as output:
            json.dump(opts, output)
    mode = os.environ.get("NEOREG_FAKE_MODE", "normal")
    key = str(opts.get("key", ""))
    proxy = str(opts.get("proxy", ""))
    if mode == "exit":
        print("fake neoreg exit key=" + key + " proxy=" + proxy, flush=True)
        print("X" * 4000, flush=True)
        sys.exit(3)
    if mode == "sleep":
        print("fake neoreg sleep key=" + key + " proxy=" + proxy, flush=True)
        time.sleep(30)
        sys.exit(0)
    listen = opts.get("listen", "127.0.0.1")
    port = int(opts.get("port", 0))
    print("Starting SOCKS5 server [%s:%d]" % (listen, port), flush=True)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((listen, port))
    server.listen(16)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()

if __name__ == "__main__":
    main()
`

type fakeNeoregRecord struct {
	URL      string   `json:"url"`
	Key      string   `json:"key"`
	Listen   string   `json:"listen"`
	Port     int      `json:"port"`
	Headers  []string `json:"headers"`
	Proxy    string   `json:"proxy"`
	MaxRetry string   `json:"max_retry"`
	Extra    []string `json:"extra"`
	Argv     []string `json:"argv"`
	PID      int      `json:"pid"`
}

func neoregTestPython(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python", "python3"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skip("本机未找到 Python，跳过 fake neoreg 测试")
	return ""
}

// installFakeNeoreg writes a fake neoreg.py wrapper and points the driver lookup
// at it. The subprocess inherits NEOREG_FAKE_* through the test environment.
func installFakeNeoreg(t *testing.T, mode, record string) {
	t.Helper()
	python := neoregTestPython(t)
	dir := t.TempDir()
	script := filepath.Join(dir, "fake_neoreg.py")
	if err := os.WriteFile(script, []byte(fakeNeoregScript), 0o600); err != nil {
		t.Fatalf("写入 fake neoreg 脚本失败：%v", err)
	}
	var wrapper string
	if runtime.GOOS == "windows" {
		wrapper = filepath.Join(dir, "neoreg.py.cmd")
		content := fmt.Sprintf("@echo off\r\n\"%s\" \"%s\" %%*\r\n", python, script)
		if err := os.WriteFile(wrapper, []byte(content), 0o600); err != nil {
			t.Fatalf("写入 fake neoreg 包装失败：%v", err)
		}
	} else {
		wrapper = filepath.Join(dir, "neoreg.py")
		content := fmt.Sprintf("#!/bin/sh\nexec \"%s\" \"%s\" \"$@\"\n", python, script)
		if err := os.WriteFile(wrapper, []byte(content), 0o755); err != nil {
			t.Fatalf("写入 fake neoreg 包装失败：%v", err)
		}
	}
	t.Setenv("NEOREG_FAKE_MODE", mode)
	t.Setenv("NEOREG_FAKE_RECORD", record)
	original := neoregLookPath
	neoregLookPath = func(string) (string, error) { return wrapper, nil }
	t.Cleanup(func() { neoregLookPath = original })
}

func readFakeNeoregRecord(t *testing.T, path string) fakeNeoregRecord {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			var record fakeNeoregRecord
			if jerr := json.Unmarshal(raw, &record); jerr != nil {
				t.Fatalf("解析 fake neoreg 记录失败：%v", jerr)
			}
			return record
		}
		if time.Now().After(deadline) {
			t.Fatalf("读取 fake neoreg 记录失败：%v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNeoregParseURLValidation(t *testing.T) {
	valid := []struct {
		raw  string
		host string
		port int
	}{
		{"http://127.0.0.1:8080/tunnel.php", "127.0.0.1", 8080},
		{"http://example.com/t.php", "example.com", 80},
		{"https://example.com/a/b", "example.com", 443},
		{"https://[::1]:8443/t.php", "::1", 8443},
	}
	for _, tc := range valid {
		host, port, err := ParseNeoregURL(tc.raw)
		if err != nil {
			t.Fatalf("ParseNeoregURL(%q) 失败：%v", tc.raw, err)
		}
		if host != tc.host || port != tc.port {
			t.Fatalf("ParseNeoregURL(%q)=%s:%d，want %s:%d", tc.raw, host, port, tc.host, tc.port)
		}
	}
	invalid := []string{
		"",
		"ftp://example.com/t.php",
		"http://",
		"http://user:pass@example.com/t.php",
		"http://example.com:0/t.php",
		"http://example.com:70000/t.php",
		"http://example.com:abc/t.php",
		"http://example.com:/t.php",
		"http://ho st:80/t.php",
		"http://-bad.example:80/t.php",
		"http://example.com/t.php?x=1",
		"http://example.com/t.php?a",
		"http://example.com/t.php#frag",
		"http://example.com/t.php\n",
	}
	for _, raw := range invalid {
		if host, port, err := ParseNeoregURL(raw); err == nil {
			t.Fatalf("ParseNeoregURL(%q)=%s:%d，期望拒绝", raw, host, port)
		}
	}
	for _, key := range []string{"", "line\nbreak", "tab\tkey", "bad\x00key", strings.Repeat("k", 257)} {
		if err := ValidateNeoregKey(key); err == nil {
			t.Fatalf("ValidateNeoregKey(%q) 期望拒绝", key)
		}
	}
	if err := ValidateNeoregKey("  valid-key-123  "); err != nil {
		t.Fatalf("ValidateNeoregKey 合法 key 被拒绝：%v", err)
	}
}

func TestNeoregDriverValidationAndMissingBinary(t *testing.T) {
	manager := newTestManager(t)
	ctx := context.Background()
	cases := []struct {
		name string
		spec Spec
		want string
	}{
		{"missing-url", Spec{Name: "n1", Mode: ModeNeoreg, BridgeToken: "key"}, "bridge_url"},
		{"missing-key", Spec{Name: "n2", Mode: ModeNeoreg, BridgeURL: "http://127.0.0.1:8080/t.php"}, "bridge_token"},
		{"bad-scheme", Spec{Name: "n3", Mode: ModeNeoreg, BridgeURL: "ftp://127.0.0.1:21/t.php", BridgeToken: "key"}, "http"},
		{"userinfo", Spec{Name: "n4", Mode: ModeNeoreg, BridgeURL: "http://u:p@127.0.0.1:80/t.php", BridgeToken: "key"}, "用户信息"},
		{"query", Spec{Name: "n5", Mode: ModeNeoreg, BridgeURL: "http://127.0.0.1:80/t.php?x=1", BridgeToken: "key"}, "查询参数"},
		{"fragment", Spec{Name: "n6", Mode: ModeNeoreg, BridgeURL: "http://127.0.0.1:80/t.php#x", BridgeToken: "key"}, "片段"},
		{"control-url", Spec{Name: "n7", Mode: ModeNeoreg, BridgeURL: "http://127.0.0.1:80/t.php\n", BridgeToken: "key"}, "控制字符"},
		{"control-key", Spec{Name: "n8", Mode: ModeNeoreg, BridgeURL: "http://127.0.0.1:80/t.php", BridgeToken: "key\nline"}, "bridge_token"},
		{"domain-without-dial", Spec{Name: "n9", Mode: ModeNeoreg, BridgeURL: "http://neoreg.example:8080/t.php", BridgeToken: "key"}, "DialAddr"},
		{"unchecked-dial", Spec{
			Name: "n10", Mode: ModeNeoreg, BridgeURL: "http://neoreg.example:8080/t.php",
			BridgeToken: "key", DialAddr: "other.example:8080",
		}, "已检查 IP"},
	}
	for _, tc := range cases {
		_, err := manager.OpenWithAuth(ctx, tc.spec, Auth{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err=%v，期望包含 %q", tc.name, err, tc.want)
		}
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("非法参数留下了会话：%+v", sessions)
	}

	original := neoregLookPath
	neoregLookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	defer func() { neoregLookPath = original }()
	_, err := manager.OpenWithAuth(ctx, Spec{
		Name: "missing-binary", Mode: ModeNeoreg,
		BridgeURL: "http://127.0.0.1:8080/t.php", BridgeToken: "key",
		DialAddr: "127.0.0.1:8080",
	}, Auth{})
	if err == nil || !strings.Contains(err.Error(), "未找到 neoreg.py") {
		t.Fatalf("缺少 neoreg 未报错：%v", err)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("缺少 neoreg 留下了会话：%+v", sessions)
	}
}

func TestNeoregDriverEndToEndAndClose(t *testing.T) {
	recordPath := filepath.Join(t.TempDir(), "record.json")
	installFakeNeoreg(t, "normal", recordPath)
	echo := startEchoServer(t)
	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "neoreg-e2e", Mode: ModeNeoreg,
		BridgeURL:   "http://neoreg.example:8080/tunnel.php",
		BridgeToken: "secret-key-123",
		DialAddr:    "127.0.0.1:8080",
	}, Auth{})
	if err != nil {
		t.Fatalf("打开 neoreg 会话失败：%v", err)
	}
	driver := session.Driver().(*neoregDriver)
	caps := driver.Capabilities()
	if caps.HealthStatus != HealthAlive || caps.TransportMode != ModeNeoreg ||
		caps.SupportsStreaming == nil || !*caps.SupportsStreaming {
		t.Fatalf("能力报告异常：%+v", caps)
	}
	if driver.MaxConcurrency() != 16 {
		t.Fatalf("neoreg 并发上限=%d，want 16", driver.MaxConcurrency())
	}
	if session.Mode != ModeNeoreg || session.TransportMode != ModeNeoreg || !session.Healthy {
		t.Fatalf("会话模式=%q transport=%q healthy=%v", session.Mode, session.TransportMode, session.Healthy)
	}
	record := readFakeNeoregRecord(t, recordPath)
	if record.URL != "http://127.0.0.1:8080/tunnel.php" {
		t.Fatalf("传给 neoreg.py 的 URL 未改写为已检查 IP：%q", record.URL)
	}
	if len(record.Headers) != 1 || record.Headers[0] != "Host: neoreg.example:8080" {
		t.Fatalf("Host 头未保留原始虚拟主机：%v", record.Headers)
	}
	if record.Key != "secret-key-123" || record.Listen != "127.0.0.1" ||
		record.Port != driverLocalPort(driver) || record.MaxRetry != "1" {
		t.Fatalf("fake neoreg 参数异常：%+v", record)
	}
	for _, arg := range record.Argv {
		if arg == "-s" || arg == "--skip" {
			t.Fatalf("neoreg 默认跳过可用性检测：%v", record.Argv)
		}
	}

	conn, err := dialProxy(t, session, echo.Addr().String())
	if err != nil {
		t.Fatalf("经 neoreg 连接 echo 失败：%v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("neoreg-echo")); err != nil {
		t.Fatalf("经 neoreg 写入失败：%v", err)
	}
	buf := make([]byte, len("neoreg-echo"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("经 neoreg 读取失败：%v", err)
	}
	_ = conn.Close()
	if string(buf) != "neoreg-echo" {
		t.Fatalf("echo=%q", buf)
	}
	if err := driver.Healthy(context.Background()); err != nil {
		t.Fatalf("neoreg Healthy 失败：%v", err)
	}

	localAddr := driver.localAddr
	if _, err := manager.Close("neoreg-e2e"); err != nil {
		t.Fatalf("关闭 neoreg 会话失败：%v", err)
	}
	select {
	case <-driver.exited:
	default:
		t.Fatal("Close 未等待 neoreg.py 进程退出")
	}
	if driver.cmd.ProcessState == nil {
		t.Fatal("neoreg.py 进程退出状态为空")
	}
	if !waitTCPPortClosed(localAddr, 2*time.Second) {
		t.Fatalf("Close 后 neoreg 本地 SOCKS 端口仍可连接：%s", localAddr)
	}
	if !waitTCPPortClosed(net.JoinHostPort("127.0.0.1", strconv.Itoa(session.port)), 2*time.Second) {
		t.Fatal("Close 后会话回环 SOCKS 端口仍可连接")
	}
	if err := driver.Healthy(context.Background()); err == nil {
		t.Fatal("已关闭 neoreg 会话仍报告健康")
	}
	if len(manager.List()) != 0 {
		t.Fatalf("Close 后会话仍在列表：%+v", manager.List())
	}
}

func driverLocalPort(d *neoregDriver) int {
	_, portText, _ := net.SplitHostPort(d.localAddr)
	port, _ := strconv.Atoi(portText)
	return port
}

func TestNeoregDriverViaParentProxy(t *testing.T) {
	recordPath := filepath.Join(t.TempDir(), "record.json")
	installFakeNeoreg(t, "normal", recordPath)
	echo := startEchoServer(t)
	manager := newTestManager(t)
	ctx := context.Background()
	parent, err := manager.OpenWithAuth(ctx, Spec{
		Name: "parent", Mode: ModePortForward, Host: "127.0.0.1",
		Port: echo.Addr().(*net.TCPAddr).Port,
	}, Auth{})
	if err != nil {
		t.Fatalf("打开上级 port_forward 失败：%v", err)
	}
	child, err := manager.OpenWithAuth(ctx, Spec{
		Name: "child-neoreg", Mode: ModeNeoreg, ViaPivot: "parent",
		BridgeURL:   "http://neoreg.example:8080/tunnel.php",
		BridgeToken: "via-key-456",
		DialAddr:    "127.0.0.1:8080",
	}, Auth{})
	if err != nil {
		t.Fatalf("经上级跳板打开 neoreg 失败：%v", err)
	}
	defer func() { _, _ = manager.Close(child.Name) }()
	record := readFakeNeoregRecord(t, recordPath)
	if record.Proxy != parent.ExternalProxyURL() {
		t.Fatalf("neoreg 未使用上级 ExternalProxyURL：%q want %q", record.Proxy, parent.ExternalProxyURL())
	}
	if record.URL != "http://127.0.0.1:8080/tunnel.php" {
		t.Fatalf("via_pivot URL 异常：%q", record.URL)
	}
	conn, err := dialProxy(t, child, echo.Addr().String())
	if err != nil {
		t.Fatalf("经 neoreg 子会话连接 echo 失败：%v", err)
	}
	_ = conn.Close()
}

func TestNeoregDriverStartupExitRedactsSecrets(t *testing.T) {
	recordPath := filepath.Join(t.TempDir(), "record.json")
	installFakeNeoreg(t, "exit", recordPath)
	echo := startEchoServer(t)
	manager := newTestManager(t)
	ctx := context.Background()
	parent, err := manager.OpenWithAuth(ctx, Spec{
		Name: "parent", Mode: ModePortForward, Host: "127.0.0.1",
		Port: echo.Addr().(*net.TCPAddr).Port,
	}, Auth{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = manager.Close(parent.Name) }()
	secretKey := "exit-secret-key-789"
	_, err = manager.OpenWithAuth(ctx, Spec{
		Name: "neoreg-fail", Mode: ModeNeoreg, ViaPivot: "parent",
		BridgeURL:   "http://127.0.0.1:8080/tunnel.php",
		BridgeToken: secretKey,
		DialAddr:    "127.0.0.1:8080",
	}, Auth{})
	if err == nil {
		t.Fatal("neoreg 提前退出未报错")
	}
	text := err.Error()
	if !strings.Contains(text, "neoreg.py") {
		t.Fatalf("错误未说明 neoreg.py 失败：%s", text)
	}
	proxyURL := parent.ExternalProxyURL()
	token := strings.SplitN(strings.TrimPrefix(proxyURL, "socks5://"), "@", 2)[0]
	for _, secret := range []string{secretKey, proxyURL, token} {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("错误信息泄露敏感内容 %q：%s", secret, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("错误信息未包含脱敏标记：%s", text)
	}
	if len([]rune(text)) > 3000 {
		t.Fatalf("错误输出未截断，长度=%d", len([]rune(text)))
	}
	if sessions := manager.List(); len(sessions) != 1 {
		t.Fatalf("失败的 neoreg 会话未被清理：%+v", sessions)
	}
}

func TestNeoregDriverStartupTimeoutCleansProcess(t *testing.T) {
	recordPath := filepath.Join(t.TempDir(), "record.json")
	installFakeNeoreg(t, "sleep", recordPath)
	manager := newTestManager(t)
	secretKey := "timeout-secret-key"
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := manager.OpenWithAuth(ctx, Spec{
		Name: "neoreg-timeout", Mode: ModeNeoreg,
		BridgeURL:   "http://127.0.0.1:8080/tunnel.php",
		BridgeToken: secretKey,
		DialAddr:    "127.0.0.1:8080",
	}, Auth{})
	if err == nil {
		t.Fatal("无响应 neoreg 未触发启动超时")
	}
	text := err.Error()
	if !strings.Contains(text, "超时") {
		t.Fatalf("超时错误文案异常：%v", err)
	}
	if strings.Contains(text, secretKey) {
		t.Fatalf("超时错误泄露了 key：%s", text)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("neoreg 启动超时耗时过长：%s", elapsed)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("超时后留下了会话：%+v", sessions)
	}
}

func TestRealNeoregFailurePathRedactsKey(t *testing.T) {
	if _, err := exec.LookPath("neoreg.py"); err != nil {
		t.Skip("本机未安装 neoreg.py，跳过真实 neoreg 失败路径测试")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not a neoreg tunnel script", http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	hostPort := strings.TrimPrefix(server.URL, "http://")
	manager := newTestManager(t)
	secretKey := "real-neoreg-secret-key-9f3a"
	_, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "real-neoreg-fail", Mode: ModeNeoreg,
		BridgeURL:   server.URL + "/tunnel.php",
		BridgeToken: secretKey,
		DialAddr:    hostPort,
	}, Auth{})
	if err == nil {
		t.Fatal("无 Neo-reGeorg 脚本的服务端未返回错误")
	}
	text := err.Error()
	if !strings.Contains(text, "neoreg.py") {
		t.Fatalf("真实 neoreg 失败未返回明确错误：%v", err)
	}
	if strings.Contains(text, secretKey) {
		t.Fatalf("真实 neoreg 错误泄露了 key：%s", text)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("真实 neoreg 失败留下了会话：%+v", sessions)
	}
}

func TestNeoregDriverHealthyDetectsExitedProcess(t *testing.T) {
	recordPath := filepath.Join(t.TempDir(), "record.json")
	installFakeNeoreg(t, "normal", recordPath)
	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "neoreg-health", Mode: ModeNeoreg,
		BridgeURL:   "http://127.0.0.1:8080/tunnel.php",
		BridgeToken: "health-key",
		DialAddr:    "127.0.0.1:8080",
	}, Auth{})
	if err != nil {
		t.Fatalf("打开 neoreg 会话失败：%v", err)
	}
	driver := session.Driver().(*neoregDriver)
	driver.tree.kill(driver.cmd)
	select {
	case <-driver.exited:
	case <-time.After(2 * time.Second):
		t.Fatal("fake neoreg 进程未退出")
	}
	if err := driver.Healthy(context.Background()); err == nil || !strings.Contains(err.Error(), "进程已退出") {
		t.Fatalf("neoreg 进程退出后 Healthy 未报错：%v", err)
	}
	if _, err := manager.Close(session.Name); err != nil {
		t.Fatalf("关闭已退出 neoreg 会话失败：%v", err)
	}
}

func TestRealNeoregGoTunnelEndToEnd(t *testing.T) {
	neoregPath, err := exec.LookPath("neoreg.py")
	if err != nil {
		t.Skip("本机未安装 neoreg.py，跳过真实 Web shell 端到端测试")
	}
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Skip("本机未找到 go，跳过真实 Web shell 端到端测试")
	}
	dir := t.TempDir()
	secretKey := "real-neoreg-go-e2e-key-42"
	generate := exec.Command(neoregPath, "generate", "-k", secretKey, "-o", dir)
	if output, err := generate.CombinedOutput(); err != nil {
		text := strings.ReplaceAll(string(output), secretKey, "[REDACTED]")
		t.Fatalf("生成 Neo-reGeorg 服务端脚本失败：%v 输出：%s", err, text)
	}
	if _, err := os.Stat(filepath.Join(dir, "tunnel.go")); err != nil {
		t.Fatalf("未生成 tunnel.go：%v", err)
	}
	binSuffix := ""
	if runtime.GOOS == "windows" {
		binSuffix = ".exe"
	}
	tunnelBin := filepath.Join(dir, "tunnel"+binSuffix)
	build := exec.Command(goPath, "build", "-o", tunnelBin, "tunnel.go")
	build.Dir = dir
	if output, err := build.CombinedOutput(); err != nil {
		text := strings.ReplaceAll(string(output), secretKey, "[REDACTED]")
		t.Fatalf("编译 Neo-reGeorg Go 隧道脚本失败：%v 输出：%s", err, text)
	}
	port := chiselFreeTestPort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	tunnel := exec.Command(tunnelBin, addr)
	tunnel.Stdout = io.Discard
	tunnel.Stderr = io.Discard
	if err := tunnel.Start(); err != nil {
		t.Fatalf("启动 Neo-reGeorg 隧道脚本失败：%v", err)
	}
	tunnelExited := make(chan error, 1)
	go func() { tunnelExited <- tunnel.Wait() }()
	t.Cleanup(func() {
		if tunnel.Process != nil {
			_ = tunnel.Process.Kill()
		}
		select {
		case <-tunnelExited:
		case <-time.After(3 * time.Second):
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-tunnelExited:
			t.Fatalf("Neo-reGeorg 隧道脚本提前退出：%v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("等待 Neo-reGeorg 隧道脚本就绪超时：%v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	echo := startEchoServer(t)
	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "real-neoreg-go", Mode: ModeNeoreg,
		BridgeURL:   "http://" + addr + "/tunnel",
		BridgeToken: secretKey,
		DialAddr:    addr,
	}, Auth{})
	if err != nil {
		t.Fatalf("真实 neoreg.py 连接 Go 隧道脚本失败：%v", err)
	}
	driver := session.Driver().(*neoregDriver)
	dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer dcancel()
	conn, err := driver.DialContext(dctx, "tcp", echo.Addr().String())
	if err != nil {
		detail := driver.errorOutput()
		if strings.Contains(detail, "datetime.timedelta") {
			t.Skip("本机 neoreg.py 5.3.0 与 curl_cffi 存在 timedelta 日志格式化缺陷，跳过真实 Web shell 端到端")
		}
		t.Fatalf("经真实 neoreg 隧道连接 echo 失败：%v 输出：%s", err, detail)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("real-neoreg")); err != nil {
		t.Fatalf("经真实 neoreg 写入失败：%v", err)
	}
	buf := make([]byte, len("real-neoreg"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("经真实 neoreg 读取失败：%v", err)
	}
	_ = conn.Close()
	if string(buf) != "real-neoreg" {
		t.Fatalf("echo=%q", buf)
	}
	localAddr := driver.localAddr
	if _, err := manager.Close(session.Name); err != nil {
		t.Fatalf("关闭真实 neoreg 会话失败：%v", err)
	}
	select {
	case <-driver.exited:
	default:
		t.Fatal("Close 未等待真实 neoreg.py 进程退出")
	}
	if !waitTCPPortClosed(localAddr, 3*time.Second) {
		t.Fatalf("Close 后真实 neoreg 本地 SOCKS 端口仍可连接：%s", localAddr)
	}
}
