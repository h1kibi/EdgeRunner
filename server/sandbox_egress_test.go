package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/internal/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type sandboxTestDialer struct {
	mu    sync.Mutex
	addrs []string
	err   error
}

func (d *sandboxTestDialer) DialContext(_ context.Context, _ string, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	return nil, errors.New("测试禁止真实外连")
}

func (d *sandboxTestDialer) Addresses() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func newTestTaskProxyManager(t *testing.T, dataDir string, cidrs []string, loadErr error, idle time.Duration) (*sandboxTaskProxyManager, *sandboxTestDialer, *bytes.Buffer) {
	t.Helper()
	pm := newSandboxTaskProxyManager(&Manager{dir: dataDir})
	pm.idleTimeout = idle
	pm.listenAddr = "127.0.0.1:0"
	dialer := &sandboxTestDialer{err: errors.New("测试阻断真实拨号")}
	pm.dialer = dialer
	logs := &bytes.Buffer{}
	pm.logf = func(format string, args ...any) {
		_, _ = fmt.Fprintf(logs, format+"\n", args...)
	}
	pm.loadCIDRs = func(taskID int64) ([]string, error) {
		if loadErr != nil {
			return nil, loadErr
		}
		return append([]string(nil), cidrs...), nil
	}
	t.Cleanup(pm.Close)
	return pm, dialer, logs
}

func parseTaskProxyURL(t *testing.T, raw string) (addr, user, pass string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("proxy URL parse failed: %v", err)
	}
	if u.Scheme != "http" || u.Hostname() != "host.docker.internal" {
		t.Fatalf("proxy URL scheme/host mismatch: %s", raw)
	}
	port := u.Port()
	if port == "" {
		t.Fatalf("proxy URL missing port: %s", raw)
	}
	if u.User == nil {
		t.Fatalf("proxy URL missing credentials: %s", raw)
	}
	user = u.User.Username()
	pass, ok := u.User.Password()
	if !ok || user == "" || pass == "" {
		t.Fatalf("proxy URL credentials invalid: %s", raw)
	}
	return net.JoinHostPort("127.0.0.1", port), user, pass
}

func proxyBasicHeaderForTest(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func sendConnectForTest(t *testing.T, addr, authHeader, target string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if authHeader != "" {
		req += "Proxy-Authorization: " + authHeader + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	raw, _ := io.ReadAll(conn)
	return string(raw)
}

func waitForEntryCount(t *testing.T, pm *sandboxTaskProxyManager, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pm.entryCount() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("proxy entry count = %d, want %d", pm.entryCount(), want)
}

func TestSandboxTaskProxyManagerAcquireAuthAuditAndIdleCleanup(t *testing.T) {
	dataDir := t.TempDir()
	pm, dialer, logs := newTestTaskProxyManager(t, dataDir, []string{"10.0.0.0/8"}, nil, 120*time.Millisecond)
	proxyURL, release, err := pm.Acquire(42)
	if err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}
	addr, user, pass := parseTaskProxyURL(t, proxyURL)
	if len(pass) != 64 {
		t.Fatalf("password length = %d, want 64 hex chars for 32 bytes", len(pass))
	}
	if len(user) == 0 || user == pass {
		t.Fatalf("invalid random credentials")
	}
	reusedURL, release2, err := pm.Acquire(42)
	if err != nil || reusedURL != proxyURL {
		t.Fatalf("repeated Acquire did not reuse proxy: url=%q err=%v", reusedURL, err)
	}
	if pm.entryCount() != 1 {
		t.Fatalf("entry count = %d, want 1", pm.entryCount())
	}
	release()
	release()
	release2()
	againURL, release3, err := pm.Acquire(42)
	if err != nil || againURL != proxyURL {
		t.Fatalf("Acquire before idle timeout did not reuse proxy: url=%q err=%v", againURL, err)
	}
	release3()

	unauthorized := sendConnectForTest(t, addr, "", "10.0.0.1:443")
	if !strings.Contains(unauthorized, "407") ||
		!strings.Contains(unauthorized, `Proxy-Authenticate: Basic realm="EdgeRunner Egress"`) {
		t.Fatalf("unauthenticated CONNECT response = %q", unauthorized)
	}
	wrong := sendConnectForTest(t, addr, proxyBasicHeaderForTest(user, "wrong-password"), "10.0.0.1:443")
	if !strings.Contains(wrong, "407") {
		t.Fatalf("wrong password CONNECT response = %q", wrong)
	}
	if addrs := dialer.Addresses(); len(addrs) != 0 {
		t.Fatalf("failed auth dialed upstream: %v", addrs)
	}
	allowed := sendConnectForTest(t, addr, proxyBasicHeaderForTest(user, pass), "10.0.0.1:443")
	if !strings.Contains(allowed, "502") {
		t.Fatalf("authorized CONNECT should reach dial failure, got %q", allowed)
	}
	if addrs := dialer.Addresses(); len(addrs) != 1 || addrs[0] != "10.0.0.1:443" {
		t.Fatalf("dialed addresses = %v", addrs)
	}

	auditPath := filepath.Join(dataDir, "egress-proxy", "task-42.jsonl")
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("audit file missing: %v", err)
	}
	auditText := string(auditRaw)
	if !strings.Contains(auditText, `"decision":"allow"`) || !strings.Contains(auditText, `"host":"10.0.0.1"`) {
		t.Fatalf("audit content = %q", auditText)
	}
	if strings.Contains(auditText, user) || strings.Contains(auditText, pass) ||
		strings.Contains(logs.String(), user) || strings.Contains(logs.String(), pass) {
		t.Fatalf("credentials leaked audit=%q logs=%q", auditText, logs.String())
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Join(dataDir, "egress-proxy"))
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("audit dir mode = %v err=%v, want 0700", dirInfo.Mode().Perm(), err)
		}
		fileInfo, err := os.Stat(auditPath)
		if err != nil || fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("audit file mode = %v err=%v, want 0600", fileInfo.Mode().Perm(), err)
		}
	}

	waitForEntryCount(t, pm, 0)
	newURL, releaseNew, err := pm.Acquire(42)
	if err != nil {
		t.Fatalf("re-Acquire after idle cleanup failed: %v", err)
	}
	defer releaseNew()
	if newURL == proxyURL {
		t.Fatalf("idle cleanup did not recreate proxy: %s", newURL)
	}

	otherURL, releaseOther, err := pm.Acquire(43)
	if err != nil {
		t.Fatalf("Acquire task 43 failed: %v", err)
	}
	defer releaseOther()
	_, otherUser, otherPass := parseTaskProxyURL(t, otherURL)
	if otherUser == user || otherPass == pass {
		t.Fatalf("tasks reused proxy credentials")
	}
}

func TestSandboxTaskProxyManagerDefaultDenyAndBlockedLoopback(t *testing.T) {
	dataDir := t.TempDir()
	pm, dialer, _ := newTestTaskProxyManager(t, dataDir, nil, nil, time.Minute)
	proxyURL, release, err := pm.Acquire(7)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	addr, user, pass := parseTaskProxyURL(t, proxyURL)
	denied := sendConnectForTest(t, addr, proxyBasicHeaderForTest(user, pass), "10.0.0.1:443")
	if !strings.Contains(denied, "403") {
		t.Fatalf("empty task CIDR should deny all, response = %q", denied)
	}
	if addrs := dialer.Addresses(); len(addrs) != 0 {
		t.Fatalf("denied CONNECT dialed upstream: %v", addrs)
	}
	auditRaw, err := os.ReadFile(filepath.Join(dataDir, "egress-proxy", "task-7.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditRaw), `"decision":"deny"`) {
		t.Fatalf("audit = %q", string(auditRaw))
	}

	loopPM, loopDialer, _ := newTestTaskProxyManager(t, t.TempDir(), []string{"127.0.0.0/8"}, nil, time.Minute)
	loopURL, loopRelease, err := loopPM.Acquire(8)
	if err != nil {
		t.Fatal(err)
	}
	defer loopRelease()
	loopAddr, loopUser, loopPass := parseTaskProxyURL(t, loopURL)
	blocked := sendConnectForTest(t, loopAddr, proxyBasicHeaderForTest(loopUser, loopPass), "127.0.0.1:443")
	if !strings.Contains(blocked, "403") {
		t.Fatalf("loopback should stay blocked, response = %q", blocked)
	}
	if addrs := loopDialer.Addresses(); len(addrs) != 0 {
		t.Fatalf("blocked loopback dialed upstream: %v", addrs)
	}
}

func TestSandboxProxyExecutorFailClosed(t *testing.T) {
	base := &fakeServerSandboxRunner{output: "ok"}
	pm, _, _ := newTestTaskProxyManager(t, t.TempDir(), nil, errors.New("db down"), time.Minute)
	wrapper := &sandboxProxyExecutor{base: base, proxies: pm}

	_, err := wrapper.Run(context.Background(), sandbox.Config{TaskID: 42})
	if err == nil || !strings.Contains(err.Error(), "出站代理启动失败") {
		t.Fatalf("load CIDR failure should fail closed, err=%v", err)
	}
	if len(base.calls) != 0 {
		t.Fatalf("base runner invoked on proxy failure: %#v", base.calls)
	}
	if _, err := wrapper.Run(context.Background(), sandbox.Config{}); err == nil || !strings.Contains(err.Error(), "任务 ID") {
		t.Fatalf("missing taskID should fail closed, err=%v", err)
	}
	if len(base.calls) != 0 {
		t.Fatalf("base runner invoked without taskID: %#v", base.calls)
	}

	invalidPolicyPM, _, _ := newTestTaskProxyManager(t, t.TempDir(), []string{"not-a-cidr"}, nil, time.Minute)
	wrapperPolicy := &sandboxProxyExecutor{base: base, proxies: invalidPolicyPM}
	if _, err := wrapperPolicy.Run(context.Background(), sandbox.Config{TaskID: 42}); err == nil || !strings.Contains(err.Error(), "策略") {
		t.Fatalf("invalid CIDR should fail closed, err=%v", err)
	}

	badDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(badDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badDirPM, _, _ := newTestTaskProxyManager(t, badDir, []string{"10.0.0.0/8"}, nil, time.Minute)
	if _, _, err := badDirPM.Acquire(42); err == nil {
		t.Fatal("audit directory failure should fail closed")
	}

	badListenPM, _, _ := newTestTaskProxyManager(t, t.TempDir(), []string{"10.0.0.0/8"}, nil, time.Minute)
	badListenPM.listenAddr = "bad listen address"
	if _, _, err := badListenPM.Acquire(42); err == nil {
		t.Fatal("listen failure should fail closed")
	}

	goodPM, _, _ := newTestTaskProxyManager(t, t.TempDir(), []string{"10.0.0.0/8"}, nil, time.Minute)
	goodBase := &fakeServerSandboxRunner{output: "ok"}
	goodWrapper := &sandboxProxyExecutor{base: goodBase, proxies: goodPM}
	cfg := sandbox.Config{TaskID: 42}
	out, err := goodWrapper.Run(context.Background(), cfg)
	if err != nil || out != "ok" {
		t.Fatalf("wrapper run out=%q err=%v", out, err)
	}
	if len(goodBase.calls) != 1 {
		t.Fatalf("base calls = %d, want 1", len(goodBase.calls))
	}
	captured := goodBase.calls[0]
	if captured.TaskID != 42 {
		t.Fatalf("captured TaskID = %d, want 42", captured.TaskID)
	}
	parseTaskProxyURL(t, captured.ProxyURL)
	if cfg.ProxyURL != "" {
		t.Fatalf("wrapper mutated caller config: %q", cfg.ProxyURL)
	}
}

func TestSandboxTaskProxyAutoWiringConditionAndSharedRunner(t *testing.T) {
	baseSettings := func(mode, network, proxyURL string) config.SandboxSettings {
		return config.SandboxSettings{Mode: mode, Image: "debian:bookworm-slim", Network: network, ProxyURL: proxyURL}
	}
	for _, tc := range []struct {
		name     string
		settings config.SandboxSettings
		want     bool
	}{
		{"off", baseSettings("off", "none", ""), false},
		{"docker none", baseSettings("docker", "none", ""), false},
		{"docker explicit proxy", baseSettings("docker", "bridge", "http://127.0.0.1:8080"), false},
		{"docker bridge auto", baseSettings("docker", "bridge", ""), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sandboxNeedsTaskProxy(tc.settings); got != tc.want {
				t.Fatalf("sandboxNeedsTaskProxy = %v, want %v", got, tc.want)
			}
			m := &Manager{dir: t.TempDir()}
			fake := &fakeServerSandboxRunner{output: "ok"}
			runner, pm := applySandboxTaskProxy(m, tc.settings, fake)
			if tc.want {
				if _, ok := runner.(*sandboxProxyExecutor); !ok || pm == nil {
					t.Fatalf("auto proxy runner not installed: runner=%T pm=%v", runner, pm)
				}
				t.Cleanup(pm.Close)
				return
			}
			if _, ok := runner.(*sandboxProxyExecutor); ok || pm != nil || runner != sandbox.Executor(fake) {
				t.Fatalf("unexpected proxy wrapper for settings %+v", tc.settings)
			}
		})
	}

	taskDir, m, _, runDir := testTaskWorkspace(t)
	settings := testSandboxSettings()
	settings.Network = "bridge"
	settings.ProxyURL = ""
	pm := newSandboxTaskProxyManager(m)
	pm.idleTimeout = time.Minute
	pm.listenAddr = "127.0.0.1:0"
	dialer := &sandboxTestDialer{err: errors.New("测试阻断真实拨号")}
	pm.dialer = dialer
	pm.loadCIDRs = func(taskID int64) ([]string, error) {
		if taskID != 42 {
			t.Fatalf("unexpected taskID %d", taskID)
		}
		return []string{"10.0.0.0/8"}, nil
	}
	t.Cleanup(pm.Close)
	base := &fakeServerSandboxRunner{output: "hello from sandbox\n"}
	rt := &sandboxRuntime{
		settings: settings,
		base:     sandboxBaseFromSettings(settings),
		runner:   &sandboxProxyExecutor{base: base, proxies: pm},
		proxies:  pm,
	}
	bindSandboxRuntime(m, rt)
	t.Cleanup(func() { bindSandboxRuntime(m, nil) })
	tool := sandboxBash(actool.NewBash(), rt, m)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})
	res := callSandboxBash(t, tool, ctx, &actool.ToolContext{WorkingDir: runDir}, map[string]any{"command": "echo hi"})
	if res.IsError {
		t.Fatalf("sandbox Bash with auto proxy failed: %s", res.Flatten())
	}
	if len(base.calls) != 1 {
		t.Fatalf("base runner calls = %d, want 1", len(base.calls))
	}
	bashCfg := base.calls[0]
	if bashCfg.TaskID != 42 || bashCfg.WorkspaceDir != taskDir {
		t.Fatalf("Bash sandbox config = %+v", bashCfg)
	}
	parseTaskProxyURL(t, bashCfg.ProxyURL)
	args, err := sandbox.BuildDockerArgs(bashCfg)
	if err != nil {
		t.Fatalf("captured Bash sandbox config invalid: %v", err)
	}
	if !strings.Contains(strings.Join(args, " "), "--add-host=host.docker.internal:host-gateway") {
		t.Fatalf("docker args missing host gateway for task proxy: %v", args)
	}

	opts := sandboxOptionsForManager(m)
	if opts == nil || opts.Err != nil || opts.Runner == nil {
		t.Fatalf("sandbox options unavailable: %+v", opts)
	}
	if _, ok := opts.Runner.(*sandboxProxyExecutor); !ok {
		t.Fatalf("python_exec runner is not the shared proxy wrapper: %T", opts.Runner)
	}
	pyCfg := opts.Base
	pyCfg.TaskID = 42
	pyCfg.WorkspaceDir = taskDir
	pyCfg.Command = []string{"python3", "-c", "print(1)"}
	if _, err := opts.Runner.Run(ctx, pyCfg); err != nil {
		t.Fatalf("python_exec wrapper run failed: %v", err)
	}
	if len(base.calls) != 2 {
		t.Fatalf("base runner calls = %d, want 2", len(base.calls))
	}
	if base.calls[1].ProxyURL != bashCfg.ProxyURL || base.calls[1].TaskID != 42 {
		t.Fatalf("python_exec did not reuse Bash task proxy: bash=%+v python=%+v", bashCfg, base.calls[1])
	}
	if addrs := dialer.Addresses(); len(addrs) != 0 {
		t.Fatalf("wiring test should not dial upstream: %v", addrs)
	}
}
