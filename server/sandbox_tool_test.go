package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/internal/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeServerSandboxRunner struct {
	calls  []sandbox.Config
	output string
	err    error
	fn     func(context.Context, sandbox.Config) (string, error)
}

func (f *fakeServerSandboxRunner) Run(ctx context.Context, cfg sandbox.Config) (string, error) {
	f.calls = append(f.calls, cfg)
	if f.fn != nil {
		return f.fn(ctx, cfg)
	}
	return f.output, f.err
}

func testSandboxSettings() config.SandboxSettings {
	return config.SandboxSettings{
		Mode: "docker", Image: "debian:bookworm-slim", Network: "bridge",
		ProxyURL: "http://127.0.0.1:18080", MemoryMB: 512, PidsLimit: 128,
		CPUs: 1.5, TmpfsMB: 32, Timeout: 45 * time.Second,
	}
}

func testTaskWorkspace(t *testing.T) (string, *Manager, string, string) {
	t.Helper()
	dataDir := t.TempDir()
	m := &Manager{dir: dataDir}
	taskDir := filepath.Join(dataDir, "tasks", "42")
	runDir := filepath.Join(taskDir, "i7")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return taskDir, m, taskDir, runDir
}

func callSandboxBash(t *testing.T, tool actool.CoreTool, ctx context.Context, tc *actool.ToolContext, payload any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(ctx, raw, tc)
	if err != nil {
		t.Fatalf("Bash transport error: %v", err)
	}
	return res
}

func TestSandboxBashRunsInTaskContainer(t *testing.T) {
	taskDir, m, _, runDir := testTaskWorkspace(t)
	settings := testSandboxSettings()
	fake := &fakeServerSandboxRunner{output: "hello from sandbox\n"}
	rt := &sandboxRuntime{settings: settings, base: sandboxBaseFromSettings(settings), runner: fake}
	orig := actool.NewBash()
	tool := sandboxBash(orig, rt, m)
	if tool == orig {
		t.Fatal("sandbox mode did not replace Bash")
	}
	if tool.Name() != "Bash" || !strings.Contains(tool.Description(), "Docker 容器") || !strings.Contains(tool.Description(), "后台") {
		t.Fatalf("sandbox Bash description/name mismatch: name=%q desc=%q", tool.Name(), tool.Description())
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})
	command := "echo one\necho two"
	res := callSandboxBash(t, tool, ctx, &actool.ToolContext{WorkingDir: runDir}, map[string]any{
		"command":    command,
		"timeout_ms": 5000,
	})
	if res.IsError || !strings.Contains(res.Flatten(), "hello from sandbox") {
		t.Fatalf("sandbox Bash result: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(fake.calls) != 1 {
		t.Fatalf("runner calls = %d, want 1", len(fake.calls))
	}
	cfg := fake.calls[0]
	if cfg.WorkspaceDir != taskDir || cfg.ContainerWorkDir != sandbox.DefaultContainerWorkDir || cfg.WorkSubdir != "i7" {
		t.Fatalf("workspace config = %q / %q / %q", cfg.WorkspaceDir, cfg.ContainerWorkDir, cfg.WorkSubdir)
	}
	if cfg.TaskID != 42 {
		t.Fatalf("TaskID = %d, want 42", cfg.TaskID)
	}
	if cfg.Image != settings.Image || cfg.Network != settings.Network || cfg.ProxyURL != settings.ProxyURL ||
		cfg.MemoryBytes != 512<<20 || cfg.PidsLimit != 128 || cfg.CPUs != 1.5 || cfg.TmpfsSizeBytes != 32<<20 {
		t.Fatalf("sandbox template not applied: %+v", cfg)
	}
	if cfg.Timeout != 5*time.Second {
		t.Fatalf("timeout = %s, want 5s", cfg.Timeout)
	}
	if len(cfg.Command) != 3 || cfg.Command[0] != "/bin/sh" || cfg.Command[1] != "-c" || cfg.Command[2] != command {
		t.Fatalf("shell command = %#v", cfg.Command)
	}
	args, err := sandbox.BuildDockerArgs(cfg)
	if err != nil {
		t.Fatalf("captured sandbox config invalid: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, required := range []string{
		"--mount type=bind,source=" + taskDir + ",target=/workspace",
		"--workdir /workspace/i7",
		"--network bridge",
		"HTTP_PROXY=http://127.0.0.1:18080",
		"--cap-drop=ALL",
		"--read-only",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("docker args missing %q: %s", required, joined)
		}
	}
	if strings.Count(joined, "--mount") != 1 {
		t.Errorf("expected exactly one bind mount: %s", joined)
	}
	for _, forbidden := range []string{"--privileged", "docker.sock", "--network host", "--network=host"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("docker args contain forbidden %q: %s", forbidden, joined)
		}
	}
}

func TestSandboxBashRejectsBackgroundAndOutsideWorkingDir(t *testing.T) {
	taskDir, m, _, runDir := testTaskWorkspace(t)
	settings := testSandboxSettings()
	fake := &fakeServerSandboxRunner{output: "ok"}
	rt := &sandboxRuntime{settings: settings, base: sandboxBaseFromSettings(settings), runner: fake}
	tool := sandboxBash(actool.NewBash(), rt, m)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})

	for _, payload := range []map[string]any{
		{"command": "echo hi", "run_in_background": true},
		{"command": "echo hi", "background_scope": "intent"},
	} {
		res := callSandboxBash(t, tool, ctx, &actool.ToolContext{WorkingDir: runDir}, payload)
		if !res.IsError || !strings.Contains(res.Flatten(), "后台") {
			t.Fatalf("background payload not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
		}
	}
	res := callSandboxBash(t, tool, ctx, &actool.ToolContext{WorkingDir: filepath.Dir(taskDir)}, map[string]any{"command": "echo hi"})
	if !res.IsError || !strings.Contains(res.Flatten(), "任务目录") {
		t.Fatalf("outside working dir not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(fake.calls) != 0 {
		t.Fatalf("runner called %d times for rejected input", len(fake.calls))
	}

	outside := t.TempDir()
	link := filepath.Join(taskDir, "escape")
	if err := os.Symlink(outside, link); err == nil {
		res = callSandboxBash(t, tool, ctx, &actool.ToolContext{WorkingDir: link}, map[string]any{"command": "echo hi"})
		if !res.IsError || !strings.Contains(res.Flatten(), "符号链接") {
			t.Fatalf("symlink escape not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
		}
		if len(fake.calls) != 0 {
			t.Fatalf("runner called on symlink escape: %#v", fake.calls)
		}
	}
}

func TestSandboxBashTimeoutErrorAndMissingDockerNoFallback(t *testing.T) {
	taskDir, m, _, runDir := testTaskWorkspace(t)
	settings := testSandboxSettings()
	settings.Timeout = 30 * time.Second
	timeoutErr := fmt.Errorf("%w（30s），已请求清理容器", sandbox.ErrTimeout)
	fake := &fakeServerSandboxRunner{output: "partial\n", err: timeoutErr}
	rt := &sandboxRuntime{settings: settings, base: sandboxBaseFromSettings(settings), runner: fake}
	tool := sandboxBash(actool.NewBash(), rt, m)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})

	res := callSandboxBash(t, tool, ctx, &actool.ToolContext{WorkingDir: runDir}, map[string]any{
		"command":    "sleep 30",
		"timeout_ms": 60000,
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "sandbox") || !strings.Contains(res.Flatten(), "partial") {
		t.Fatalf("timeout result = isErr:%v text=%s", res.IsError, res.Flatten())
	}
	if len(fake.calls) != 1 || fake.calls[0].Timeout != 30*time.Second {
		t.Fatalf("timeout was not capped by config: %#v", fake.calls)
	}

	fake.calls = nil
	res = callSandboxBash(t, tool, ctx, &actool.ToolContext{WorkingDir: runDir}, map[string]any{
		"command":    "echo hi",
		"timeout_ms": 500,
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "1000") || len(fake.calls) != 0 {
		t.Fatalf("too-small timeout result = %v calls=%d", res.Flatten(), len(fake.calls))
	}

	missing := &sandbox.Runner{LookPath: func(string) (string, error) { return "", errors.New("not found") }}
	rtMissing := &sandboxRuntime{settings: settings, base: sandboxBaseFromSettings(settings), runner: missing}
	toolMissing := sandboxBash(actool.NewBash(), rtMissing, m)
	res = callSandboxBash(t, toolMissing, ctx, &actool.ToolContext{WorkingDir: taskDir}, map[string]any{
		"command": "echo fallback > host-fallback-marker.txt",
	})
	if !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "docker") {
		t.Fatalf("missing Docker did not fail explicitly: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(taskDir, "host-fallback-marker.txt")); !os.IsNotExist(err) {
		t.Fatalf("host fallback ran despite sandbox mode: stat err=%v", err)
	}

	badRT := &sandboxRuntime{err: errors.New("bad sandbox config")}
	badTool := sandboxBash(actool.NewBash(), badRT, m)
	res = callSandboxBash(t, badTool, ctx, &actool.ToolContext{WorkingDir: taskDir}, map[string]any{"command": "echo hi"})
	if !res.IsError || !strings.Contains(res.Flatten(), "配置非法") {
		t.Fatalf("invalid sandbox config not reported: isErr=%v text=%s", res.IsError, res.Flatten())
	}
}

func TestSandboxBashOffKeepsOriginalTool(t *testing.T) {
	orig := actool.NewBash()
	m := &Manager{dir: t.TempDir()}
	if got := sandboxBash(orig, nil, m); got != orig {
		t.Fatal("nil sandbox runtime should leave Bash unchanged")
	}
	offRT := &sandboxRuntime{settings: config.SandboxSettings{Mode: "off"}}
	if got := sandboxBash(orig, offRT, m); got != orig {
		t.Fatal("off sandbox runtime should leave Bash unchanged")
	}
}

func TestSandboxOptionsInjectedIntoTaskRuntime(t *testing.T) {
	m := &Manager{dir: t.TempDir()}
	t.Cleanup(func() { bindSandboxRuntime(m, nil) })
	settings := testSandboxSettings()
	fake := &fakeServerSandboxRunner{}
	rt := &sandboxRuntime{settings: settings, base: sandboxBaseFromSettings(settings), runner: fake}
	bindSandboxRuntime(m, rt)
	opts := sandboxOptionsForManager(m)
	if opts == nil || opts.Err != nil || opts.Base.Image != settings.Image || opts.Base.Network != settings.Network ||
		opts.Base.ProxyURL != settings.ProxyURL || opts.PythonInterpreter != "python3" || opts.Runner != fake {
		t.Fatalf("sandbox options = %+v", opts)
	}
	bindSandboxRuntime(m, &sandboxRuntime{err: errors.New("bad config")})
	opts = sandboxOptionsForManager(m)
	if opts == nil || opts.Err == nil {
		t.Fatalf("config error was not carried: %+v", opts)
	}
	bindSandboxRuntime(m, nil)
	if opts = sandboxOptionsForManager(m); opts != nil {
		t.Fatalf("off manager should yield nil sandbox options: %+v", opts)
	}
}
