package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/sandbox"
)

type captureSandboxRunner struct {
	cfg    sandbox.Config
	calls  int
	onRun  func(sandbox.Config)
	output string
	err    error
}

func (r *captureSandboxRunner) Run(_ context.Context, cfg sandbox.Config) (string, error) {
	r.calls++
	r.cfg = cfg
	if r.onRun != nil {
		r.onRun(cfg)
	}
	return r.output, r.err
}

func sandboxBaseConfig() sandbox.Config {
	base := sandbox.DefaultConfig()
	base.Image = "debian:bookworm-slim"
	base.Network = "none"
	base.MemoryBytes = 512 << 20
	base.PidsLimit = 128
	base.CPUs = 1.5
	base.TmpfsSizeBytes = 32 << 20
	base.Timeout = 5 * time.Second
	return base
}

func TestPythonExecSandboxCodeArgsStdinAndEnv(t *testing.T) {
	root := t.TempDir()
	runner := &captureSandboxRunner{output: "hello from container\n"}
	runner.onRun = func(cfg sandbox.Config) {
		rel := strings.TrimPrefix(cfg.Command[1], "/workspace/")
		if rel == cfg.Command[1] || strings.HasPrefix(rel, "../") {
			t.Fatalf("container script path escapes workspace: %q", cfg.Command[1])
		}
		hostScript := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Stat(hostScript); err != nil {
			t.Fatalf("temporary script missing during run: %v", err)
		}
	}
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)
	ts.SetSandboxRuntime(&SandboxOptions{Base: sandboxBaseConfig(), Runner: runner, PythonInterpreter: "python3"})

	res := callAgentTool(t, ts.pythonExec(), map[string]any{
		"code":       "print('hi')",
		"args":       []string{"a", "b"},
		"stdin":      "input-data\n",
		"timeout_ms": 2500,
		"env":        map[string]string{"FOO": "bar"},
	})
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("sandbox python_exec failed: %s", text)
	}
	if runner.calls != 1 {
		t.Fatalf("runner calls = %d, want 1", runner.calls)
	}
	cfg := runner.cfg
	if cfg.WorkspaceDir != root || cfg.ContainerWorkDir != sandbox.DefaultContainerWorkDir || cfg.WorkSubdir != "" {
		t.Fatalf("workspace config = %q / %q / %q", cfg.WorkspaceDir, cfg.ContainerWorkDir, cfg.WorkSubdir)
	}
	if cfg.Image != "debian:bookworm-slim" || cfg.MemoryBytes != 512<<20 || cfg.PidsLimit != 128 ||
		cfg.CPUs != 1.5 || cfg.TmpfsSizeBytes != 32<<20 || cfg.Timeout != 2500*time.Millisecond {
		t.Fatalf("sandbox template not applied: %+v", cfg)
	}
	if len(cfg.Command) != 4 || cfg.Command[0] != "python3" || !strings.HasPrefix(cfg.Command[1], "/workspace/shared/exec/py-") ||
		cfg.Command[2] != "a" || cfg.Command[3] != "b" {
		t.Fatalf("sandbox command = %#v", cfg.Command)
	}
	if cfg.Stdin != "input-data\n" {
		t.Fatalf("stdin = %q", cfg.Stdin)
	}
	if cfg.Env["PYTHONUTF8"] != "1" || cfg.Env["PYTHONIOENCODING"] != "utf-8" || cfg.Env["FOO"] != "bar" {
		t.Fatalf("sandbox env = %#v", cfg.Env)
	}
	if !strings.Contains(text, "sandbox: docker") || !strings.Contains(text, "hello from container") ||
		!strings.Contains(text, "/workspace/shared/exec/py-") {
		t.Fatalf("result = %s", text)
	}
	leftovers, _ := filepath.Glob(filepath.Join(root, "shared", "exec", "py-*.py"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary script left behind: %v", leftovers)
	}
}

func TestPythonExecSandboxFileCwdAndTimeoutCap(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "shared", "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "work", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "shared", "scripts", "probe.py"), []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &captureSandboxRunner{output: "ok\n"}
	base := sandboxBaseConfig()
	base.Timeout = 2 * time.Second
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)
	ts.SetSandboxRuntime(&SandboxOptions{Base: base, Runner: runner, PythonInterpreter: "python3"})

	res := callAgentTool(t, ts.pythonExec(), map[string]any{
		"file":       "scripts/probe.py",
		"cwd":        "work/sub",
		"args":       []string{"--flag"},
		"timeout_ms": 30000,
	})
	if res.IsError {
		t.Fatalf("sandbox file python_exec failed: %s", res.Flatten())
	}
	cfg := runner.cfg
	if cfg.WorkSubdir != "work/sub" {
		t.Fatalf("work subdir = %q, want work/sub", cfg.WorkSubdir)
	}
	if len(cfg.Command) != 3 || cfg.Command[1] != "/workspace/shared/scripts/probe.py" || cfg.Command[2] != "--flag" {
		t.Fatalf("command = %#v", cfg.Command)
	}
	if cfg.Timeout != 2*time.Second {
		t.Fatalf("timeout = %s, want config cap 2s", cfg.Timeout)
	}
}

func TestPythonExecSandboxRejectsPivotAndOutsideCwd(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Dir(root)
	runner := &captureSandboxRunner{output: "nope"}
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)
	ts.SetSandboxRuntime(&SandboxOptions{Base: sandboxBaseConfig(), Runner: runner, PythonInterpreter: "python3"})

	res := callAgentTool(t, ts.pythonExec(), map[string]any{
		"code":  "print(1)",
		"pivot": "jump1",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "pivot") {
		t.Fatalf("pivot was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	res = callAgentTool(t, ts.pythonExec(), map[string]any{
		"code": "print(1)",
		"cwd":  filepath.Join(parent, "outside"),
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "cwd") {
		t.Fatalf("outside cwd was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if runner.calls != 0 {
		t.Fatalf("runner was called %d times for rejected input", runner.calls)
	}
}

func TestPythonExecSandboxPropagatesTaskID(t *testing.T) {
	raw, err := json.Marshal(map[string]any{"code": "print(1)"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(t *testing.T, root string, ctx context.Context, runner *captureSandboxRunner) sandbox.Config {
		t.Helper()
		ts := NewToolSet(nil, "")
		ts.SetArtifactRoots(root)
		ts.SetSandboxRuntime(&SandboxOptions{Base: sandboxBaseConfig(), Runner: runner, PythonInterpreter: "python3"})
		res, callErr := ts.pythonExec().Call(ctx, raw, nil)
		if callErr != nil || res.IsError {
			t.Fatalf("sandbox python_exec failed: transport=%v text=%s", callErr, res.Flatten())
		}
		if runner.calls != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.calls)
		}
		return runner.cfg
	}

	runner := &captureSandboxRunner{output: "ok\n"}
	cfg := call(t, t.TempDir(), WithRunInfo(context.Background(), RunInfo{TaskID: 77}), runner)
	if cfg.TaskID != 77 {
		t.Fatalf("cfg.TaskID = %d, want 77", cfg.TaskID)
	}

	dataDir := t.TempDir()
	taskRoot := filepath.Join(dataDir, "tasks", "42")
	if err := os.MkdirAll(taskRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	runner2 := &captureSandboxRunner{output: "ok\n"}
	cfg = call(t, taskRoot, context.Background(), runner2)
	if cfg.TaskID != 42 {
		t.Fatalf("cfg.TaskID from task dir = %d, want 42", cfg.TaskID)
	}

	runner3 := &captureSandboxRunner{output: "ok\n"}
	cfg = call(t, t.TempDir(), context.Background(), runner3)
	if cfg.TaskID != 0 {
		t.Fatalf("cfg.TaskID without task context = %d, want 0", cfg.TaskID)
	}
}

func TestPythonExecSandboxTimeoutAndNoHostFallback(t *testing.T) {
	root := t.TempDir()
	var calls [][]string
	runner := &sandbox.Runner{
		DockerPath: "docker-fake",
		RunCommandInput: func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{name}, args...))
			if len(args) > 0 && args[0] == "run" {
				<-ctx.Done()
				return []byte("partial output\n"), ctx.Err()
			}
			return []byte("removed"), nil
		},
	}
	base := sandboxBaseConfig()
	base.Timeout = 5 * time.Second
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)
	ts.SetSandboxRuntime(&SandboxOptions{Base: base, Runner: runner, PythonInterpreter: "python3"})

	res := callAgentTool(t, ts.pythonExec(), map[string]any{
		"code":       "print('wait')",
		"timeout_ms": 1000,
	})
	text := res.Flatten()
	if !res.IsError || !strings.Contains(text, "timed_out") || !strings.Contains(text, "sandbox") ||
		!strings.Contains(text, "partial output") {
		t.Fatalf("timeout result = isErr:%v %s", res.IsError, text)
	}
	if len(calls) < 2 || len(calls[0]) < 2 || calls[0][1] != "run" || calls[1][1] != "rm" {
		t.Fatalf("runner calls = %#v, want run + rm cleanup", calls)
	}

	missing := &sandbox.Runner{LookPath: func(string) (string, error) { return "", errors.New("not found") }}
	root2 := t.TempDir()
	ts2 := NewToolSet(nil, "")
	ts2.SetArtifactRoots(root2)
	ts2.SetSandboxRuntime(&SandboxOptions{Base: sandboxBaseConfig(), Runner: missing, PythonInterpreter: "python3"})
	res = callAgentTool(t, ts2.pythonExec(), map[string]any{
		"code": "open('host_fallback_marker.txt', 'w').write('x')\n",
	})
	if !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "docker") {
		t.Fatalf("missing docker should error explicitly: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(root2, "host_fallback_marker.txt")); !os.IsNotExist(err) {
		t.Fatalf("host fallback executed despite sandbox mode: stat err=%v", err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(root2, "shared", "exec", "py-*.py"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary script left behind: %v", leftovers)
	}

	ts3 := NewToolSet(nil, "")
	ts3.SetArtifactRoots(root2)
	ts3.SetSandboxRuntime(&SandboxOptions{Err: errors.New("bad sandbox config")})
	res = callAgentTool(t, ts3.pythonExec(), map[string]any{"code": "print(1)"})
	if !res.IsError || !strings.Contains(res.Flatten(), "配置非法") {
		t.Fatalf("invalid sandbox config not reported: isErr=%v text=%s", res.IsError, res.Flatten())
	}
}
