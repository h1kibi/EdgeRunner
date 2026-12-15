package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func validConfig(t *testing.T) Config {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Image = "debian:bookworm-slim"
	cfg.WorkspaceDir = dir
	cfg.Command = []string{"sh", "-c", "echo ok"}
	return cfg
}

func TestBuildDockerArgsEnforcesBoundary(t *testing.T) {
	cfg := validConfig(t)
	cfg.ProxyURL = "http://127.0.0.1:18080"
	args, err := BuildDockerArgs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, required := range []string{
		"run", "--rm", "--read-only", "--cap-drop=ALL",
		"--security-opt=no-new-privileges", "--user 1000:1000",
		"--pids-limit 256", "--memory 1024m", "--cpus 2",
		"--tmpfs /tmp:rw,noexec,nosuid,size=64m", "--network none",
		"--workdir /workspace", "--mount type=bind,source=" + cfg.WorkspaceDir + ",target=/workspace",
		"HTTP_PROXY=http://127.0.0.1:18080", "NO_PROXY=localhost,127.0.0.1,::1",
		"debian:bookworm-slim", "sh -c echo ok",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("docker args missing %q: %s", required, joined)
		}
	}
	if strings.Contains(joined, "--add-host") {
		t.Errorf("non host.docker.internal proxy should not add host gateway: %s", joined)
	}
	for _, forbidden := range []string{"--privileged", "--cap-add", "--network=host", "docker.sock", "--pid=host", "--ipc=host", "--uts=host"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("docker args contain forbidden %q: %s", forbidden, joined)
		}
	}
}

func TestValidateConfigRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"root user", func(c *Config) { c.User = "0:0" }},
		{"root name", func(c *Config) { c.User = "root" }},
		{"privileged network value", func(c *Config) { c.Network = "host " }},
		{"bad proxy scheme", func(c *Config) { c.ProxyURL = "ftp://127.0.0.1:21" }},
		{"proxy newline", func(c *Config) { c.ProxyURL = "http://127.0.0.1:8080\nX=1" }},
		{"proxy too long", func(c *Config) { c.ProxyURL = "http://user:secretm@127.0.0.1:8080/" + strings.Repeat("a", 2100) }},
		{"proxy missing host", func(c *Config) { c.ProxyURL = "http://user:pass@" }},
		{"bad image", func(c *Config) { c.Image = "bad image" }},
		{"no command", func(c *Config) { c.Command = nil }},
		{"container root workdir", func(c *Config) { c.ContainerWorkDir = "/" }},
		{"memory too small", func(c *Config) { c.MemoryBytes = 1 }},
		{"pids too small", func(c *Config) { c.PidsLimit = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig(t)
			tc.edit(&cfg)
			if err := ValidateConfig(cfg); err == nil {
				t.Fatalf("unsafe config accepted: %+v", cfg)
			}
		})
	}
	// Symlink workspace must be refused.
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err == nil {
		cfg := validConfig(t)
		cfg.WorkspaceDir = link
		if err := ValidateConfig(cfg); err == nil {
			t.Fatal("symlink workspace accepted")
		}
	}
}

func TestBuildDockerArgsProxyCredentialsHostGatewayAndTaskID(t *testing.T) {
	cfg := validConfig(t)
	cfg.TaskID = 987654321
	cfg.ProxyURL = "http://hostuser:hostpass@host.docker.internal:18080"
	args, err := BuildDockerArgs(cfg)
	if err != nil {
		t.Fatalf("proxy with credentials rejected: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, required := range []string{
		"--add-host=host.docker.internal:host-gateway",
		"HTTP_PROXY=http://hostuser:hostpass@host.docker.internal:18080",
		"HTTPS_PROXY=http://hostuser:hostpass@host.docker.internal:18080",
		"ALL_PROXY=http://hostuser:hostpass@host.docker.internal:18080",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("docker args missing %q: %s", required, joined)
		}
	}
	if strings.Contains(joined, "987654321") {
		t.Errorf("TaskID leaked into docker args: %s", joined)
	}

	for _, proxyURL := range []string{
		"https://u:p@host.docker.internal:8443",
		"socks5://u:p@127.0.0.1:1080",
		"socks5h://u:p@example.com:1080",
	} {
		cfg := validConfig(t)
		cfg.ProxyURL = proxyURL
		if err := ValidateConfig(cfg); err != nil {
			t.Fatalf("valid proxy URL %q rejected: %v", proxyURL, err)
		}
	}
	nonHost := validConfig(t)
	nonHost.ProxyURL = "http://u:p@example.com:8080"
	nonHostArgs, err := BuildDockerArgs(nonHost)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(nonHostArgs, " "), "--add-host") {
		t.Errorf("non host.docker.internal proxy got host gateway: %v", nonHostArgs)
	}

	longCfg := validConfig(t)
	longCfg.ProxyURL = "http://user:secretmarker@127.0.0.1:8080/" + strings.Repeat("a", 2100)
	if err := ValidateConfig(longCfg); err == nil {
		t.Fatal("overlong proxy URL accepted")
	} else if strings.Contains(err.Error(), "secretmarker") || strings.Contains(err.Error(), longCfg.ProxyURL) {
		t.Fatalf("proxy validation error leaked URL or secret: %v", err)
	}
	badChar := validConfig(t)
	badChar.ProxyURL = "http://user:secretmarker@127.0.0.1:8080/\nX=1"
	if err := ValidateConfig(badChar); err == nil {
		t.Fatal("proxy URL with control character accepted")
	} else if strings.Contains(err.Error(), "secretmarker") {
		t.Fatalf("proxy validation error leaked secret: %v", err)
	}
}

func TestBuildDockerArgsWorkSubdirEnvStdinAndMultilineCommand(t *testing.T) {
	cfg := validConfig(t)
	cfg.WorkSubdir = "i7"
	cfg.Env = map[string]string{"PYTHONUTF8": "1", "FOO": "bar"}
	cfg.Stdin = "input-data\n"
	cfg.Command = []string{"/bin/sh", "-c", "echo one\necho two"}
	args, err := BuildDockerArgs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, required := range []string{
		"run --rm -i", "--workdir /workspace/i7",
		"--mount type=bind,source=" + cfg.WorkspaceDir + ",target=/workspace",
		"PYTHONUTF8=1", "FOO=bar",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("docker args missing %q: %s", required, joined)
		}
	}

	badSub := validConfig(t)
	badSub.WorkSubdir = "../escape"
	if err := ValidateConfig(badSub); err == nil {
		t.Fatal("work_subdir traversal accepted")
	}
	badEnv := validConfig(t)
	badEnv.Env = map[string]string{"BAD-KEY": "x"}
	if err := ValidateConfig(badEnv); err == nil {
		t.Fatal("invalid env key accepted")
	}
	badEnvValue := validConfig(t)
	badEnvValue.Env = map[string]string{"FOO": "line1\nline2"}
	if err := ValidateConfig(badEnvValue); err == nil {
		t.Fatal("env value with control char accepted")
	}
	hostNetwork := validConfig(t)
	hostNetwork.Network = "host"
	if err := ValidateConfig(hostNetwork); err == nil {
		t.Fatal("host network accepted")
	}
}

func TestRunnerUsesInjectedCommandsAndCleansUpTimeout(t *testing.T) {
	cfg := validConfig(t)
	cfg.Name = "edgerunner-test"
	cfg.Timeout = time.Second
	var mu sync.Mutex
	var calls [][]string
	runner := &Runner{
		DockerPath: "docker-fake",
		RunCommand: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			calls = append(calls, append([]string{name}, args...))
			mu.Unlock()
			if len(args) > 0 && args[0] == "run" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return []byte("removed"), nil
		},
	}
	out, err := runner.Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "超时") || !errors.Is(err, ErrTimeout) {
		t.Fatalf("timeout err=%v out=%q", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("calls=%v want run + rm", calls)
	}
	if calls[0][0] != "docker-fake" || calls[0][1] != "run" {
		t.Fatalf("first call=%v", calls[0])
	}
	if len(calls[1]) < 4 || calls[1][1] != "rm" || calls[1][2] != "-f" || calls[1][3] != "edgerunner-test" {
		t.Fatalf("cleanup call=%v", calls[1])
	}
}

func TestRunnerMissingDockerDoesNotFallback(t *testing.T) {
	cfg := validConfig(t)
	runner := &Runner{LookPath: func(string) (string, error) { return "", errors.New("not found") }}
	if err := runner.Available(); err == nil || !strings.Contains(err.Error(), "Docker") {
		t.Fatalf("available err=%v", err)
	}
	if _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "docker") {
		t.Fatalf("run err=%v", err)
	}
}

func TestRunnerForwardsStdinToInjectedCommand(t *testing.T) {
	cfg := validConfig(t)
	cfg.Stdin = "stdin-payload\n"
	cfg.Timeout = 5 * time.Second
	var gotStdin string
	runner := &Runner{
		DockerPath: "docker-fake",
		RunCommandInput: func(_ context.Context, stdin string, _ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "run" {
				gotStdin = stdin
				return []byte("ok"), nil
			}
			return []byte("removed"), nil
		},
	}
	out, err := runner.Run(context.Background(), cfg)
	if err != nil || out != "ok" {
		t.Fatalf("run out=%q err=%v", out, err)
	}
	if gotStdin != cfg.Stdin {
		t.Fatalf("stdin = %q, want %q", gotStdin, cfg.Stdin)
	}
}
