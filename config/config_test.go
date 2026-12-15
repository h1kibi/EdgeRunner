package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

// Pivot and credential policy default when omitted and honor explicit values.
func TestRuntimePolicyDefaults(t *testing.T) {
	var zero Config
	if got := zero.PivotIdleTimeout(); got.Minutes() != 30 {
		t.Fatalf("default pivot idle = %v, want 30m", got)
	}
	pol := zero.CredentialPolicy()
	if pol.LockoutThreshold != 2 || pol.Cooldown.Minutes() != 30 || pol.MaxAttemptsPerTarget != 5 {
		t.Fatalf("default credential policy = %+v", pol)
	}

	c := Config{
		Pivot:       Pivot{IdleTimeoutSeconds: 120},
		Credentials: Credentials{LockoutThreshold: 4, CooldownSeconds: 60, MaxAttemptsPerTarget: 9},
	}
	if got := c.PivotIdleTimeout(); got != 2*time.Minute {
		t.Fatalf("configured pivot idle = %v", got)
	}
	pol = c.CredentialPolicy()
	if pol.LockoutThreshold != 4 || pol.Cooldown != time.Minute || pol.MaxAttemptsPerTarget != 9 {
		t.Fatalf("configured credential policy = %+v", pol)
	}
}

// The OAST listener resolves env over file, and ARTEX_OAST_DISABLED wins over both.
func TestOASTListenPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"oast":{"addr":"10.1.1.1:9000","public_url":"http://cb.internal:9000"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfg)
	t.Setenv("ARTEX_OAST_ADDR", "")
	t.Setenv("ARTEX_OAST_PUBLIC_URL", "")
	t.Setenv("ARTEX_OAST_DISABLED", "")

	addr, public, enabled := OASTListen()
	if addr != "10.1.1.1:9000" || public != "http://cb.internal:9000" || !enabled {
		t.Fatalf("file config: addr=%q public=%q enabled=%v", addr, public, enabled)
	}
	t.Setenv("ARTEX_OAST_ADDR", "0.0.0.0:8081")
	t.Setenv("ARTEX_OAST_PUBLIC_URL", "http://10.9.9.9:8081")
	addr, public, _ = OASTListen()
	if addr != "0.0.0.0:8081" || public != "http://10.9.9.9:8081" {
		t.Fatalf("env should win: addr=%q public=%q", addr, public)
	}
	t.Setenv("ARTEX_OAST_DISABLED", "1")
	if _, _, enabled = OASTListen(); enabled {
		t.Fatal("ARTEX_OAST_DISABLED=1 did not disable the listener")
	}
}

func TestCyberMapSettingsPrecedenceAndDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"cybermap":{"base_url":"http://cybermap.file:8000","token":"file-token","timeout_seconds":35}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfg)
	t.Setenv("CYBERMAP_BASE_URL", "")
	t.Setenv("CYBERMAP_SERVICE_TOKEN", "")
	t.Setenv("CYBERMAP_TIMEOUT_SECONDS", "")

	got := Load().CyberMapSettings()
	if got.BaseURL != "http://cybermap.file:8000" || got.Token != "file-token" || got.Timeout != 35*time.Second {
		t.Fatalf("file settings = %+v", got)
	}

	t.Setenv("CYBERMAP_BASE_URL", "http://cybermap.env:9000")
	t.Setenv("CYBERMAP_SERVICE_TOKEN", "env-token")
	t.Setenv("CYBERMAP_TIMEOUT_SECONDS", "12")
	got = Load().CyberMapSettings()
	if got.BaseURL != "http://cybermap.env:9000" || got.Token != "env-token" || got.Timeout != 12*time.Second {
		t.Fatalf("env settings = %+v", got)
	}

	// Missing cybermap block (the existing config.json shape) stays unconfigured
	// and falls back to the safe default timeout.
	if err := os.WriteFile(cfg, []byte(`{"database":{"host":"127.0.0.1"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CYBERMAP_BASE_URL", "")
	t.Setenv("CYBERMAP_SERVICE_TOKEN", "")
	t.Setenv("CYBERMAP_TIMEOUT_SECONDS", "not-a-number")
	got = Load().CyberMapSettings()
	if got.BaseURL != "" || got.Token != "" || got.Timeout != 20*time.Second {
		t.Fatalf("default settings = %+v", got)
	}
}

func TestPlannerOverviewBudgetPrecedenceAndClamp(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"planner":{"overview_budget_bytes":20000}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfg)
	t.Setenv("ARTEX_PLANNER_OVERVIEW_BYTES", "")
	if got := PlannerOverviewBudget(); got != 20000 {
		t.Fatalf("config budget = %d", got)
	}
	t.Setenv("ARTEX_PLANNER_OVERVIEW_BYTES", "30000")
	if got := PlannerOverviewBudget(); got != 30000 {
		t.Fatalf("env budget = %d", got)
	}
	t.Setenv("ARTEX_PLANNER_OVERVIEW_BYTES", "1")
	if got := PlannerOverviewBudget(); got != 2048 {
		t.Fatalf("low clamp = %d", got)
	}
	t.Setenv("ARTEX_PLANNER_OVERVIEW_BYTES", "9999999")
	if got := PlannerOverviewBudget(); got != 131072 {
		t.Fatalf("high clamp = %d", got)
	}
}

func clearSandboxEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"ARTEX_SANDBOX_MODE", "ARTEX_SANDBOX_IMAGE", "ARTEX_SANDBOX_NETWORK",
		"ARTEX_SANDBOX_PROXY_URL", "ARTEX_SANDBOX_MEMORY_MB", "ARTEX_SANDBOX_PIDS_LIMIT",
		"ARTEX_SANDBOX_CPUS", "ARTEX_SANDBOX_TMPFS_MB", "ARTEX_SANDBOX_TIMEOUT_SECONDS",
	} {
		t.Setenv(key, "")
	}
}

func TestSandboxSettingsDefaultsAndValidation(t *testing.T) {
	clearSandboxEnv(t)

	var zero Config
	got, err := zero.SandboxSettings()
	if err != nil {
		t.Fatalf("default sandbox settings error: %v", err)
	}
	if got.Mode != "off" || got.Enabled() || got.Network != "none" ||
		got.MemoryMB != 1024 || got.PidsLimit != 256 || got.CPUs != 2 ||
		got.TmpfsMB != 64 || got.Timeout != 120*time.Second {
		t.Fatalf("default sandbox settings = %+v", got)
	}

	docker := Config{Sandbox: Sandbox{Mode: "docker", Image: "debian:bookworm-slim"}}
	got, err = docker.SandboxSettings()
	if err != nil || !got.Enabled() || got.Image != "debian:bookworm-slim" {
		t.Fatalf("docker settings = %+v err=%v", got, err)
	}

	badCases := []struct {
		name string
		cfg  Sandbox
	}{
		{"unknown mode", Sandbox{Mode: "podman", Image: "img"}},
		{"docker missing image", Sandbox{Mode: "docker"}},
		{"bad proxy scheme", Sandbox{Mode: "docker", Image: "img", Network: "bridge", ProxyURL: "ftp://127.0.0.1:21"}},
		{"proxy credentials", Sandbox{Mode: "docker", Image: "img", Network: "bridge", ProxyURL: "http://user:pass@127.0.0.1:8080"}},
		{"proxy with none network", Sandbox{Mode: "docker", Image: "img", Network: "none", ProxyURL: "http://127.0.0.1:8080"}},
		{"host network", Sandbox{Mode: "docker", Image: "img", Network: "host"}},
		{"memory too small", Sandbox{Mode: "docker", Image: "img", MemoryMB: 15}},
		{"memory too large", Sandbox{Mode: "docker", Image: "img", MemoryMB: 65537}},
		{"pids too small", Sandbox{Mode: "docker", Image: "img", PidsLimit: 7}},
		{"pids too large", Sandbox{Mode: "docker", Image: "img", PidsLimit: 8193}},
		{"cpus too small", Sandbox{Mode: "docker", Image: "img", CPUs: 0.01}},
		{"cpus too large", Sandbox{Mode: "docker", Image: "img", CPUs: 65}},
		{"tmpfs too large", Sandbox{Mode: "docker", Image: "img", TmpfsMB: 4097}},
		{"timeout too large", Sandbox{Mode: "docker", Image: "img", TimeoutSeconds: 7201}},
		{"negative memory", Sandbox{Mode: "docker", Image: "img", MemoryMB: -1}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := (Config{Sandbox: tc.cfg}).SandboxSettings(); err == nil {
				t.Fatalf("invalid sandbox config accepted: %+v", tc.cfg)
			}
		})
	}

	proxyCfg := Config{Sandbox: Sandbox{
		Mode: "docker", Image: "img", Network: "bridge",
		ProxyURL: "socks5h://127.0.0.1:1080",
		MemoryMB: 2048, PidsLimit: 512, CPUs: 4, TmpfsMB: 128, TimeoutSeconds: 90,
	}}
	got, err = proxyCfg.SandboxSettings()
	if err != nil || got.ProxyURL != "socks5h://127.0.0.1:1080" || got.Timeout != 90*time.Second {
		t.Fatalf("valid proxy settings = %+v err=%v", got, err)
	}
}

func TestSandboxSettingsEnvOverrides(t *testing.T) {
	clearSandboxEnv(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"sandbox":{"mode":"off","image":"file:tag","network":"none","memory_mb":256,"pids_limit":128,"cpus":1,"tmpfs_mb":32,"timeout_seconds":60}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)

	got, err := Load().SandboxSettings()
	if err != nil || got.Enabled() || got.Image != "file:tag" || got.MemoryMB != 256 || got.Timeout != 60*time.Second {
		t.Fatalf("file sandbox settings = %+v err=%v", got, err)
	}

	t.Setenv("ARTEX_SANDBOX_MODE", "docker")
	t.Setenv("ARTEX_SANDBOX_IMAGE", "env:image")
	t.Setenv("ARTEX_SANDBOX_NETWORK", "bridge")
	t.Setenv("ARTEX_SANDBOX_PROXY_URL", "http://127.0.0.1:3128")
	t.Setenv("ARTEX_SANDBOX_MEMORY_MB", "2048")
	t.Setenv("ARTEX_SANDBOX_PIDS_LIMIT", "512")
	t.Setenv("ARTEX_SANDBOX_CPUS", "4.5")
	t.Setenv("ARTEX_SANDBOX_TMPFS_MB", "128")
	t.Setenv("ARTEX_SANDBOX_TIMEOUT_SECONDS", "90")
	got, err = Load().SandboxSettings()
	if err != nil {
		t.Fatalf("env sandbox settings error: %v", err)
	}
	if !got.Enabled() || got.Image != "env:image" || got.Network != "bridge" ||
		got.ProxyURL != "http://127.0.0.1:3128" || got.MemoryMB != 2048 || got.PidsLimit != 512 ||
		got.CPUs != 4.5 || got.TmpfsMB != 128 || got.Timeout != 90*time.Second {
		t.Fatalf("env sandbox settings = %+v", got)
	}

	t.Setenv("ARTEX_SANDBOX_MEMORY_MB", "not-a-number")
	if _, err := Load().SandboxSettings(); err == nil {
		t.Fatal("invalid numeric env should error")
	}
	t.Setenv("ARTEX_SANDBOX_MEMORY_MB", "2048")
	t.Setenv("ARTEX_SANDBOX_MODE", "unknown")
	if _, err := Load().SandboxSettings(); err == nil {
		t.Fatal("invalid mode env should error")
	}
}

func TestConfigExampleSandboxSectionParses(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("config.example.json is not valid JSON: %v", err)
	}
	if cfg.Sandbox.Mode != "off" || cfg.Sandbox.Network != "none" || cfg.Sandbox.MemoryMB != 1024 {
		t.Fatalf("example sandbox = %+v", cfg.Sandbox)
	}
}
