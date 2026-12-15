// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database `json:"database"`
	SkillDir string   `json:"skill_dir"`
	// WSLDistro / WSLDisabled select the Windows WSL execution backend for the
	// agent runtime (see WSLDistro). WSL runs only when a distro name is set here
	// or through ARTEX_WSL_DISTRO; with neither set the host uses its local shell.
	// Both fields are ignored on non-Windows hosts, where the local shell is
	// already bash.
	WSLDistro   string `json:"wsl_distro"`
	WSLDisabled bool   `json:"wsl_disabled"`
	// OAST configures the built-in out-of-band callback service.
	OAST OAST `json:"oast"`
	// Traffic configures the recording/interception proxy's TLS policy.
	Traffic Traffic `json:"traffic"`
	// Pivot configures the task-scoped pivot session lifecycle.
	Pivot Pivot `json:"pivot"`
	// Credentials configures the controlled authentication matrix.
	Credentials Credentials `json:"credentials"`
	// Defenses configures target-protection pacing and preflight caching.
	Defenses Defenses `json:"defenses"`
	// CyberMap configures the external cyberspace mapping service.
	CyberMap CyberMap `json:"cybermap"`
	// Planner configures the planner projection budget. The budget is a
	// serialization limit, not a model token count; operators can measure and
	// lower/raise it per model and task scale.
	Planner Planner `json:"planner"`
	// Sandbox configures the explicit opt-in Docker sandbox for Worker Bash and
	// python_exec. Empty mode means off (host/WSL execution unchanged).
	Sandbox Sandbox `json:"sandbox"`
}

type Planner struct {
	OverviewBudgetBytes int `json:"overview_budget_bytes"`
}

// Sandbox carries the Docker sandbox opt-in configuration. Mode off preserves
// the existing host/WSL execution path.
type Sandbox struct {
	Mode           string  `json:"mode"`
	Image          string  `json:"image"`
	Network        string  `json:"network"`
	ProxyURL       string  `json:"proxy_url"`
	MemoryMB       int     `json:"memory_mb"`
	PidsLimit      int     `json:"pids_limit"`
	CPUs           float64 `json:"cpus"`
	TmpfsMB        int     `json:"tmpfs_mb"`
	TimeoutSeconds int     `json:"timeout_seconds"`
}

// SandboxSettings is the validated and defaulted sandbox configuration.
type SandboxSettings struct {
	Mode      string
	Image     string
	Network   string
	ProxyURL  string
	MemoryMB  int
	PidsLimit int
	CPUs      float64
	TmpfsMB   int
	Timeout   time.Duration
}

// Enabled reports whether Worker command execution must use the Docker sandbox.
func (s SandboxSettings) Enabled() bool { return s.Mode == "docker" }

const (
	defaultSandboxMode           = "off"
	defaultSandboxNetwork        = "none"
	defaultSandboxMemoryMB       = 1024
	defaultSandboxPidsLimit      = 256
	defaultSandboxCPUs           = 2.0
	defaultSandboxTmpfsMB        = 64
	defaultSandboxTimeoutSeconds = 120
)

// SandboxSettings resolves sandbox.* with environment overrides and validates
// it. It never checks or starts Docker.
func (c Config) SandboxSettings() (SandboxSettings, error) {
	mode := strings.ToLower(strings.TrimSpace(c.Sandbox.Mode))
	if mode == "" {
		mode = defaultSandboxMode
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_MODE")); v != "" {
		mode = strings.ToLower(v)
	}

	image := strings.TrimSpace(c.Sandbox.Image)
	if v := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_IMAGE")); v != "" {
		image = v
	}

	network := strings.TrimSpace(c.Sandbox.Network)
	if network == "" {
		network = defaultSandboxNetwork
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_NETWORK")); v != "" {
		network = v
	}

	proxyURL := strings.TrimSpace(c.Sandbox.ProxyURL)
	if v := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_PROXY_URL")); v != "" {
		proxyURL = v
	}

	memoryMB, err := resolveSandboxInt("ARTEX_SANDBOX_MEMORY_MB", c.Sandbox.MemoryMB, defaultSandboxMemoryMB)
	if err != nil {
		return SandboxSettings{}, err
	}
	pidsLimit, err := resolveSandboxInt("ARTEX_SANDBOX_PIDS_LIMIT", c.Sandbox.PidsLimit, defaultSandboxPidsLimit)
	if err != nil {
		return SandboxSettings{}, err
	}
	tmpfsMB, err := resolveSandboxInt("ARTEX_SANDBOX_TMPFS_MB", c.Sandbox.TmpfsMB, defaultSandboxTmpfsMB)
	if err != nil {
		return SandboxSettings{}, err
	}
	timeoutSeconds, err := resolveSandboxInt("ARTEX_SANDBOX_TIMEOUT_SECONDS", c.Sandbox.TimeoutSeconds, defaultSandboxTimeoutSeconds)
	if err != nil {
		return SandboxSettings{}, err
	}
	cpus := c.Sandbox.CPUs
	if cpus == 0 {
		cpus = defaultSandboxCPUs
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_CPUS")); raw != "" {
		parsed, parseErr := strconv.ParseFloat(raw, 64)
		if parseErr != nil {
			return SandboxSettings{}, fmt.Errorf("环境变量 ARTEX_SANDBOX_CPUS 无效: %w", parseErr)
		}
		cpus = parsed
	}

	switch mode {
	case "off", "docker":
	default:
		return SandboxSettings{}, fmt.Errorf("sandbox.mode 无效：%q（仅支持 off 或 docker）", mode)
	}
	if mode == "docker" && image == "" {
		return SandboxSettings{}, fmt.Errorf("sandbox.mode=docker 需要设置 sandbox.image（不会自动拉取镜像）")
	}
	if image != "" {
		if len(image) > 512 || hasSandboxControl(image) || strings.ContainsAny(image, " \t\r\n") {
			return SandboxSettings{}, fmt.Errorf("sandbox.image 无效：包含空白、控制字符或过长")
		}
	}
	if hasSandboxControl(network) || strings.ContainsAny(network, " \t\r\n") || strings.Contains(network, ":") {
		return SandboxSettings{}, fmt.Errorf("sandbox.network 名称不合法：%q", network)
	}
	if strings.EqualFold(network, "host") {
		return SandboxSettings{}, fmt.Errorf("sandbox.network 不支持 host")
	}
	if proxyURL != "" {
		if hasSandboxControl(proxyURL) || strings.ContainsAny(proxyURL, " \t\r\n") {
			return SandboxSettings{}, fmt.Errorf("sandbox.proxy_url 包含空白或控制字符")
		}
		u, parseErr := url.Parse(proxyURL)
		if parseErr != nil || u.Host == "" {
			return SandboxSettings{}, fmt.Errorf("sandbox.proxy_url 无效")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return SandboxSettings{}, fmt.Errorf("sandbox.proxy_url 仅支持 http/https/socks5/socks5h")
		}
		if u.User != nil {
			return SandboxSettings{}, fmt.Errorf("sandbox.proxy_url 不允许包含明文用户名口令")
		}
		if network == "none" {
			return SandboxSettings{}, fmt.Errorf("sandbox.proxy_url 与 sandbox.network=none 冲突：none 网络下容器无法访问代理，请配置可访问代理的 network 或移除 proxy_url")
		}
	}
	if memoryMB < 16 || memoryMB > 65536 {
		return SandboxSettings{}, fmt.Errorf("sandbox.memory_mb 必须在 16-65536 之间")
	}
	if pidsLimit < 8 || pidsLimit > 8192 {
		return SandboxSettings{}, fmt.Errorf("sandbox.pids_limit 必须在 8-8192 之间")
	}
	if cpus < 0.05 || cpus > 64 {
		return SandboxSettings{}, fmt.Errorf("sandbox.cpus 必须在 0.05-64 之间")
	}
	if tmpfsMB < 1 || tmpfsMB > 4096 {
		return SandboxSettings{}, fmt.Errorf("sandbox.tmpfs_mb 必须在 1-4096 之间")
	}
	if timeoutSeconds < 1 || timeoutSeconds > 7200 {
		return SandboxSettings{}, fmt.Errorf("sandbox.timeout_seconds 必须在 1-7200 之间")
	}
	return SandboxSettings{
		Mode:      mode,
		Image:     image,
		Network:   network,
		ProxyURL:  proxyURL,
		MemoryMB:  memoryMB,
		PidsLimit: pidsLimit,
		CPUs:      cpus,
		TmpfsMB:   tmpfsMB,
		Timeout:   time.Duration(timeoutSeconds) * time.Second,
	}, nil
}

// SandboxConfig loads the config file and resolves the sandbox settings.
func SandboxConfig() (SandboxSettings, error) {
	return Load().SandboxSettings()
}

func hasSandboxControl(s string) bool {
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func resolveSandboxInt(envName string, configured, fallback int) (int, error) {
	value := configured
	if raw := strings.TrimSpace(os.Getenv(envName)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return 0, fmt.Errorf("环境变量 %s 无效: %w", envName, err)
		}
		value = parsed
	}
	if value == 0 {
		return fallback, nil
	}
	if value < 0 {
		return 0, fmt.Errorf("%s 不能为负数", sandboxFieldName(envName))
	}
	return value, nil
}

func sandboxFieldName(envName string) string {
	switch envName {
	case "ARTEX_SANDBOX_MEMORY_MB":
		return "sandbox.memory_mb"
	case "ARTEX_SANDBOX_PIDS_LIMIT":
		return "sandbox.pids_limit"
	case "ARTEX_SANDBOX_TMPFS_MB":
		return "sandbox.tmpfs_mb"
	case "ARTEX_SANDBOX_TIMEOUT_SECONDS":
		return "sandbox.timeout_seconds"
	default:
		return envName
	}
}

// CyberMap carries the external cyberspace mapping service settings. Both
// base_url and token must be present for the service to be considered
// configured; vendor keys live only in CyberMap.
type CyberMap struct {
	BaseURL        string `json:"base_url"`
	Token          string `json:"token"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// CyberMapSettings is the resolved CyberMap configuration consumed by the
// server. Token stays in memory only; callers must never serialize it.
type CyberMapSettings struct {
	BaseURL string
	Token   string
	Timeout time.Duration
}

const defaultCyberMapTimeout = 20 * time.Second

// CyberMapSettings resolves the optional cybermap block with defaults. The
// environment variables CYBERMAP_BASE_URL, CYBERMAP_SERVICE_TOKEN and
// CYBERMAP_TIMEOUT_SECONDS take precedence over the config file.
func (c Config) CyberMapSettings() CyberMapSettings {
	baseURL := strings.TrimSpace(c.CyberMap.BaseURL)
	token := strings.TrimSpace(c.CyberMap.Token)
	timeoutSeconds := c.CyberMap.TimeoutSeconds
	if v := strings.TrimSpace(os.Getenv("CYBERMAP_BASE_URL")); v != "" {
		baseURL = v
	}
	if v := strings.TrimSpace(os.Getenv("CYBERMAP_SERVICE_TOKEN")); v != "" {
		token = v
	}
	if v := strings.TrimSpace(os.Getenv("CYBERMAP_TIMEOUT_SECONDS")); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			timeoutSeconds = parsed
		}
	}
	timeout := defaultCyberMapTimeout
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}
	return CyberMapSettings{BaseURL: baseURL, Token: token, Timeout: timeout}
}

// Defenses carries the WAF preflight and request-pacing policy.
type Defenses struct {
	// RequestIntervalSeconds is the minimum spacing between requests to a target
	// with a detected WAF. 0 selects 1 second.
	RequestIntervalSeconds int `json:"request_interval_seconds"`
	// PreflightTTLSeconds is how long a stored protection profile is reused
	// before checking the target again. 0 selects 3600 seconds.
	PreflightTTLSeconds int `json:"preflight_ttl_seconds"`
}

// Pivot carries the runtime policy shared by every task's pivot manager.
type Pivot struct {
	// IdleTimeoutSeconds reclaims a pivot session with no active connections.
	// Non-positive values select the 30-minute default.
	IdleTimeoutSeconds int `json:"idle_timeout_seconds"`
}

// Credentials carries the controlled authentication-matrix policy.
type Credentials struct {
	// LockoutThreshold is the number of consecutive definite authentication
	// failures that opens the credential circuit breaker. 0 selects 2.
	LockoutThreshold int `json:"lockout_threshold"`
	// CooldownSeconds is how long a tripped breaker refuses further attempts.
	// 0 selects 1800 (30 minutes).
	CooldownSeconds int `json:"cooldown_seconds"`
	// MaxAttemptsPerTarget caps attempts for one credential × target cell.
	// 0 selects 5.
	MaxAttemptsPerTarget int `json:"max_attempts_per_target"`
}

const (
	defaultPivotIdleTimeout      = 30 * time.Minute
	defaultCredentialLockout     = 2
	defaultCredentialCooldown    = 30 * time.Minute
	defaultCredentialMaxAttempts = 5
	defaultDefenseInterval       = time.Second
	defaultDefensePreflightTTL   = time.Hour
)

// PivotIdleTimeout resolves pivot.idle_timeout_seconds.
func (c Config) PivotIdleTimeout() time.Duration {
	if c.Pivot.IdleTimeoutSeconds <= 0 {
		return defaultPivotIdleTimeout
	}
	return time.Duration(c.Pivot.IdleTimeoutSeconds) * time.Second
}

// CredentialPolicy resolves credentials.* with built-in defaults.
func (c Config) CredentialPolicy() CredentialPolicy {
	out := CredentialPolicy{
		LockoutThreshold:     c.Credentials.LockoutThreshold,
		Cooldown:             time.Duration(c.Credentials.CooldownSeconds) * time.Second,
		MaxAttemptsPerTarget: c.Credentials.MaxAttemptsPerTarget,
	}
	if out.LockoutThreshold <= 0 {
		out.LockoutThreshold = defaultCredentialLockout
	}
	if out.Cooldown <= 0 {
		out.Cooldown = defaultCredentialCooldown
	}
	if out.MaxAttemptsPerTarget <= 0 {
		out.MaxAttemptsPerTarget = defaultCredentialMaxAttempts
	}
	return out
}

// DefensePolicy is the resolved WAF pacing/preflight policy.
type DefensePolicy struct {
	RequestInterval time.Duration
	PreflightTTL    time.Duration
}

// DefensePolicy resolves defenses.* with built-in defaults.
func (c Config) DefensePolicy() DefensePolicy {
	out := DefensePolicy{
		RequestInterval: time.Duration(c.Defenses.RequestIntervalSeconds) * time.Second,
		PreflightTTL:    time.Duration(c.Defenses.PreflightTTLSeconds) * time.Second,
	}
	if out.RequestInterval <= 0 {
		out.RequestInterval = defaultDefenseInterval
	}
	if out.PreflightTTL <= 0 {
		out.PreflightTTL = defaultDefensePreflightTTL
	}
	return out
}

// CredentialPolicy is the resolved authentication-matrix policy.
type CredentialPolicy struct {
	LockoutThreshold     int
	Cooldown             time.Duration
	MaxAttemptsPerTarget int
}

// Traffic carries the interception proxy's settings that are NOT the capture
// toggle (that lives in the database so the UI can flip it at runtime).
type Traffic struct {
	// VerifyUpstream makes the proxy verify target certificates. Off by default: the
	// proxy exists to intercept authorized pentest targets, which are routinely
	// self-signed. It now sits in front of every request (capture on or off) because
	// the egress scope gate lives on it, so this choice is stated here explicitly
	// instead of being implied by the MITM's own defaults.
	VerifyUpstream bool `json:"verify_upstream"`
}

// OAST is the built-in out-of-band application security testing listener.
// No field is required: with no configuration the service binds ephemeral ports
// on all interfaces and advertises the route-selected IPv4, so a target inside
// the tested network can always reach it. Set Addr to "127.0.0.1:0" when the
// target reaches the callback through a tunnel instead. Set Addr to pin the
// listener (e.g. "10.0.0.7:8081") and PublicURL when the reachable address
// differs from the bound one (NAT, a jump host, a reverse tunnel).
//
// DNSAddr carries the DNS listener separately ("off"/"disabled" turns it off);
// InteractshURL delegates callbacks to an external service instead of the
// embedded listeners, with InteractshToken as its optional auth token.
type OAST struct {
	Disabled        bool   `json:"disabled"`
	Addr            string `json:"addr"`
	PublicURL       string `json:"public_url"`
	DNSAddr         string `json:"dns_addr"`
	InteractshURL   string `json:"interactsh_url"`
	InteractshToken string `json:"interactsh_token"`
}

// OASTSettings is the fully resolved OAST configuration the server consumes.
type OASTSettings struct {
	Addr            string
	PublicURL       string
	DNSAddr         string
	InteractshURL   string
	InteractshToken string
	Enabled         bool
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	return c
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "环境变量 ARTEX_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "配置文件 " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "配置文件 " + Path() + " (database 字段)", nil
	}
	return "", "", fmt.Errorf("未找到数据库配置：环境变量 ARTEX_PG_DSN 未设置，且配置文件 %s 未提供 database（dsn 或 host/user/dbname）。请创建该配置文件或设置环境变量后重试", Path())
}

// OASTListen resolves the OAST listener with precedence:
//
//	env ARTEX_OAST_ADDR  >  config file (oast.addr)  >  "" (all interfaces, ephemeral port)
//
// env ARTEX_OAST_DISABLED=1 (or config oast.disabled) turns the service off.
func OASTListen() (addr, publicURL string, enabled bool) {
	c := OASTConfig()
	return c.Addr, c.PublicURL, c.Enabled
}

// OASTConfig resolves the complete OAST configuration, applying the environment
// overrides on top of the config file.
func OASTConfig() OASTSettings {
	c := Load()
	enabled := !c.OAST.Disabled
	if v := strings.TrimSpace(os.Getenv("ARTEX_OAST_DISABLED")); v != "" {
		enabled = v != "1" && !strings.EqualFold(v, "true")
	}
	out := OASTSettings{
		Addr:            strings.TrimSpace(c.OAST.Addr),
		PublicURL:       strings.TrimSpace(c.OAST.PublicURL),
		DNSAddr:         strings.TrimSpace(c.OAST.DNSAddr),
		InteractshURL:   strings.TrimSpace(c.OAST.InteractshURL),
		InteractshToken: strings.TrimSpace(c.OAST.InteractshToken),
		Enabled:         enabled,
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_OAST_ADDR")); v != "" {
		out.Addr = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_OAST_PUBLIC_URL")); v != "" {
		out.PublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_OAST_DNS_ADDR")); v != "" {
		out.DNSAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_OAST_INTERACTSH_URL")); v != "" {
		out.InteractshURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_OAST_INTERACTSH_TOKEN")); v != "" {
		out.InteractshToken = v
	}
	return out
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// String is a redacted view of the resolved DSN (password masked) for logging.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return fmt.Sprintf("%s", u.String())
}

// PlannerOverviewBudget resolves the planner projection byte budget.
// Precedence: ARTEX_PLANNER_OVERVIEW_BYTES > config planner.overview_budget_bytes
// > 12288. Values are clamped to a conservative engineering range so a typo
// cannot disable the projection guard or crowd out the whole context window.
func PlannerOverviewBudget() int {
	const (
		defaultBytes = 12288
		minBytes     = 2048
		maxBytes     = 131072
	)
	value := defaultBytes
	if raw := strings.TrimSpace(os.Getenv("ARTEX_PLANNER_OVERVIEW_BYTES")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			value = parsed
		}
	} else if configured := Load().Planner.OverviewBudgetBytes; configured > 0 {
		value = configured
	}
	if value < minBytes {
		return minBytes
	}
	if value > maxBytes {
		return maxBytes
	}
	return value
}
