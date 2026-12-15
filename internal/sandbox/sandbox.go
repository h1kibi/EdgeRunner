// Package sandbox builds and runs constrained single-container worker commands.
// It is a standalone execution boundary: callers must opt into it; no existing
// worker path is changed implicitly.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	DefaultContainerWorkDir = "/workspace"
	DefaultUser             = "1000:1000"
	DefaultMemoryBytes      = int64(1 << 30)
	DefaultPidsLimit        = 256
	DefaultCPUs             = 2.0
	DefaultTmpfsSizeBytes   = int64(64 << 20)
	DefaultNetwork          = "none"
	DefaultTimeout          = 2 * time.Minute
	maxOutputBytes          = 1 << 20
)

var containerNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
var envKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ErrTimeout marks a container run that exceeded Config.Timeout and had a
// best-effort cleanup attempted.
var ErrTimeout = errors.New("sandbox: 容器执行超时")

// Config describes one sandboxed worker command. Empty numeric/string fields
// are filled by NormalizeConfig before validation.
type Config struct {
	Name             string
	Image            string
	WorkspaceDir     string
	ContainerWorkDir string
	// WorkSubdir is an optional relative directory under ContainerWorkDir used
	// as the container working directory. The bind mount target stays
	// ContainerWorkDir so /workspace always maps to WorkspaceDir.
	WorkSubdir     string
	User           string
	MemoryBytes    int64
	PidsLimit      int
	CPUs           float64
	TmpfsSizeBytes int64
	Network        string
	ProxyURL       string
	// TaskID identifies the owning task for upper-layer per-task proxy wiring.
	// It is not written to Docker arguments or logs.
	TaskID int64
	// Env entries are passed as explicit --env K=V arguments. Callers must not
	// copy host credentials or paths into it.
	Env map[string]string
	// Stdin is forwarded to the container process (docker run -i) when non-empty.
	Stdin   string
	Command []string
	Timeout time.Duration
}

// DefaultConfig returns conservative defaults. WorkspaceDir, Image and Command
// still have to be supplied by the caller.
func DefaultConfig() Config {
	return Config{
		ContainerWorkDir: DefaultContainerWorkDir,
		User:             DefaultUser,
		MemoryBytes:      DefaultMemoryBytes,
		PidsLimit:        DefaultPidsLimit,
		CPUs:             DefaultCPUs,
		TmpfsSizeBytes:   DefaultTmpfsSizeBytes,
		Network:          DefaultNetwork,
		Timeout:          DefaultTimeout,
	}
}

func hasControl(s string) bool {
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// NormalizeConfig fills defaults without hiding invalid explicit values.
func NormalizeConfig(cfg Config) Config {
	if cfg.ContainerWorkDir == "" {
		cfg.ContainerWorkDir = DefaultContainerWorkDir
	}
	if cfg.User == "" {
		cfg.User = DefaultUser
	}
	if cfg.MemoryBytes <= 0 {
		cfg.MemoryBytes = DefaultMemoryBytes
	}
	if cfg.PidsLimit <= 0 {
		cfg.PidsLimit = DefaultPidsLimit
	}
	if cfg.CPUs <= 0 {
		cfg.CPUs = DefaultCPUs
	}
	if cfg.TmpfsSizeBytes <= 0 {
		cfg.TmpfsSizeBytes = DefaultTmpfsSizeBytes
	}
	if cfg.Network == "" {
		cfg.Network = DefaultNetwork
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	return cfg
}

// ValidateConfig checks the execution boundary invariants. It never mutates
// files or starts a container.
func ValidateConfig(cfg Config) error {
	if strings.TrimSpace(cfg.Image) == "" {
		return errors.New("sandbox: image 不能为空")
	}
	if hasControl(cfg.Image) || strings.ContainsAny(cfg.Image, " \t\r\n") {
		return errors.New("sandbox: image 包含空白或控制字符")
	}
	if len(cfg.Image) > 512 {
		return errors.New("sandbox: image 过长")
	}
	if strings.TrimSpace(cfg.WorkspaceDir) == "" {
		return errors.New("sandbox: workspace_dir 不能为空")
	}
	if hasControl(cfg.WorkspaceDir) {
		return errors.New("sandbox: workspace_dir 包含控制字符")
	}
	abs, err := filepath.Abs(cfg.WorkspaceDir)
	if err != nil {
		return fmt.Errorf("sandbox: workspace_dir 无效: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("sandbox: workspace_dir 不存在或不可访问: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("sandbox: workspace_dir 不能是符号链接")
	}
	if !info.IsDir() {
		return errors.New("sandbox: workspace_dir 必须是目录")
	}
	if cfg.ContainerWorkDir == "" || !strings.HasPrefix(cfg.ContainerWorkDir, "/") ||
		cfg.ContainerWorkDir == "/" || hasControl(cfg.ContainerWorkDir) {
		return errors.New("sandbox: container_work_dir 必须是 / 下的非根绝对路径")
	}
	if strings.Contains(cfg.ContainerWorkDir, "..") {
		return errors.New("sandbox: container_work_dir 不能包含 ..")
	}
	if cfg.WorkSubdir != "" {
		sub := cfg.WorkSubdir
		if hasControl(sub) || strings.Contains(sub, "\\") || strings.HasPrefix(sub, "/") || path.IsAbs(sub) {
			return errors.New("sandbox: work_subdir 必须是不含控制字符的相对路径")
		}
		clean := path.Clean(sub)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != sub {
			return errors.New("sandbox: work_subdir 不能包含 .. 或未规范化的路径片段")
		}
		for _, seg := range strings.Split(clean, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return errors.New("sandbox: work_subdir 不能包含空段或 ..")
			}
		}
	}
	user := strings.TrimSpace(cfg.User)
	if user == "" || user == "0" || strings.HasPrefix(user, "0:") || strings.EqualFold(user, "root") ||
		strings.HasPrefix(strings.ToLower(user), "root:") {
		return errors.New("sandbox: user 不能为 root/0")
	}
	if hasControl(user) || strings.ContainsAny(user, " \t\r\n") {
		return errors.New("sandbox: user 包含非法字符")
	}
	if cfg.MemoryBytes < 16<<20 || cfg.MemoryBytes > 64<<30 {
		return errors.New("sandbox: memory_bytes 必须在 16MiB-64GiB 之间")
	}
	if cfg.PidsLimit < 8 || cfg.PidsLimit > 8192 {
		return errors.New("sandbox: pids_limit 必须在 8-8192 之间")
	}
	if cfg.CPUs < 0.05 || cfg.CPUs > 64 {
		return errors.New("sandbox: cpus 必须在 0.05-64 之间")
	}
	if cfg.TmpfsSizeBytes < 1<<20 || cfg.TmpfsSizeBytes > 4<<30 {
		return errors.New("sandbox: tmpfs_size_bytes 必须在 1MiB-4GiB 之间")
	}
	if cfg.Network != "none" && (hasControl(cfg.Network) || strings.ContainsAny(cfg.Network, " \t\r\n") || strings.Contains(cfg.Network, ":")) {
		return errors.New("sandbox: network 名称不合法")
	}
	if strings.EqualFold(cfg.Network, "host") {
		return errors.New("sandbox: 不支持 host 网络")
	}
	if cfg.ProxyURL != "" {
		if len(cfg.ProxyURL) > 2048 {
			return errors.New("sandbox: proxy_url 过长")
		}
		if hasControl(cfg.ProxyURL) || strings.ContainsAny(cfg.ProxyURL, " \t\r\n") {
			return errors.New("sandbox: proxy_url 包含非法字符")
		}
		u, err := url.Parse(cfg.ProxyURL)
		if err != nil || u.Host == "" || u.Hostname() == "" {
			return errors.New("sandbox: proxy_url 无效")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return errors.New("sandbox: proxy_url 仅支持 http/https/socks5/socks5h")
		}
	}
	if cfg.Name != "" && !containerNamePattern.MatchString(cfg.Name) {
		return errors.New("sandbox: name 不合法")
	}
	for k, v := range cfg.Env {
		if !envKeyPattern.MatchString(k) {
			return errors.New("sandbox: env 变量名不合法")
		}
		if len(v) > 64<<10 || hasControl(v) {
			return errors.New("sandbox: env 变量值包含控制字符或过长")
		}
	}
	if len(cfg.Command) == 0 {
		return errors.New("sandbox: command 不能为空")
	}
	for _, arg := range cfg.Command {
		// Command args are passed directly to exec, so newlines/tabs are safe for
		// `sh -c` scripts; only NUL is rejected.
		if strings.IndexByte(arg, 0) >= 0 {
			return errors.New("sandbox: command 参数包含 NUL")
		}
	}
	if cfg.Timeout < time.Second || cfg.Timeout > 2*time.Hour {
		return errors.New("sandbox: timeout 必须在 1s-2h 之间")
	}
	return nil
}

func containerWorkDir(cfg Config) string {
	if cfg.WorkSubdir == "" {
		return cfg.ContainerWorkDir
	}
	return strings.TrimRight(cfg.ContainerWorkDir, "/") + "/" + cfg.WorkSubdir
}

func formatMemory(bytes int64) string {
	return fmt.Sprintf("%dm", bytes>>20)
}

func formatTmpfs(bytes int64) string {
	return fmt.Sprintf("%dm", bytes>>20)
}

// BuildDockerArgs returns the docker CLI arguments for Config. It enforces
// read-only root, cap-drop ALL, no-new-privileges, non-root user, resource
// limits and a single task-directory bind mount. It never emits privileged,
// cap-add, host networking or docker.sock mounts.
func BuildDockerArgs(cfg Config) ([]string, error) {
	cfg = NormalizeConfig(cfg)
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(cfg.WorkspaceDir)
	if err != nil {
		return nil, fmt.Errorf("sandbox: workspace_dir 无效: %w", err)
	}
	args := []string{"run", "--rm"}
	if cfg.Stdin != "" {
		args = append(args, "-i")
	}
	if cfg.Name != "" {
		args = append(args, "--name", cfg.Name)
	}
	args = append(args,
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--user", cfg.User,
		"--pids-limit", fmt.Sprintf("%d", cfg.PidsLimit),
		"--memory", formatMemory(cfg.MemoryBytes),
		"--cpus", fmt.Sprintf("%g", cfg.CPUs),
		"--tmpfs", "/tmp:rw,noexec,nosuid,size="+formatTmpfs(cfg.TmpfsSizeBytes),
		"--network", cfg.Network,
		"--workdir", containerWorkDir(cfg),
		"--mount", "type=bind,source="+abs+",target="+cfg.ContainerWorkDir,
	)
	if cfg.ProxyURL != "" {
		if u, err := url.Parse(cfg.ProxyURL); err == nil && strings.EqualFold(u.Hostname(), "host.docker.internal") {
			args = append(args, "--add-host=host.docker.internal:host-gateway")
		}
		args = append(args,
			"--env", "HTTP_PROXY="+cfg.ProxyURL,
			"--env", "HTTPS_PROXY="+cfg.ProxyURL,
			"--env", "ALL_PROXY="+cfg.ProxyURL,
			"--env", "NO_PROXY=localhost,127.0.0.1,::1",
		)
	}
	if len(cfg.Env) > 0 {
		keys := make([]string, 0, len(cfg.Env))
		for k := range cfg.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "--env", k+"="+cfg.Env[k])
		}
	}
	args = append(args, cfg.Image)
	args = append(args, cfg.Command...)
	return args, nil
}

// Runner executes sandbox containers with a bounded timeout and output cap.
type Runner struct {
	DockerPath string
	// LookPath is injectable in tests; nil uses exec.LookPath.
	LookPath func(string) (string, error)
	// RunCommand is injectable in tests; nil uses exec.CommandContext.
	RunCommand func(ctx context.Context, name string, args ...string) ([]byte, error)
	// RunCommandInput is injectable in tests that need to observe stdin; when
	// nil, RunCommand is used if set, otherwise exec.CommandContext with stdin.
	RunCommandInput func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)
}

// Executor is the minimal container execution interface consumed by callers
// that support a test runner.
type Executor interface {
	Run(ctx context.Context, cfg Config) (string, error)
}

// Available reports whether the docker CLI can be found.
func (r *Runner) Available() error {
	path := ""
	if r != nil {
		path = strings.TrimSpace(r.DockerPath)
	}
	if path != "" {
		return nil
	}
	lookup := exec.LookPath
	if r != nil && r.LookPath != nil {
		lookup = r.LookPath
	}
	found, err := lookup("docker")
	if err != nil || found == "" {
		return errors.New("sandbox: 未找到 docker CLI；当前环境不支持 Docker 沙箱，请安装 Docker 或显式使用宿主机/WSL 模式")
	}
	return nil
}

func (r *Runner) dockerBinary() (string, error) {
	if r != nil && strings.TrimSpace(r.DockerPath) != "" {
		return strings.TrimSpace(r.DockerPath), nil
	}
	if err := r.Available(); err != nil {
		return "", err
	}
	lookup := exec.LookPath
	if r != nil && r.LookPath != nil {
		lookup = r.LookPath
	}
	return lookup("docker")
}

// Run starts one constrained container and returns its bounded combined output.
// On timeout it attempts to remove the named container. It never falls back to
// host execution.
func (r *Runner) Run(ctx context.Context, cfg Config) (string, error) {
	cfg = NormalizeConfig(cfg)
	if cfg.Name == "" {
		cfg.Name = fmt.Sprintf("edgerunner-%d", time.Now().UnixNano())
	}
	args, err := BuildDockerArgs(cfg)
	if err != nil {
		return "", err
	}
	bin, err := r.dockerBinary()
	if err != nil {
		return "", err
	}
	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	runWithInput := func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
		if r != nil && r.RunCommandInput != nil {
			return r.RunCommandInput(ctx, stdin, name, args...)
		}
		if r != nil && r.RunCommand != nil {
			return r.RunCommand(ctx, name, args...)
		}
		cmd := exec.CommandContext(ctx, name, args...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		return cmd.CombinedOutput()
	}
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return runWithInput(ctx, "", name, args...)
	}
	out, runErr := runWithInput(runCtx, cfg.Stdin, bin, args...)
	if len(out) > maxOutputBytes {
		out = append(out[:maxOutputBytes], []byte("\n...[sandbox output truncated]")...)
	}
	text := string(out)
	if runCtx.Err() != nil && ctx.Err() == nil {
		// Best-effort cleanup of the named container after a timeout.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = run(cleanupCtx, bin, "rm", "-f", cfg.Name)
		return text, fmt.Errorf("%w（%s），已请求清理容器 %s", ErrTimeout, cfg.Timeout, cfg.Name)
	}
	if runErr != nil {
		return text, fmt.Errorf("sandbox: docker 执行失败: %w", runErr)
	}
	return text, nil
}
