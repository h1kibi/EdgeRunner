package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/internal/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

const sandboxBashDescriptionNote = "\n\n此 Bash 在受限 Docker 容器内执行（只读根文件系统、无特权、仅挂载当前任务目录到 /workspace），不支持后台执行（run_in_background/background_scope）。Docker 不可用、镜像缺失或容器启动失败会直接报错，不会回退宿主机。"

type sandboxRuntime struct {
	settings config.SandboxSettings
	base     sandbox.Config
	runner   sandbox.Executor
	proxies  *sandboxTaskProxyManager
	err      error
}

// sandboxRunnerFactory is replaceable in tests so sandbox wiring never depends
// on a local Docker installation. Production returns the real Runner.
var sandboxRunnerFactory = func() sandbox.Executor { return &sandbox.Runner{} }

var managerSandboxRuntimes sync.Map

func bindSandboxRuntime(m *Manager, rt *sandboxRuntime) {
	if m == nil {
		return
	}
	if rt == nil {
		managerSandboxRuntimes.Delete(m)
		return
	}
	managerSandboxRuntimes.Store(m, rt)
}

func sandboxRuntimeFor(m *Manager) *sandboxRuntime {
	if m == nil {
		return nil
	}
	if v, ok := managerSandboxRuntimes.Load(m); ok {
		if rt, ok := v.(*sandboxRuntime); ok {
			return rt
		}
	}
	return nil
}

func sandboxEnabled(rt *sandboxRuntime) bool {
	return rt != nil && rt.err == nil && rt.settings.Enabled()
}

// setupSandboxRuntime resolves and binds the sandbox configuration once at
// startup wiring time. Off mode performs no Docker check and leaves every
// existing tool unchanged. Docker absence is logged as a warning; tool calls
// still fail explicitly without falling back to the host.
func setupSandboxRuntime(m *Manager) *sandboxRuntime {
	settings, err := config.SandboxConfig()
	if err != nil {
		log.Printf("[sandbox] 配置非法: %v", err)
		rt := &sandboxRuntime{err: err}
		bindSandboxRuntime(m, rt)
		return rt
	}
	if !settings.Enabled() {
		bindSandboxRuntime(m, nil)
		return nil
	}
	base := sandboxBaseFromSettings(settings)

	runner := sandboxRunnerFactory()
	if runner == nil {
		runner = &sandbox.Runner{}
	}
	if r, ok := runner.(*sandbox.Runner); ok {
		if availErr := r.Available(); availErr != nil {
			log.Printf("[sandbox] 警告: sandbox.mode=docker 但 %v", availErr)
		}
	}
	rt := &sandboxRuntime{settings: settings, base: base, runner: runner}
	rt.runner, rt.proxies = applySandboxTaskProxy(m, settings, runner)
	if rt.proxies != nil {
		log.Printf("[sandbox] 已启用每任务默认拒绝 Egress Proxy 自动接线（仅放行任务授权 CIDR）")
	}
	log.Printf("[sandbox] Worker Bash/python_exec 已切换为 Docker 沙箱模式 (image=%s, network=%s)", settings.Image, settings.Network)
	bindSandboxRuntime(m, rt)
	return rt
}

func sandboxBaseFromSettings(settings config.SandboxSettings) sandbox.Config {
	base := sandbox.DefaultConfig()
	base.Image = settings.Image
	base.Network = settings.Network
	base.ProxyURL = settings.ProxyURL
	base.MemoryBytes = int64(settings.MemoryMB) << 20
	base.PidsLimit = settings.PidsLimit
	base.CPUs = settings.CPUs
	base.TmpfsSizeBytes = int64(settings.TmpfsMB) << 20
	base.Timeout = settings.Timeout
	base.ContainerWorkDir = sandbox.DefaultContainerWorkDir
	return base
}

// sandboxOptionsForManager exposes the task runtime sandbox config to
// python_exec. Nil keeps host behavior; a config error is carried explicitly.
func sandboxOptionsForManager(m *Manager) *agent.SandboxOptions {
	rt := sandboxRuntimeFor(m)
	if rt == nil {
		return nil
	}
	if rt.err != nil {
		return &agent.SandboxOptions{Err: rt.err}
	}
	if !rt.settings.Enabled() {
		return nil
	}
	return &agent.SandboxOptions{
		Base:              rt.base,
		Runner:            rt.runner,
		PythonInterpreter: "python3",
	}
}

// sandboxBash replaces the SDK Bash tool only when sandbox mode is docker or
// the sandbox configuration is invalid. Off mode returns the original tool.
func sandboxBash(t actool.CoreTool, rt *sandboxRuntime, m *Manager) actool.CoreTool {
	if t == nil || t.Name() != "Bash" || rt == nil {
		return t
	}
	if rt.err == nil && !rt.settings.Enabled() {
		return t
	}
	return &sandboxBashTool{CoreTool: t, rt: rt, m: m}
}

type sandboxBashTool struct {
	actool.CoreTool
	rt *sandboxRuntime
	m  *Manager
}

func (s *sandboxBashTool) Description() string {
	if sandboxEnabled(s.rt) {
		return s.CoreTool.Description() + sandboxBashDescriptionNote
	}
	return s.CoreTool.Description()
}

func (s *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
		BackgroundScope string `json:"background_scope"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf("Bash 参数不是合法 JSON：" + err.Error()), nil
	}
	if s.rt == nil {
		return actool.Errorf("Bash Docker 沙箱未初始化"), nil
	}
	if s.rt.err != nil {
		return actool.Errorf("Bash Docker 沙箱配置非法：" + s.rt.err.Error()), nil
	}
	if !s.rt.settings.Enabled() {
		return s.CoreTool.Call(ctx, input, tc)
	}
	if in.RunInBackground || strings.TrimSpace(in.BackgroundScope) != "" {
		return actool.Errorf("Bash 沙箱模式不支持后台执行（run_in_background/background_scope）；请改为前台执行，或将 sandbox.mode 设为 off"), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Bash command 不能为空"), nil
	}
	taskID := agent.RunInfoFrom(ctx).TaskID
	if taskID <= 0 || s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return actool.Errorf("Bash 沙箱模式需要当前任务工作目录（taskID > 0）；当前上下文没有任务目录"), nil
	}
	taskDir, err := sandboxTaskDir(s.m, taskID)
	if err != nil {
		return actool.Errorf("Bash 沙箱工作目录无效：" + err.Error()), nil
	}
	workingDir := ""
	if tc != nil {
		workingDir = strings.TrimSpace(tc.WorkingDir)
	}
	subdir, err := sandboxWorkspaceSubdir(taskDir, workingDir)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	timeout, err := s.resolveTimeout(in.TimeoutMS)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}

	cfg := s.rt.base
	cfg.Name = ""
	cfg.TaskID = taskID
	cfg.WorkspaceDir = taskDir
	cfg.ContainerWorkDir = sandbox.DefaultContainerWorkDir
	cfg.WorkSubdir = subdir
	cfg.Command = []string{"/bin/sh", "-c", in.Command}
	cfg.Stdin = ""
	cfg.Timeout = timeout
	runner := s.rt.runner
	if runner == nil {
		runner = &sandbox.Runner{}
	}
	output, runErr := runner.Run(ctx, cfg)
	if runErr != nil {
		errText := "[sandbox] " + runErr.Error()
		if strings.TrimSpace(output) != "" {
			return actool.Errorf(actool.Capture(tc, output) + "\n\n" + errText), nil
		}
		return actool.Errorf(errText), nil
	}
	if strings.TrimSpace(output) == "" {
		output = "(command produced no output)"
	}
	return actool.Text(actool.Capture(tc, output)), nil
}

func (s *sandboxBashTool) resolveTimeout(requestedMS int) (time.Duration, error) {
	maxTimeout := s.rt.base.Timeout
	if maxTimeout <= 0 {
		maxTimeout = sandbox.DefaultTimeout
	}
	if maxTimeout > 2*time.Hour {
		maxTimeout = 2 * time.Hour
	}
	timeout := 120 * time.Second
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	if requestedMS <= 0 {
		return timeout, nil
	}
	requested := time.Duration(requestedMS) * time.Millisecond
	if requested < time.Second {
		return 0, fmt.Errorf("Bash timeout_ms 不能小于 1000 毫秒")
	}
	if requested > maxTimeout {
		requested = maxTimeout
	}
	return requested, nil
}

func sandboxTaskDir(m *Manager, taskID int64) (string, error) {
	root, err := filepath.Abs(strings.TrimSpace(m.dir))
	if err != nil {
		return "", fmt.Errorf("数据目录无效: %w", err)
	}
	tasksDir := filepath.Join(root, "tasks")
	taskDir := filepath.Join(tasksDir, strconv.FormatInt(taskID, 10))
	rel, err := filepath.Rel(tasksDir, taskDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("任务目录超出数据目录")
	}
	fi, err := os.Lstat(taskDir)
	if err != nil {
		return "", fmt.Errorf("任务目录不存在或不可访问: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", errors.New("任务目录必须是已存在的普通目录，且不能是符号链接")
	}
	return taskDir, nil
}

func sandboxWorkspaceSubdir(taskDir, workingDir string) (string, error) {
	if workingDir == "" {
		return "", nil
	}
	if !filepath.IsAbs(workingDir) {
		workingDir = filepath.Join(taskDir, workingDir)
	}
	absWork, err := filepath.Abs(workingDir)
	if err != nil {
		return "", fmt.Errorf("Bash 工作目录无效: %w", err)
	}
	rel, err := filepath.Rel(taskDir, absWork)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("Bash 工作目录不在当前任务目录内，沙箱模式拒绝挂载任务目录之外的路径")
	}
	if rel == "." {
		return "", nil
	}
	fi, err := os.Stat(absWork)
	if err != nil || !fi.IsDir() {
		return "", fmt.Errorf("Bash 工作目录不存在或不是目录：%s", workingDir)
	}
	resolvedTask, taskErr := filepath.EvalSymlinks(taskDir)
	resolvedWork, workErr := filepath.EvalSymlinks(absWork)
	if taskErr != nil || workErr != nil {
		return "", errors.New("Bash 工作目录符号链接解析失败")
	}
	resolvedRel, relErr := filepath.Rel(resolvedTask, resolvedWork)
	if relErr != nil || filepath.IsAbs(resolvedRel) || resolvedRel == ".." ||
		strings.HasPrefix(resolvedRel, ".."+string(filepath.Separator)) {
		return "", errors.New("Bash 工作目录通过符号链接指向任务目录之外，沙箱模式已拒绝")
	}
	return filepath.ToSlash(rel), nil
}
