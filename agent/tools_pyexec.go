package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	pythonExecMaxCaptureBytes = 1 << 20
	pythonExecInlineRunes     = 12000
	pythonExecDefaultTimeout  = 30000
	pythonExecMaxTimeout      = 300000
	pythonExecMinTimeout      = 1000
)

// SandboxExecutor runs one constrained container command. Production uses
// *sandbox.Runner; tests inject a fake without requiring Docker.
type SandboxExecutor interface {
	Run(ctx context.Context, cfg sandbox.Config) (string, error)
}

// SandboxOptions carries the resolved Docker sandbox template for a tool set.
// Err non-nil means the operator configured sandbox.mode=docker but the
// configuration is invalid; python_exec must report it instead of running on
// the host.
type SandboxOptions struct {
	Base              sandbox.Config
	Runner            SandboxExecutor
	PythonInterpreter string
	Err               error
}

type pythonExecInput struct {
	Code      string            `json:"code"`
	File      string            `json:"file"`
	Args      []string          `json:"args"`
	Stdin     string            `json:"stdin"`
	TimeoutMS int               `json:"timeout_ms"`
	Cwd       string            `json:"cwd"`
	Pivot     string            `json:"pivot"`
	Env       map[string]string `json:"env"`
}

// taskRoot returns the task-level working directory set by the engine. Worker
// runs register the intent directory first and the task directory last; planner
// runs register only the task directory. The last non-empty root is therefore
// the task root both callers share.
func (t *ToolSet) taskRoot() string {
	for i := len(t.artifactRoots) - 1; i >= 0; i-- {
		if root := strings.TrimSpace(t.artifactRoots[i]); root != "" {
			return root
		}
	}
	return ""
}

// intentSubdir returns the intent directory relative to taskRoot when workers
// register [intentDir, taskDir]. Planner runs register only the task root, so
// this is empty and read_output keeps its single-root behaviour.
func (t *ToolSet) intentSubdir(taskRoot string) string {
	if len(t.artifactRoots) < 2 || taskRoot == "" {
		return ""
	}
	rel, err := filepath.Rel(taskRoot, t.artifactRoots[0])
	if err != nil || rel == "." || filepath.IsAbs(rel) ||
		rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// pythonExec runs a Python script without a shell. Code is written to
// shared/exec and removed after the run; file mode resolves a path inside the
// task directory or its shared/ subtree.
func (t *ToolSet) pythonExec() actool.CoreTool {
	return writeTool("python_exec", "直接执行 Python 3 脚本，不经过 PowerShell 或 Bash，因此代码里的引号、反斜杠和换行不需要为 shell 转义。code 与 file 二选一；脚本可放在 shared/scripts/ 下复用。工作目录默认任务根目录，可通过 cwd 指定任务内的子目录。输出合并 stdout/stderr，超过 12000 字符时完整内容写入 shared/evidence/ 并返回 artifact 指针，用 read_output 按行读取。超时或结束后回收整个子进程树（Windows作业对象、Linux cgroup v2、macOS/BSD进程组）；资源限制绑定失败或平台不支持时结果标注 process_limit_unavailable。环境变量按白名单传入（PATH、SystemRoot、TEMP、TMP、TMPDIR、HOME、USERPROFILE、LANG、LC_ALL、PYTHON*、代理与 CA相关变量），其余变量不继承；env参数可追加。",
		obj(map[string]any{
			"code":       str("Python 源码；与 file 二选一"),
			"file":       str("脚本路径，相对于任务目录或 shared/；与 code 二选一"),
			"args":       strArr("传给脚本的命令行参数"),
			"stdin":      str("写入子进程标准输入的内容（可选）"),
			"timeout_ms": intp("执行超时毫秒数，默认 30000，范围 1000-300000"),
			"cwd":        str("工作目录，必须是任务目录内的相对子目录（可选）"),
			"pivot":      str("跳板名称（可选）：为该进程注入 socks5 代理变量（域名需在本地解析，远端解析会被拒绝）"),
			"env":        map[string]any{"type": "object", "description": "额外的环境变量（可选）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a pythonExecInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("python_exec 参数不是合法 JSON：" + err.Error()), nil
			}
			if t.sandbox != nil && t.sandbox.Err != nil {
				return actool.Errorf("python_exec Docker 沙箱配置非法：" + t.sandbox.Err.Error()), nil
			}
			root := t.taskRoot()
			if root == "" {
				return actool.Errorf("python_exec 需要任务工作目录；当前上下文没有任务目录（请在任务内的 worker 或规划轮次调用）"), nil
			}
			if err := ensureSharedDirs(root); err != nil {
				return actool.Errorf("准备任务共享目录失败：" + err.Error()), nil
			}

			timeout := a.TimeoutMS
			if timeout == 0 {
				timeout = pythonExecDefaultTimeout
			}
			if timeout < pythonExecMinTimeout || timeout > pythonExecMaxTimeout {
				return actool.Errorf(fmt.Sprintf("timeout_ms 取值范围为 %d-%d 毫秒", pythonExecMinTimeout, pythonExecMaxTimeout)), nil
			}
			if t.sandbox != nil && strings.TrimSpace(a.Pivot) != "" {
				return actool.Errorf("python_exec 沙箱模式不支持 pivot：Docker 沙箱的网络由 sandbox.network/proxy_url 控制，不能在单次调用中切换跳板"), nil
			}

			script, cleanupScript, err := pythonScriptPath(root, a.Code, a.File)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer cleanupScript()

			cwd := root
			if strings.TrimSpace(a.Cwd) != "" {
				cwd, err = safeTaskPath(root, a.Cwd)
				if err != nil {
					return actool.Errorf("cwd 无效：" + err.Error()), nil
				}
				if err := ensureWithinRoot(root, cwd); err != nil {
					return actool.Errorf("cwd 无效：" + err.Error()), nil
				}
				fi, statErr := os.Stat(cwd)
				if statErr != nil || !fi.IsDir() {
					return actool.Errorf("cwd 必须是任务目录内已存在的子目录：" + a.Cwd), nil
				}
			}
			if t.sandbox != nil {
				return t.pythonExecSandbox(ctx, a, root, script, cwd, timeout, t.sandbox)
			}

			interpreter, interpArgs, err := findPythonInterpreter()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cmdArgs := append(append([]string{}, interpArgs...), script)
			cmdArgs = append(cmdArgs, a.Args...)

			runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
			defer cancel()
			cmd := exec.Command(interpreter, cmdArgs...)
			cmd.Dir = cwd
			proxy := ""
			if strings.TrimSpace(a.Pivot) != "" {
				sess, perr := t.pivotSession(a.Pivot)
				if perr != nil {
					return actool.Errorf(perr.Error()), nil
				}
				proxy = sess.ExternalProxyURL()
			}
			caPath := strings.TrimSpace(t.httpCfg.CACert)
			if caPath == "" {
				if cfg := HTTPConfigFor; cfg != nil {
					caPath = strings.TrimSpace(cfg(ctx).CACert)
				}
			}
			cmd.Env = pythonExecEnv(proxy, caPath, a.Env)
			cmd.Stdin = strings.NewReader(a.Stdin)
			combined := &boundedOutput{limit: pythonExecMaxCaptureBytes}
			cmd.Stdout = combined
			cmd.Stderr = combined

			caps := toolguard.DetectCapabilities()
			toolguard.PrepareCommand(cmd)
			if err := cmd.Start(); err != nil {
				return actool.Errorf(fmt.Sprintf("启动 Python解释器 %s失败：%v", interpreter, err)), nil
			}
			reclaim := func() {}
			processLimitNote := ""
			if cleanup, bindErr := toolguard.BindProcess(cmd.Process.Pid, toolguard.Limits{
				MaxMemoryBytes: 2 << 30,
				MaxProcesses:   64,
			}); bindErr != nil {
				processLimitNote = fmt.Sprintf("process_limit_unavailable: true（绑定子进程资源限制失败：%v）", bindErr)
			} else if cleanup != nil {
				reclaim = cleanup
			}
			if !caps.ProcessLimit && processLimitNote == "" {
				processLimitNote = "process_limit_unavailable: true（当前平台不支持子进程树回收）"
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()

			var waitErr error
			timedOut := false
			select {
			case waitErr = <-done:
			case <-runCtx.Done():
				timedOut = true
				reclaim()
				_ = cmd.Process.Kill()
				waitErr = <-done
			}
			reclaim()

			text := formatPythonExecResult(interpreter, script, timeout, timedOut, waitErr, combined.String(), root)
			if processLimitNote != "" {
				text += "\n" + processLimitNote
			}
			if timedOut {
				return actool.Errorf(text), nil
			}
			if waitErr != nil && !isExitError(waitErr) {
				return actool.Errorf(text), nil
			}
			return actool.Text(text), nil
		})
}

func isExitError(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr)
}

// pythonExecSandbox runs python_exec inside the configured Docker sandbox.
// Host Python lookup, host environment inheritance and pivot routing are not
// used here; a missing Docker or failed container is reported as an error and
// never falls back to host execution.
func (t *ToolSet) pythonExecSandbox(ctx context.Context, a pythonExecInput, root, script, cwd string, timeoutMS int, opts *SandboxOptions) (actool.Result, error) {
	scriptRel, err := filepath.Rel(root, script)
	if err != nil || scriptRel == "." || scriptRel == ".." ||
		strings.HasPrefix(scriptRel, ".."+string(filepath.Separator)) || filepath.IsAbs(scriptRel) {
		return actool.Errorf("python_exec 脚本路径不在任务目录内，沙箱模式拒绝执行"), nil
	}
	containerScript := path.Join(sandbox.DefaultContainerWorkDir, filepath.ToSlash(scriptRel))
	if strings.TrimSpace(a.Code) != "" {
		// The container runs as a non-root user; make the host-written inline
		// script readable across the bind mount. Named user scripts keep their
		// existing permissions.
		if chmodErr := os.Chmod(script, 0o644); chmodErr != nil {
			return actool.Errorf("设置 python_exec 临时脚本权限失败：" + chmodErr.Error()), nil
		}
	}

	cwdRel := ""
	if rel, relErr := filepath.Rel(root, cwd); relErr != nil || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return actool.Errorf("python_exec cwd 不在任务目录内，沙箱模式拒绝执行"), nil
	} else if rel != "." {
		cwdRel = filepath.ToSlash(rel)
	}

	interpreter := strings.TrimSpace(opts.PythonInterpreter)
	if interpreter == "" {
		interpreter = "python3"
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if opts.Base.Timeout > 0 && timeout > opts.Base.Timeout {
		timeout = opts.Base.Timeout
	}
	if timeout < time.Second {
		return actool.Errorf("python_exec 沙箱超时不能小于 1 秒"), nil
	}

	cfg := opts.Base
	cfg.Name = ""
	cfg.TaskID = pythonExecSandboxTaskID(ctx, root)
	cfg.WorkspaceDir = root
	cfg.ContainerWorkDir = sandbox.DefaultContainerWorkDir
	cfg.WorkSubdir = cwdRel
	cfg.Stdin = a.Stdin
	cfg.Timeout = timeout
	cfg.Command = append([]string{interpreter, containerScript}, a.Args...)
	env := map[string]string{
		"PYTHONUTF8":       "1",
		"PYTHONIOENCODING": "utf-8",
	}
	for k, v := range a.Env {
		env[k] = v
	}
	cfg.Env = env

	runner := opts.Runner
	if runner == nil {
		runner = &sandbox.Runner{}
	}
	output, runErr := runner.Run(ctx, cfg)
	timedOut := errors.Is(runErr, sandbox.ErrTimeout)
	var exitErr *exec.ExitError
	isExit := runErr != nil && errors.As(runErr, &exitErr)
	text := formatPythonExecResult(interpreter, containerScript, int(timeout/time.Millisecond), timedOut, runErr, output, root)
	text = "sandbox: docker\n" + text
	if timedOut || (runErr != nil && !isExit) {
		return actool.Errorf(text), nil
	}
	return actool.Text(text), nil
}

// pythonExecSandboxTaskID resolves the owning task from the run context first
// and falls back to the standard <data>/tasks/<taskID> task directory layout.
func pythonExecSandboxTaskID(ctx context.Context, root string) int64 {
	if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
		return ri.TaskID
	}
	clean := filepath.Clean(root)
	if filepath.Base(filepath.Dir(clean)) != "tasks" {
		return 0
	}
	id, err := strconv.ParseInt(filepath.Base(clean), 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// ensureSharedDirs creates the fixed shared layout used by scripts, executions,
// downloads and evidence. Missing directories are a setup failure here, not a
// per-file surprise later.
func ensureSharedDirs(root string) error {
	for _, sub := range []string{"scripts", "exec", "downloads", "evidence"} {
		if err := os.MkdirAll(filepath.Join(root, "shared", sub), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// CleanupSharedExecDir removes temporary regular files under
// <taskDir>/shared/exec while preserving scripts, downloads, and evidence.
func CleanupSharedExecDir(taskDir string) {
	if strings.TrimSpace(taskDir) == "" {
		return
	}
	execDir := filepath.Join(taskDir, "shared", "exec")
	entries, err := os.ReadDir(execDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		typ := entry.Type()
		if typ == os.ModeIrregular {
			if info, infoErr := entry.Info(); infoErr == nil {
				typ = info.Mode().Type()
			}
		}
		if !typ.IsRegular() {
			continue
		}
		_ = os.Remove(filepath.Join(execDir, entry.Name()))
	}
}

// pythonScriptPath resolves the script to run and returns a cleanup function.
// Inline code gets a per-run file under shared/exec; a named file is resolved
// against the task root and the shared/ subtree and must not escape either.
func pythonScriptPath(root, code, file string) (string, func(), error) {
	if strings.TrimSpace(code) != "" && strings.TrimSpace(file) != "" {
		return "", func() {}, fmt.Errorf("code 与 file 只能传一个")
	}
	if strings.TrimSpace(code) == "" && strings.TrimSpace(file) == "" {
		return "", func() {}, fmt.Errorf("code 或 file 必填")
	}
	if strings.TrimSpace(code) != "" {
		path := filepath.Join(root, "shared", "exec", fmt.Sprintf("py-%d.py", time.Now().UnixNano()))
		if err := os.WriteFile(path, []byte(code), 0o600); err != nil {
			return "", func() {}, fmt.Errorf("写入临时脚本失败：%w", err)
		}
		return path, func() { _ = os.Remove(path) }, nil
	}
	candidates := []string{
		file,
		filepath.Join("shared", file),
	}
	var lastErr error
	for _, candidate := range candidates {
		resolved, err := safeTaskPath(root, candidate)
		if err != nil {
			lastErr = err
			continue
		}
		fi, statErr := os.Stat(resolved)
		if statErr != nil || fi.IsDir() {
			continue
		}
		if err := ensureWithinRoot(root, resolved); err != nil {
			lastErr = err
			continue
		}
		return resolved, func() {}, nil
	}
	if lastErr != nil {
		return "", func() {}, lastErr
	}
	return "", func() {}, fmt.Errorf("脚本不存在：%s（可放在任务目录或 shared/ 下）", file)
}

// safeTaskPath joins rel onto root and rejects anything that resolves outside
// it: absolute paths, parent traversal and drive-relative forms.
func safeTaskPath(root, rel string) (string, error) {
	rel = strings.TrimPrefix(strings.TrimSpace(rel), "artifact:")
	if rel == "" {
		return "", fmt.Errorf("路径为空")
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("只接受任务目录内的相对路径：%s", rel)
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("路径不能超出任务目录：%s", rel)
	}
	full := filepath.Join(root, clean)
	back, err := filepath.Rel(root, full)
	if err != nil || back == ".." || strings.HasPrefix(back, ".."+string(filepath.Separator)) || filepath.IsAbs(back) {
		return "", fmt.Errorf("路径不能超出任务目录：%s", rel)
	}
	return full, nil
}

// ensureWithinRoot resolves symlinks and rejects a target outside root, so a
// link planted inside the task directory cannot be used to run or enter another
// directory.
func ensureWithinRoot(root, target string) error {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		resolvedRoot = root
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("路径通过符号链接指向任务目录之外：%s", target)
	}
	return nil
}

// findPythonInterpreter probes the platform's usual Python 3 launchers in
// priority order. The command is executed directly; no shell is involved.
func findPythonInterpreter() (string, []string, error) {
	var names []string
	if runtime.GOOS == "windows" {
		names = []string{"py", "python", "python3"}
	} else {
		names = []string{"python3", "python"}
	}
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if name == "py" {
			return path, []string{"-3"}, nil
		}
		return path, nil, nil
	}
	return "", nil, fmt.Errorf("未找到 Python 3 解释器：请安装 Python 3 并确保 py、python 或 python3 在 PATH 中可执行")
}

// pythonExecEnvAllowed reports whether one inherited variable belongs to the
// python_exec whitelist. Everything else, including provider keys and the
// platform's own database DSN, stays out of the child process.
var pythonExecEnvWhitelist = []string{
	"PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
	"LANG", "LC_ALL",
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
}

func pythonExecEnvAllowed(key string) bool {
	upper := strings.ToUpper(key)
	if strings.HasPrefix(upper, "PYTHON") {
		return true
	}
	for _, name := range pythonExecEnvWhitelist {
		if upper == name {
			return true
		}
	}
	return false
}

// pythonExecEnv keeps only whitelisted variables, adds the pivot proxy, CA and
// caller overrides, and forces UTF-8 I/O so a Windows console code page cannot
// corrupt non-ASCII output.
func pythonExecEnv(proxy, caPath string, extra map[string]string) []string {
	override := map[string]string{
		"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
	}
	if proxy != "" {
		override["HTTP_PROXY"] = proxy
		override["HTTPS_PROXY"] = proxy
		override["ALL_PROXY"] = proxy
		override["http_proxy"] = proxy
		override["https_proxy"] = proxy
		override["all_proxy"] = proxy
		override["NO_PROXY"] = "localhost,127.0.0.1,::1"
	}
	if caPath != "" {
		override["SSL_CERT_FILE"] = caPath
		override["REQUESTS_CA_BUNDLE"] = caPath
	}
	for k, v := range extra {
		override[k] = v
	}
	overridden := func(key string) bool {
		for name := range override {
			if strings.EqualFold(key, name) {
				return true
			}
		}
		return false
	}
	env := make([]string, 0, len(override)+16)
	seen := make(map[string]bool, len(override)+16)
	for _, entry := range os.Environ() {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		if !pythonExecEnvAllowed(key) || overridden(key) {
			continue
		}
		upper := strings.ToUpper(key)
		if seen[upper] {
			continue
		}
		seen[upper] = true
		env = append(env, entry)
	}
	names := make([]string, 0, len(override))
	for name := range override {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		env = append(env, name+"="+override[name])
	}
	return env
}

// boundedOutput keeps at most limit bytes in memory and silently drops the
// rest, so a chatty script cannot grow the process heap.
type boundedOutput struct {
	buf     bytes.Buffer
	limit   int
	dropped bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if remaining := b.limit - b.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			b.buf.Write(p[:remaining])
			b.dropped = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.dropped = true
	}
	return len(p), nil
}

func (b *boundedOutput) String() string {
	s := b.buf.String()
	if b.dropped {
		s += "\n[output truncated at 1 MiB in memory]"
	}
	return s
}

// formatPythonExecResult renders the run and spills oversized output to
// shared/evidence so read_output can page through it.
func formatPythonExecResult(interpreter, script string, timeout int, timedOut bool, waitErr error, output, root string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "python_exec: %s %s\n", interpreter, script)
	switch {
	case timedOut:
		fmt.Fprintf(&b, "timed_out: true (limit %d ms, process tree reclaimed)\n", timeout)
	case waitErr != nil:
		fmt.Fprintf(&b, "exit: %v\n", waitErr)
	default:
		b.WriteString("exit_code: 0\n")
	}
	inline := output
	if runes := []rune(output); len(runes) > pythonExecInlineRunes {
		inline = string(runes[:pythonExecInlineRunes])
		name := fmt.Sprintf("py-out-%d.log", time.Now().UnixNano())
		artifact := filepath.ToSlash(filepath.Join("shared", "evidence", name))
		full := filepath.Join(root, "shared", "evidence", name)
		if err := os.WriteFile(full, []byte(output), 0o644); err != nil {
			inline += fmt.Sprintf("\n[输出超过 %d 字符，完整内容写入失败：%v]", pythonExecInlineRunes, err)
		} else {
			inline += fmt.Sprintf("\n[输出超过 %d 字符，完整内容见 artifact:%s，请用 read_output 按行读取]", pythonExecInlineRunes, artifact)
		}
	}
	b.WriteString("output:\n")
	b.WriteString(inline)
	return b.String()
}

// strArr builds an array-of-strings schema field.
func strArr(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

// readOutput pages a file line by line under the task root. It never loads the
// whole file: one logical line is buffered at a time, and a line longer than
// 4096 bytes is truncated with a marker while its remainder is consumed.
func (t *ToolSet) readOutput() actool.CoreTool {
	return readTool("read_output", "按行读取任务产物或下载文件（python_exec 的完整输出、http_request 的响应体、downloads/ 下的文件等），从第 1 行开始计数。单行超过 4096 字节会截断并标记，不会报错。file 可带 artifact: 前缀；downloads/ 与 http-*.body 的内容会以不可信输出边界包裹。路径限制在本任务目录内，越界和符号链接逃逸都会被拒绝。",
		obj(map[string]any{
			"file":   str("相对任务目录的文件路径，可带 artifact: 前缀"),
			"offset": intp("起始行号，从 1 开始，默认 1"),
			"lines":  intp("读取行数，默认 100，最大 500"),
		}, "file"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				File   string `json:"file"`
				Offset int    `json:"offset"`
				Lines  int    `json:"lines"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("read_output 参数不是合法 JSON：" + err.Error()), nil
			}
			root := t.taskRoot()
			if root == "" {
				return actool.Errorf("read_output 需要任务工作目录；当前上下文没有任务目录"), nil
			}
			rel := strings.TrimPrefix(strings.TrimSpace(a.File), "artifact:")
			if rel == "" {
				return actool.Errorf("file 必填"), nil
			}
			cleaned := filepath.Clean(filepath.FromSlash(rel))
			if filepath.IsAbs(cleaned) {
				inside, err := filepath.Rel(root, cleaned)
				if err != nil || inside == "." || inside == ".." ||
					strings.HasPrefix(inside, ".."+string(filepath.Separator)) || filepath.IsAbs(inside) {
					return actool.Errorf("file 必须是任务目录内的相对路径"), nil
				}
				rel = inside
			}
			offset := a.Offset
			if offset <= 0 {
				offset = 1
			}
			lines := a.Lines
			if lines <= 0 {
				lines = 100
			}
			if lines > 500 {
				lines = 500
			}

			// os.OpenRoot pins every subsequent open to root: parent components,
			// absolute paths and symlinks resolving outside all fail at open time.
			opened, err := os.OpenRoot(root)
			if err != nil {
				return actool.Errorf("打开任务目录失败：" + err.Error()), nil
			}
			defer opened.Close()
			cleanSlash := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
			if filepath.IsAbs(rel) || cleanSlash == ".." || strings.HasPrefix(cleanSlash, "../") {
				return actool.Errorf("file 必须是任务目录内的相对路径"), nil
			}
			openRel := cleanSlash
			if subdir := t.intentSubdir(root); subdir != "" && !strings.HasPrefix(cleanSlash, subdir+"/") {
				openRel = subdir + "/" + cleanSlash
			}
			f, err := opened.Open(openRel)
			if err != nil && openRel != cleanSlash && errors.Is(err, os.ErrNotExist) {
				openRel = cleanSlash
				f, err = opened.Open(openRel)
			}
			if err != nil {
				return actool.Errorf("读取文件失败（路径越界、符号链接逃逸或文件不存在）：" + err.Error()), nil
			}
			defer f.Close()

			window, lastLine, err := readOutputWindow(f, offset, lines)
			if err != nil {
				return actool.Errorf("读取文件失败：" + err.Error()), nil
			}
			body := strings.Join(window, "\n")
			if isUntrustedArtifactPath(openRel) {
				body = WrapUntrustedOutput(openRel, body)
			}
			if len(window) == 0 {
				return actool.Text(fmt.Sprintf("file: %s\noffset: %d\nlines: 0（文件在起始行之前结束，共 %d 行）", openRel, offset, lastLine)), nil
			}
			return actool.Text(fmt.Sprintf("file: %s\nlines: %d-%d\n\n%s", openRel, offset, offset+len(window)-1, body)), nil
		})
}

// isUntrustedArtifactPath marks response bodies and downloaded files, whose
// content is controlled by the target rather than by the platform.
func isUntrustedArtifactPath(rel string) bool {
	slash := filepath.ToSlash(rel)
	if strings.HasPrefix(slash, "downloads/") || strings.Contains(slash, "/downloads/") {
		return true
	}
	if strings.Contains(slash, "/business-probe/") || strings.HasPrefix(slash, "business-probe/") {
		return true
	}
	if strings.Contains(slash, "/shared/evidence/") || strings.HasPrefix(slash, "shared/evidence/") {
		return true
	}
	base := filepath.Base(slash)
	if ok, _ := filepath.Match("http-*.body", base); ok {
		return true
	}
	if strings.HasPrefix(base, "ssh-stdout-") || strings.HasPrefix(base, "ssh-stderr-") {
		return true
	}
	return false
}

// readOutputWindow streams logical lines until offset+limit is reached.
func readOutputWindow(f io.Reader, offset, limit int) ([]string, int, error) {
	r := bufio.NewReaderSize(f, 64*1024)
	lineNo := 0
	out := make([]string, 0, limit)
	for len(out) < limit {
		line, truncated, err := readLogicalLine(r)
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil && err != io.EOF {
			return nil, lineNo, err
		}
		lineNo++
		if lineNo >= offset {
			text := string(line)
			if truncated {
				text += "...[line truncated]"
			}
			out = append(out, text)
		}
		if err == io.EOF {
			break
		}
	}
	return out, lineNo, nil
}

// readLogicalLine reads one line, keeping at most 4096 bytes and consuming the
// rest of an oversized line up to its newline. Truncation is reported, never an
// error: minified JS routinely has a single megabyte-long line.
func readLogicalLine(r *bufio.Reader) ([]byte, bool, error) {
	const maxLineBytes = 4096
	var line []byte
	truncated := false
	for {
		frag, err := r.ReadSlice('\n')
		if !truncated {
			if len(line)+len(frag) > maxLineBytes {
				if remaining := maxLineBytes - len(line); remaining > 0 {
					line = append(line, frag[:remaining]...)
				}
				truncated = true
			} else {
				line = append(line, frag...)
			}
		}
		switch {
		case err == bufio.ErrBufferFull:
			continue
		case err == io.EOF:
			if len(line) == 0 && !truncated {
				return nil, false, io.EOF
			}
			return trimLineEnding(line), truncated, nil
		case err != nil:
			return trimLineEnding(line), truncated, err
		default:
			return trimLineEnding(line), truncated, nil
		}
	}
}

func trimLineEnding(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	return trimIncompleteRune(line)
}

// trimIncompleteRune drops a trailing partial UTF-8 sequence created by the
// byte-limit cut, so the returned line is valid text.
func trimIncompleteRune(line []byte) []byte {
	for len(line) > 0 && !utf8.Valid(line) {
		line = line[:len(line)-1]
	}
	return line
}
