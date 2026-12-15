package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/crypto/ssh"
)

const (
	sshMaxInlineBytes  = 64 << 10
	sshMaxCaptureBytes = 8 << 20
	sshDefaultTimeout  = 15000
)

func (t *ToolSet) sshExec() actool.CoreTool {
	return writeTool("ssh_exec",
		"用纯 Go SSH客户端在目标上执行一条命令或读取一个文件（<=64KiB预览 +大小 + sha256），支持密码、私钥与 credential_id，可经 pivot复用跳板出口。凭据只从任务账本解密；认证连续失败两次按熔断处理，成功一次标记 ok。输出超过64KiB时完整内容写入 shared/evidence并返回 artifact指针。命令输出的口令不会回显。优先使用 credential_id，明文 password/private_key仅用于兼容且会被脱敏。",
		obj(map[string]any{
			"host":          str("目标主机"),
			"port":          intp("SSH 端口，默认 22"),
			"username":      str("SSH 用户名"),
			"credential_id": idp("任务账本凭据 id（密码或私钥）"),
			"network_zone":  str("可选：本次执行记录使用的网络区（取 graph_overview/credential_matrix 的 network_zone）；认证预算合并同一目标的所有网络区"),
			"password":      str("密码（可选，优先使用credential_id；明文参数仅用于兼容且会被脱敏）"),
			"private_key":   str("私钥PEM（可选，优先使用credential_id；明文参数仅用于兼容且会被脱敏）"),
			"command":       str("执行的命令；与 read_file 二选一"),
			"read_file":     str("读取的文件路径；与 command 二选一"),
			"pivot":         str("跳板名称（可选）"),
			"timeout_ms":    intp("连接与命令超时毫秒数，默认 15000"),
		}, "host", "username"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a sshExecInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("ssh_exec参数不是合法 JSON：" + err.Error()), nil
			}
			return t.runSSHExec(ctx, a, nil)
		})
}

// sshExecInput is shared by ssh_exec and the structured post-exploitation
// actions (ssh_file_write, ssh_process) that reuse its authentication,
// credential injection, pivot routing, timeout and egress path.
type sshExecInput struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Username     string `json:"username"`
	CredentialID int64  `json:"credential_id"`
	NetworkZone  string `json:"network_zone"`
	Password     string `json:"password"`
	PrivateKey   string `json:"private_key"`
	Command      string `json:"command"`
	ReadFile     string `json:"read_file"`
	Pivot        string `json:"pivot"`
	TimeoutMS    int    `json:"timeout_ms"`
}

// runSSHExec is the single SSH execution path: credential breaker, attempt
// reservation, egress check, pivot dial, handshake, control-point registration,
// settlement and command execution. stdin, when non-nil, is fed to the remote
// command so a structured action can transfer file content without embedding it
// in the command line.
func (t *ToolSet) runSSHExec(ctx context.Context, a sshExecInput, stdin []byte) (result actool.Result, resultErr error) {
	zone, err := db.NormalizeTaskNetworkZone(t.taskID, a.NetworkZone)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	a.NetworkZone = zone
	host, port, err := hostPort(a.Host, a.Port, 22)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	username := strings.TrimSpace(a.Username)
	if username == "" {
		return actool.Errorf("username 不能为空"), nil
	}
	if (strings.TrimSpace(a.Command) == "") == (strings.TrimSpace(a.ReadFile) == "") {
		return actool.Errorf("command 与 read_file 必须二选一"), nil
	}
	password, privateKey := a.Password, []byte(a.PrivateKey)
	if a.CredentialID > 0 {
		if t.creds == nil {
			return actool.Errorf("读取凭据需要任务凭据服务；当前运行未配置"), nil
		}
		blocked, why, berr := t.creds.CheckBreaker(t.taskID, a.CredentialID, time.Now())
		if berr != nil {
			return actool.Errorf("检查凭据熔断状态失败：" + berr.Error()), nil
		}
		if !blocked {
			return actool.Errorf("凭据已熔断：" + why), nil
		}
		secret, _, derr := t.creds.Decrypt(t.taskID, a.CredentialID)
		if derr != nil {
			return actool.Errorf("解密凭据失败：" + derr.Error()), nil
		}
		if strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN") {
			privateKey = []byte(secret)
			password = ""
		} else {
			password = secret
		}
	}
	if password == "" && len(privateKey) == 0 {
		return actool.Errorf("缺少认证信息：提供 credential_id、password 或 private_key"), nil
	}
	var budget *credentialAttemptBudget
	if a.CredentialID > 0 {
		var berr error
		budget, berr = t.reserveCredentialAttempt(a.CredentialID, username, host, port, "ssh", a.NetworkZone)
		if berr != nil {
			return actool.Errorf(berr.Error()), nil
		}
		defer func() { result = budget.abandonResult(result) }()
	}
	pivotName := strings.TrimSpace(a.Pivot)
	if err := t.checkEgress(ctx, pivotName, host, port, ""); err != nil {
		// The credential was not sent; local policy refusal is not an
		// authentication attempt.
		return actool.Errorf("ssh_exec 被出站检查拒绝：" + err.Error()), nil
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = sshDefaultTimeout * time.Millisecond
	}
	if timeout > 5*time.Minute {
		timeout = 5 * time.Minute
	}
	auth, aerr := sshAuthMethods(password, privateKey)
	if aerr != nil {
		return actool.Errorf("私钥解析失败：" + aerr.Error()), nil
	}
	client, _, allowedMethods, err := t.sshClient(ctx, pivotName, host, port, username, timeout, auth)
	if err != nil {
		status, detail := classifySSHFailureWithMethods(err, allowedMethods, password != "", len(privateKey) > 0)
		if serr := budget.settle(status, sshAttemptErrorKind(status), detail, !failedBeforeAuth(err)); serr != nil {
			return actool.Errorf("SSH 连接失败：" + err.Error() + "；" + serr.Error()), nil
		}
		return actool.Errorf("SSH 连接失败：" + err.Error()), nil
	}
	defer client.Close()

	out := map[string]any{"host": host, "port": port, "username": username}
	if a.CredentialID > 0 {
		out["credential_id"] = a.CredentialID
	}
	// The handshake already authenticated. Register the entry and record
	// the outcome before running the command so a failing command does not
	// hide a proven credential.
	reg, regErr := t.registerControlPoint(controlPoint{
		Kind: "ssh", Host: host, Port: port, Service: "ssh", Username: username,
		Privilege: "user", Pivot: pivotName, PivotEpoch: t.pivotInstanceEpoch(pivotName),
		Fingerprint: sshEntryFingerprint(username, host, port), Note: "SSH 认证成功",
		CredentialID: a.CredentialID,
	})
	if regErr != nil {
		log.Printf("[control] SSH 立足点登记失败 task_id=%d host=%s port=%d: %v", t.taskID, host, port, regErr)
		out["foothold_registered"] = false
		out["foothold_error"] = regErr.Error()
	} else {
		out["foothold_registered"] = true
		out["foothold_id"] = reg.FootholdID
		out["network_zone"] = reg.NetworkZone
		if reg.ViaFootholdID > 0 {
			out["via_foothold_id"] = reg.ViaFootholdID
		}
		applyControlPointCapability(out, reg)
	}
	if a.CredentialID > 0 {
		if serr := budget.settle(db.AttemptOK, "", "", true); serr != nil {
			return actool.Errorf("SSH 认证已成功但结果未记录：" + serr.Error()), nil
		}
		out["credential_health"] = "ok"
	}

	if cmd := strings.TrimSpace(a.Command); cmd != "" {
		res := sshRunInput(ctx, client, cmd, stdin, timeout)
		out["command"] = cmd
		out["stdout"] = boundedSSHText(t, "ssh-stdout", res.Stdout, res.StdoutOver)
		if strings.TrimSpace(res.Stderr) != "" {
			out["stderr"] = boundedSSHText(t, "ssh-stderr", res.Stderr, res.StderrOver)
		}
		out["exit_code"] = res.ExitCode
		if res.Err != nil {
			out["error"] = res.Err.Error()
		}
	} else {
		fileInfo, ferr := sshReadFile(ctx, client, strings.TrimSpace(a.ReadFile), timeout)
		if ferr != nil {
			return actool.Errorf("读取远端文件失败：" + ferr.Error()), nil
		}
		for k, v := range fileInfo {
			out[k] = v
		}
	}
	return jsonResult(out)
}

func sshAuthMethods(password string, privateKey []byte) ([]ssh.AuthMethod, error) {
	auth := make([]ssh.AuthMethod, 0, 2)
	if password != "" {
		answered := false
		auth = append(auth, ssh.Password(password), ssh.KeyboardInteractive(
			func(_, _ string, questions []string, _ []bool) ([]string, error) {
				if len(questions) != 1 || answered {
					return nil, fmt.Errorf("keyboard-interactive 仅允许回答一次口令提示")
				}
				answered = true
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = password
				}
				return answers, nil
			}))
	}
	if len(privateKey) > 0 {
		signer, err := ssh.ParsePrivateKey(privateKey)
		if err != nil {
			return nil, &sshLocalAuthError{err: err}
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	return auth, nil
}

// sshLocalAuthError marks a secret that could not be turned into an SSH auth
// method locally. No packet reached the target, so the reserved attempt is
// refunded instead of counted as an authentication attempt.
type sshLocalAuthError struct{ err error }

func (e *sshLocalAuthError) Error() string { return e.err.Error() }
func (e *sshLocalAuthError) Unwrap() error { return e.err }

// sshDialError marks a failure before the SSH transport connected. The
// credential was never sent, so the caller refunds the reserved attempt.
type sshDialError struct {
	addr string
	err  error
}

func (e *sshDialError) Error() string { return fmt.Sprintf("拨号 %s 失败：%v", e.addr, e.err) }
func (e *sshDialError) Unwrap() error { return e.err }

func (t *ToolSet) sshClient(ctx context.Context, pivotName, host string, port int, username string, timeout time.Duration, auth []ssh.AuthMethod) (*ssh.Client, string, []string, error) {
	addr := fmt.Sprintf("%s:%d", host, port)
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := t.dialTarget(dialCtx, pivotName, "tcp", addr, "")
	if err != nil {
		return nil, "", nil, &sshDialError{addr: addr, err: err}
	}
	var allowedMethods []string
	chosen := false
	cfg := &ssh.ClientConfig{
		User:            username,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // 内网一次性目标，无法预置已知主机
		Timeout:         timeout,
		AuthCallback: func(actx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			allowedMethods = append([]string(nil), actx.AllowedMethods...)
			if chosen {
				return nil, nil
			}
			chosen = true
			if len(auth) >= 2 {
				if containsAuthMethod(allowedMethods, "password") {
					return auth[0], nil
				}
				if containsAuthMethod(allowedMethods, "keyboard-interactive") {
					return auth[1], nil
				}
			}
			if len(auth)%2 == 1 && containsAuthMethod(allowedMethods, "publickey") {
				return auth[len(auth)-1], nil
			}
			return nil, nil
		},
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, "", nil, &sshDialError{addr: addr, err: fmt.Errorf("设置握手超时失败：%w", err)}
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, "", allowedMethods, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil && !errors.Is(err, net.ErrClosed) {
		sshConn.Close()
		return nil, "", allowedMethods, fmt.Errorf("清除握手超时失败：%w", err)
	}
	return ssh.NewClient(sshConn, chans, reqs), addr, allowedMethods, nil
}

// sshCommandOutput is one command run. Over marks a stream that hit the
// in-memory capture limit; the caller spills the captured text to evidence.
type sshCommandOutput struct {
	Stdout     string
	StdoutOver bool
	Stderr     string
	StderrOver bool
	ExitCode   int
	Err        error
}

func sshRun(ctx context.Context, client *ssh.Client, command string, timeout time.Duration) sshCommandOutput {
	return sshRunInput(ctx, client, command, nil, timeout)
}

// sshRunInput runs one command and optionally streams input to its stdin. The
// stdin path lets ssh_file_write transfer content without putting it in the
// command line, which is limited by the SSH maximum packet size.
func sshRunInput(ctx context.Context, client *ssh.Client, command string, input []byte, timeout time.Duration) sshCommandOutput {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	type sessionResult struct {
		session *ssh.Session
		err     error
	}
	sessionCh := make(chan sessionResult, 1)
	go func() {
		session, err := client.NewSession()
		sessionCh <- sessionResult{session: session, err: err}
	}()
	discardSession := func() {
		go func() {
			res := <-sessionCh
			if res.session != nil {
				_ = res.session.Close()
			}
		}()
	}
	var session *ssh.Session
	select {
	case <-ctx.Done():
		client.Close()
		discardSession()
		return sshCommandOutput{ExitCode: -1, Err: ctx.Err()}
	case <-timer.C:
		client.Close()
		discardSession()
		return sshCommandOutput{ExitCode: -1, Err: fmt.Errorf("建立SSH会话超时（%s）", timeout)}
	case res := <-sessionCh:
		if res.err != nil {
			return sshCommandOutput{ExitCode: -1, Err: res.err}
		}
		session = res.session
	}
	defer session.Close()
	var stdout, stderr boundedBuffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if input != nil {
		session.Stdin = bytes.NewReader(input)
	}
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	output := func(exitCode int, err error) sshCommandOutput {
		return sshCommandOutput{
			Stdout: stdout.String(), StdoutOver: stdout.Overflow(),
			Stderr: stderr.String(), StderrOver: stderr.Overflow(),
			ExitCode: exitCode, Err: err,
		}
	}
	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		client.Close()
		return output(-1, ctx.Err())
	case <-timer.C:
		_ = session.Signal(ssh.SIGKILL)
		client.Close()
		return output(-1, fmt.Errorf("命令超时（%s）", timeout))
	case err := <-done:
		if err != nil {
			if exitErr, ok := err.(*ssh.ExitError); ok {
				return output(exitErr.ExitStatus(), nil)
			}
			return output(-1, err)
		}
		return output(0, nil)
	}
}

func sshReadFile(ctx context.Context, client *ssh.Client, path string, timeout time.Duration) (map[string]any, error) {
	quoted := shellSingleQuote(path)
	out := map[string]any{"read_file": path}
	if size := sshRun(ctx, client, "wc -c < "+quoted, timeout); size.Err == nil {
		out["size"] = strings.TrimSpace(size.Stdout)
	}
	if sha := sshRun(ctx, client, "sha256sum -- "+quoted+"\x202>/dev/null | awk '{print $1}'", timeout); sha.Err == nil {
		if digest := strings.TrimSpace(sha.Stdout); digest != "" {
			out["sha256"] = digest
		}
	}
	head := sshRun(ctx, client, "head -c\x2065537 -- "+quoted, timeout)
	if head.Err != nil {
		return nil, head.Err
	}
	if strings.TrimSpace(head.Stderr) != "" {
		return nil, fmt.Errorf("%s", strings.TrimSpace(head.Stderr))
	}
	preview := head.Stdout
	if len(preview) > sshMaxInlineBytes {
		out["preview"] = preview[:sshMaxInlineBytes]
		out["preview_truncated"] = true
		out["sha256_of_preview"] = sha256Hex([]byte(preview[:sshMaxInlineBytes]))
	} else {
		out["preview"] = preview
	}
	return out, nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type boundedBuffer struct {
	mu   sync.Mutex
	buf  strings.Builder
	max  int
	over bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		b.max = sshMaxCaptureBytes
	}
	room := b.max - b.buf.Len()
	switch {
	case room <= 0:
		b.over = true
	case len(p) > room:
		b.buf.Write(p[:room])
		b.over = true
	default:
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *boundedBuffer) Overflow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.over
}

// boundedSSHText returns inline text or spills the captured payload to the
// task's shared evidence directory and returns an artifact pointer. Over means
// the capture limit dropped the tail; the marker states that explicitly.
func boundedSSHText(t *ToolSet, name, text string, over bool) string {
	if !over && len(text) <= sshMaxInlineBytes {
		return text
	}
	inline := string(trimIncompleteRune([]byte(text[:sshMaxInlineBytes])))
	note := ""
	if over {
		note = fmt.Sprintf("（内存上限%d字节，超出部分未捕获）", sshMaxCaptureBytes)
	}
	if path := t.writeIntranetArtifact(name, []byte(text)); path != "" {
		return inline + "\n[output truncated" + note + "; artifact:" + path + "]"
	}
	return inline + "\n[output truncated" + note + "]"
}

func (t *ToolSet) writeIntranetArtifact(name string, data []byte) string {
	root := t.taskRoot()
	if root == "" {
		return ""
	}
	dir := filepath.Join(root, "shared", "evidence")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	file := filepath.Join(dir, fmt.Sprintf("%s-%d.txt", name, time.Now().UnixNano()))
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return ""
	}
	if rel, err := filepath.Rel(root, file); err == nil {
		return filepath.ToSlash(rel)
	}
	return file
}
