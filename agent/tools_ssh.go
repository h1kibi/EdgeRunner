package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/crypto/ssh"
)

const (
	sshMaxInlineBytes = 64 << 10
	sshDefaultTimeout = 15000
)

func (t *ToolSet) sshExec() actool.CoreTool {
	return writeTool("ssh_exec",
		"用纯 Go SSH 客户端在目标上执行一条命令或读取一个文件（<=64KiB 预览 + 大小 + sha256），支持密码、私钥与 credential_id，可经 pivot 复用跳板出口。凭据只从任务账本解密；认证连续失败两次按熔断处理，成功一次标记 ok。输出不包含口令。",
		obj(map[string]any{
			"host":          str("目标主机"),
			"port":          intp("SSH 端口，默认 22"),
			"username":      str("SSH 用户名"),
			"credential_id": idp("任务账本凭据 id（密码或私钥）"),
			"password":      str("密码（可选，优先使用 credential_id）"),
			"private_key":   str("私钥 PEM（可选，优先使用 credential_id）"),
			"command":       str("执行的命令；与 read_file 二选一"),
			"read_file":     str("读取的文件路径；与 command 二选一"),
			"pivot":         str("跳板名称（可选）"),
			"timeout_ms":    intp("连接与命令超时毫秒数，默认 15000"),
		}, "host", "username"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host         string `json:"host"`
				Port         int    `json:"port"`
				Username     string `json:"username"`
				CredentialID int64  `json:"credential_id"`
				Password     string `json:"password"`
				PrivateKey   string `json:"private_key"`
				Command      string `json:"command"`
				ReadFile     string `json:"read_file"`
				Pivot        string `json:"pivot"`
				TimeoutMS    int    `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("ssh_exec 参数不是合法 JSON：" + err.Error()), nil
			}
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
			pivotName := strings.TrimSpace(a.Pivot)
			if err := t.checkEgress(pivotName, host, port, ""); err != nil {
				t.recordCredentialOutcome(a.CredentialID, host, port, "ssh", db.AttemptNetErr, err.Error())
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
				t.recordCredentialOutcome(a.CredentialID, host, port, "ssh", status, detail)
				return actool.Errorf("SSH 连接失败：" + err.Error()), nil
			}
			defer client.Close()

			out := map[string]any{"host": host, "port": port, "username": username}
			if a.CredentialID > 0 {
				out["credential_id"] = a.CredentialID
			}
			if cmd := strings.TrimSpace(a.Command); cmd != "" {
				stdout, stderr, exitCode, runErr := sshRun(ctx, client, cmd, timeout)
				out["command"] = cmd
				out["stdout"] = boundedSSHText(t, "ssh-stdout", stdout)
				if strings.TrimSpace(stderr) != "" {
					out["stderr"] = boundedSSHText(t, "ssh-stderr", stderr)
				}
				out["exit_code"] = exitCode
				if runErr != nil {
					out["error"] = runErr.Error()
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
			if a.CredentialID > 0 {
				t.recordCredentialOutcome(a.CredentialID, host, port, "ssh", db.AttemptOK, "")
				out["credential_health"] = "ok"
			}
			return jsonResult(out)
		})
}

func sshAuthMethods(password string, privateKey []byte) ([]ssh.AuthMethod, error) {
	auth := make([]ssh.AuthMethod, 0, 2)
	if password != "" {
		auth = append(auth, ssh.Password(password), ssh.KeyboardInteractive(
			func(_, _ string, questions []string, _ []bool) ([]string, error) {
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
			return nil, err
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	return auth, nil
}

func (t *ToolSet) sshClient(ctx context.Context, pivotName, host string, port int, username string, timeout time.Duration, auth []ssh.AuthMethod) (*ssh.Client, string, []string, error) {
	addr := fmt.Sprintf("%s:%d", host, port)
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := t.dialTarget(dialCtx, pivotName, "tcp", addr)
	if err != nil {
		return nil, "", nil, fmt.Errorf("拨号 %s 失败：%w", addr, err)
	}
	var allowedMethods []string
	cfg := &ssh.ClientConfig{
		User: username, Auth: auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // 内网一次性目标，无法预置已知主机
		Timeout:         timeout,
		AuthCallback: func(actx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			allowedMethods = append([]string(nil), actx.AllowedMethods...)
			return nil, nil
		},
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, "", allowedMethods, err
	}
	return ssh.NewClient(sshConn, chans, reqs), addr, allowedMethods, nil
}

func looksLikeAuthFailure(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unable to authenticate") ||
		strings.Contains(msg, "no supported methods") ||
		strings.Contains(msg, "permission denied")
}

func sshRun(ctx context.Context, client *ssh.Client, command string, timeout time.Duration) (string, string, int, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", "", -1, err
	}
	defer session.Close()
	var stdout, stderr boundedBuffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return stdout.String(), stderr.String(), -1, ctx.Err()
	case <-time.After(timeout):
		_ = session.Signal(ssh.SIGKILL)
		return stdout.String(), stderr.String(), -1, fmt.Errorf("命令超时（%s）", timeout)
	case err := <-done:
		exitCode := 0
		if err != nil {
			if exitErr, ok := err.(*ssh.ExitError); ok {
				exitCode = exitErr.ExitStatus()
				return stdout.String(), stderr.String(), exitCode, nil
			}
			return stdout.String(), stderr.String(), -1, err
		}
		return stdout.String(), stderr.String(), exitCode, nil
	}
}

func sshReadFile(ctx context.Context, client *ssh.Client, path string, timeout time.Duration) (map[string]any, error) {
	quoted := shellSingleQuote(path)
	out := map[string]any{"read_file": path}
	if sizeOut, _, _, err := sshRun(ctx, client, "wc -c < "+quoted, timeout); err == nil {
		out["size"] = strings.TrimSpace(sizeOut)
	}
	if shaOut, _, _, err := sshRun(ctx, client, "sha256sum -- "+quoted+" 2>/dev/null | awk '{print $1}'", timeout); err == nil {
		if sha := strings.TrimSpace(shaOut); sha != "" {
			out["sha256"] = sha
		}
	}
	preview, stderr, _, err := sshRun(ctx, client, "head -c 65537 -- "+quoted, timeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(stderr) != "" {
		return nil, fmt.Errorf("%s", strings.TrimSpace(stderr))
	}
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
	buf  strings.Builder
	max  int
	over bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.max <= 0 {
		b.max = sshMaxInlineBytes
	}
	if b.buf.Len() < b.max {
		room := b.max - b.buf.Len()
		if room > len(p) {
			room = len(p)
		}
		b.buf.Write(p[:room])
	}
	if b.buf.Len() >= b.max {
		b.over = true
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string { return b.buf.String() }

// boundedSSHText returns inline text or spills the full payload to the task's
// shared evidence directory and returns an artifact pointer.
func boundedSSHText(t *ToolSet, name, text string) string {
	if len(text) <= sshMaxInlineBytes {
		return text
	}
	if path := t.writeIntranetArtifact(name, []byte(text)); path != "" {
		return text[:sshMaxInlineBytes] + "\n[output truncated; artifact:" + path + "]"
	}
	return text[:sshMaxInlineBytes] + "\n[output truncated]"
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
		return rel
	}
	return file
}
