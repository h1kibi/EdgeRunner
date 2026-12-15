package pivot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

var (
	chiselLookPath     = exec.LookPath
	chiselReadyTimeout = 10 * time.Second
)

const (
	chiselOutputLimit      = 16 * 1024
	chiselErrorOutputLimit = 2048
)

// ParseChiselServer 校验并解析 chisel server URL，返回主机名与端口。
// 仅接受 http/https，默认端口分别为 80/443；拒绝控制字符、用户信息、
// 查询参数、片段与非法主机或端口。
func ParseChiselServer(raw string) (string, int, error) {
	server, err := parseChiselServer(raw)
	if err != nil {
		return "", 0, err
	}
	return server.host, server.port, nil
}

type chiselServerInfo struct {
	url    *url.URL
	scheme string
	host   string
	port   int
}

func parseChiselServer(raw string) (chiselServerInfo, error) {
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return chiselServerInfo{}, errors.New("chisel_server 不能包含控制字符")
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		return chiselServerInfo{}, errors.New("chisel_server 不能为空")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return chiselServerInfo{}, fmt.Errorf("chisel_server 无效：%w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return chiselServerInfo{}, errors.New("chisel_server 必须使用 http 或 https")
	}
	if parsed.User != nil {
		return chiselServerInfo{}, errors.New("chisel_server 不允许包含用户信息，请使用 user 与 credential_id")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return chiselServerInfo{}, errors.New("chisel_server 不允许包含查询参数或片段")
	}
	host := parsed.Hostname()
	if host == "" {
		return chiselServerInfo{}, errors.New("chisel_server 缺少主机名")
	}
	if !validChiselHost(host) {
		return chiselServerInfo{}, fmt.Errorf("chisel_server 主机名无效：%q", host)
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return chiselServerInfo{}, errors.New("chisel_server 端口无效")
	}
	port := 0
	if rawPort := parsed.Port(); rawPort != "" {
		parsedPort, perr := strconv.Atoi(rawPort)
		if perr != nil || parsedPort < 1 || parsedPort > 65535 {
			return chiselServerInfo{}, fmt.Errorf("chisel_server 端口无效：%q", rawPort)
		}
		port = parsedPort
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return chiselServerInfo{url: parsed, scheme: scheme, host: host, port: port}, nil
}

func validChiselHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' {
			continue
		}
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

func validateChiselFingerprint(raw string) (string, error) {
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", errors.New("chisel_fingerprint 不能包含空白或控制字符")
	}
	fingerprint := strings.TrimSpace(raw)
	if fingerprint == "" {
		return "", nil
	}
	if strings.IndexFunc(fingerprint, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", errors.New("chisel_fingerprint 不能包含空白或控制字符")
	}
	if len(fingerprint) > 256 {
		return "", errors.New("chisel_fingerprint 过长")
	}
	return fingerprint, nil
}

func chiselCredentials(spec Spec, auth Auth) (string, string, error) {
	if len(auth.PrivateKey) > 0 {
		return "", "", errors.New("Chisel 仅支持密码认证，不支持私钥")
	}
	user := strings.TrimSpace(spec.User)
	password := auth.Password
	if user == "" && password == "" {
		return "", "", nil
	}
	if user == "" {
		return "", "", errors.New("Chisel 认证缺少 user")
	}
	if password == "" {
		return "", "", errors.New("Chisel 认证缺少密码，请通过 credential_id 提供")
	}
	if strings.ContainsAny(user, ":\x00\r\n") {
		return "", "", errors.New("Chisel 用户名不能包含冒号或控制字符")
	}
	if strings.IndexFunc(password, func(r rune) bool { return r == 0 || r == '\r' || r == '\n' }) >= 0 {
		return "", "", errors.New("Chisel 密码不能包含换行或空字符")
	}
	return user, password, nil
}

type chiselOutput struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (o *chiselOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	remaining := o.limit - o.buf.Len()
	if remaining > 0 {
		if len(p) <= remaining {
			_, _ = o.buf.Write(p)
		} else {
			_, _ = o.buf.Write(p[:remaining])
			o.truncated = true
		}
	} else if len(p) > 0 {
		o.truncated = true
	}
	return len(p), nil
}

func (o *chiselOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	text := o.buf.String()
	if o.truncated {
		text += "\n...(输出已截断)"
	}
	return text
}

type chiselDriver struct {
	localAddr  string
	cmd        *exec.Cmd
	exited     chan struct{}
	output     *chiselOutput
	redactions []string
	dialer     proxy.ContextDialer

	mu        sync.Mutex
	waitErr   error
	closed    bool
	closeOnce sync.Once
}

func newChiselDriver(ctx context.Context, spec Spec, auth Auth, parent *Session) (*chiselDriver, error) {
	server, err := parseChiselServer(spec.ChiselServer)
	if err != nil {
		return nil, localErrorf("%s", err.Error())
	}
	user, password, err := chiselCredentials(spec, auth)
	if err != nil {
		return nil, localErrorf("%s", err.Error())
	}
	fingerprint, err := validateChiselFingerprint(spec.ChiselFingerprint)
	if err != nil {
		return nil, localErrorf("%s", err.Error())
	}
	path, err := chiselLookPath("chisel")
	if err != nil {
		return nil, localErrorf("未找到 chisel 可执行文件，请先安装 chisel：%v", err)
	}

	serverURL := strings.TrimSpace(spec.ChiselServer)
	var sni string
	dialAddr := strings.TrimSpace(spec.DialAddr)
	if dialAddr != "" {
		dialHost, dialPort, derr := splitChiselDialAddr(dialAddr)
		if derr != nil {
			return nil, localErrorf("%s", derr.Error())
		}
		if server.scheme == "https" && !strings.EqualFold(server.host, dialHost) && net.ParseIP(server.host) == nil {
			sni = server.host
		}
		rewritten := *server.url
		rewritten.Host = net.JoinHostPort(dialHost, dialPort)
		serverURL = rewritten.String()
	} else if parent != nil && net.ParseIP(server.host) == nil {
		return nil, localErrorf("经上级跳板连接 chisel 时必须先将服务端地址解析为已检查 IP")
	}

	localPort, err := allocateLocalPort()
	if err != nil {
		return nil, localErrorf("分配 chisel 本地 SOCKS 端口失败：%v", err)
	}
	localAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))

	args := []string{"client", "--max-retry-count", "1"}
	if fingerprint != "" {
		args = append(args, "--fingerprint", fingerprint)
	}
	if sni != "" {
		args = append(args, "--sni", sni)
	}
	redactions := make([]string, 0, 4)
	if user != "" && password != "" {
		authValue := user + ":" + password
		redactions = append(redactions, authValue, password)
	}
	if parent != nil {
		proxyURL := strings.TrimSpace(parent.ExternalProxyURL())
		if proxyURL == "" {
			return nil, localErrorf("上级跳板缺少可用的 SOCKS5 代理地址")
		}
		args = append(args, "--proxy", proxyURL)
		redactions = append(redactions, proxyURL)
	}
	args = append(args, serverURL, net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))+":socks")

	output := &chiselOutput{limit: chiselOutputLimit}
	cmd := exec.Command(path, args...)
	cmd.Env = chiselEnv(os.Environ(), user, password)
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return nil, localErrorf("启动 chisel client 失败：%v", err)
	}
	exited := make(chan struct{})
	driver := &chiselDriver{
		localAddr:  localAddr,
		cmd:        cmd,
		exited:     exited,
		output:     output,
		redactions: redactions,
	}
	go func() {
		waitErr := cmd.Wait()
		driver.mu.Lock()
		driver.waitErr = waitErr
		driver.mu.Unlock()
		close(exited)
	}()
	if err := driver.waitReady(ctx); err != nil {
		return nil, err
	}
	dialer, err := proxy.SOCKS5("tcp", localAddr, nil, proxy.Direct)
	if err != nil {
		driver.stopProcess()
		return nil, localErrorf("创建 chisel 本地 SOCKS 客户端失败：%v", err)
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		driver.stopProcess()
		return nil, localErrorf("chisel 本地 SOCKS 客户端不支持上下文取消")
	}
	driver.dialer = contextDialer
	return driver, nil
}

func splitChiselDialAddr(addr string) (string, string, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", "", fmt.Errorf("chisel 入口拨号地址无效：%v", err)
	}
	port, perr := strconv.Atoi(portText)
	if perr != nil || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("chisel 入口拨号端口无效：%q", portText)
	}
	if host == "" || strings.IndexFunc(host, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", "", fmt.Errorf("chisel 入口拨号主机无效：%q", host)
	}
	return host, portText, nil
}

func allocateLocalPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := 0
	if addr, ok := listener.Addr().(*net.TCPAddr); ok {
		port = addr.Port
	}
	_ = listener.Close()
	if port <= 0 {
		return 0, errors.New("未取得有效本地端口")
	}
	return port, nil
}

func chiselEnv(base []string, user, password string) []string {
	env := make([]string, 0, len(base)+1)
	for _, entry := range base {
		name := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			name = entry[:index]
		}
		if strings.EqualFold(name, "AUTH") {
			continue
		}
		env = append(env, entry)
	}
	if user != "" && password != "" {
		env = append(env, "AUTH="+user+":"+password)
	}
	return env
}

func (d *chiselDriver) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(chiselReadyTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	portReady := false
	var lastPortErr error
	for {
		select {
		case <-d.exited:
			return d.startupExitError()
		default:
		}
		output := d.output.String()
		if strings.Contains(output, "Authentication failed") || strings.Contains(output, "unable to authenticate") {
			d.stopProcess()
			return localErrorf("Chisel 认证失败：%s", d.errorOutput())
		}
		if !portReady {
			conn, err := net.DialTimeout("tcp", d.localAddr, 100*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				portReady = true
			} else {
				lastPortErr = err
			}
		}
		if portReady && chiselClientConnected(output) {
			return nil
		}
		if !time.Now().Before(deadline) {
			d.stopProcess()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return localErrorf("等待 chisel 连接就绪超时：%v", ctxErr)
			}
			if detail := d.errorOutput(); detail != "" {
				return localErrorf("等待 chisel 本地 SOCKS 连接就绪超时：%s", detail)
			}
			if lastPortErr != nil {
				return localErrorf("等待 chisel 本地 SOCKS 端口就绪超时：%v", lastPortErr)
			}
			return localErrorf("等待 chisel 本地 SOCKS 连接就绪超时")
		}
		select {
		case <-ctx.Done():
			d.stopProcess()
			return localErrorf("等待 chisel 连接就绪超时：%v", ctx.Err())
		case <-d.exited:
			return d.startupExitError()
		case <-ticker.C:
		}
	}
}

func chiselClientConnected(output string) bool {
	return strings.Contains(output, "client: Connected")
}

func (d *chiselDriver) startupExitError() error {
	if detail := d.errorOutput(); detail != "" {
		return localErrorf("chisel client 启动失败：%s", detail)
	}
	d.mu.Lock()
	waitErr := d.waitErr
	d.mu.Unlock()
	if waitErr != nil {
		return localErrorf("chisel client 提前退出：%v", waitErr)
	}
	return localErrorf("chisel client 提前退出")
}

func (d *chiselDriver) errorOutput() string {
	if d == nil || d.output == nil {
		return ""
	}
	text := d.output.String()
	for _, secret := range d.redactions {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	runes := []rune(text)
	if len(runes) > chiselErrorOutputLimit {
		text = string(runes[:chiselErrorOutputLimit]) + "…(已截断)"
	}
	return text
}

func (d *chiselDriver) stopProcess() {
	if d == nil {
		return
	}
	if d.cmd != nil && d.cmd.Process != nil {
		_ = d.cmd.Process.Kill()
	}
	if d.exited != nil {
		<-d.exited
	}
}

func (d *chiselDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d == nil || d.dialer == nil {
		return nil, errors.New("chisel 通道未建立")
	}
	select {
	case <-d.exited:
		return nil, fmt.Errorf("chisel 进程已退出：%s", d.exitDetail())
	default:
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, errors.New("chisel 通道已关闭")
	}
	conn, err := d.dialer.DialContext(ctx, network, addr)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
			return nil, &connectionRefusedError{err: err}
		}
		return nil, err
	}
	return conn, nil
}

func (d *chiselDriver) Healthy(ctx context.Context) error {
	if d == nil {
		return errors.New("chisel 驱动为空")
	}
	select {
	case <-d.exited:
		return fmt.Errorf("chisel 进程已退出：%s", d.exitDetail())
	default:
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return errors.New("chisel 通道已关闭")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", d.localAddr)
	if err != nil {
		return fmt.Errorf("chisel 本地 SOCKS 端口不可用：%w", err)
	}
	_ = conn.Close()
	select {
	case <-d.exited:
		return fmt.Errorf("chisel 进程已退出：%s", d.exitDetail())
	default:
	}
	return nil
}

func (d *chiselDriver) exitDetail() string {
	d.mu.Lock()
	waitErr := d.waitErr
	d.mu.Unlock()
	if detail := d.errorOutput(); detail != "" {
		return detail
	}
	if waitErr != nil {
		return waitErr.Error()
	}
	return "已退出"
}

func (d *chiselDriver) MaxConcurrency() int { return 16 }

func (d *chiselDriver) Capabilities() DriverCapabilities {
	return DriverCapabilities{
		HealthStatus:      HealthAlive,
		TransportMode:     ModeChisel,
		SupportsStreaming: new(true),
		HealthDetail:      "Chisel SOCKS5 隧道",
	}
}

func (d *chiselDriver) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		d.stopProcess()
	})
	return nil
}
