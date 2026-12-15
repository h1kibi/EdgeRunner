package pivot

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

var (
	neoregLookPath     = exec.LookPath
	neoregReadyTimeout = 10 * time.Second
)

// ParseNeoregURL 校验 Neo-reGeorg 隧道脚本 URL，返回主机名与端口。
// 仅接受 http/https，默认端口分别为 80/443；拒绝控制字符、用户信息、
// 查询参数、片段与非法主机或端口。
func ParseNeoregURL(raw string) (string, int, error) {
	entry, err := parseNeoregURL(raw)
	if err != nil {
		return "", 0, err
	}
	return entry.host, entry.port, nil
}

// ValidateNeoregKey 校验 Neo-reGeorg -k key，返回不含控制字符的错误。
func ValidateNeoregKey(raw string) error {
	_, err := neoregKey(raw)
	return err
}

type neoregEntry struct {
	url  *url.URL
	host string
	port int
}

func parseNeoregURL(raw string) (neoregEntry, error) {
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return neoregEntry{}, errors.New("bridge_url 不能包含控制字符")
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		return neoregEntry{}, errors.New("Neo-reGeorg 跳板必须填写 bridge_url")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return neoregEntry{}, fmt.Errorf("bridge_url 无效：%w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return neoregEntry{}, errors.New("bridge_url 必须使用 http 或 https")
	}
	if parsed.User != nil {
		return neoregEntry{}, errors.New("bridge_url 不允许包含用户信息")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return neoregEntry{}, errors.New("bridge_url 不允许包含查询参数或片段")
	}
	host := parsed.Hostname()
	if host == "" {
		return neoregEntry{}, errors.New("bridge_url 缺少主机名")
	}
	if !validChiselHost(host) {
		return neoregEntry{}, fmt.Errorf("bridge_url 主机名无效：%q", host)
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return neoregEntry{}, errors.New("bridge_url 端口无效")
	}
	port := 0
	if rawPort := parsed.Port(); rawPort != "" {
		parsedPort, perr := strconv.Atoi(rawPort)
		if perr != nil || parsedPort < 1 || parsedPort > 65535 {
			return neoregEntry{}, fmt.Errorf("bridge_url 端口无效：%q", rawPort)
		}
		port = parsedPort
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return neoregEntry{url: parsed, host: host, port: port}, nil
}

func neoregKey(raw string) (string, error) {
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", errors.New("bridge_token 不能包含换行或控制字符")
	}
	key := strings.TrimSpace(raw)
	if key == "" {
		return "", errors.New("Neo-reGeorg 跳板必须填写 bridge_token（隧道脚本 key）")
	}
	if len(key) > 256 {
		return "", errors.New("bridge_token 过长")
	}
	return key, nil
}

type neoregDriver struct {
	localAddr  string
	cmd        *exec.Cmd
	tree       *neoregProcessTree
	exited     chan struct{}
	output     *chiselOutput
	redactions []string
	dialer     proxy.ContextDialer

	mu        sync.Mutex
	waitErr   error
	closed    bool
	closeOnce sync.Once
}

func newNeoregDriver(ctx context.Context, spec Spec, parent *Session) (*neoregDriver, error) {
	entry, err := parseNeoregURL(spec.BridgeURL)
	if err != nil {
		return nil, localErrorf("%s", err.Error())
	}
	key, err := neoregKey(spec.BridgeToken)
	if err != nil {
		return nil, localErrorf("%s", err.Error())
	}
	targetURL := strings.TrimSpace(spec.BridgeURL)
	hostHeader := ""
	dialAddr := strings.TrimSpace(spec.DialAddr)
	if dialAddr != "" {
		dialHost, dialPort, derr := splitNeoregDialAddr(dialAddr)
		if derr != nil {
			return nil, localErrorf("%s", derr.Error())
		}
		rewritten := *entry.url
		rewritten.Host = net.JoinHostPort(dialHost, dialPort)
		targetURL = rewritten.String()
		if !strings.EqualFold(entry.url.Host, rewritten.Host) {
			hostHeader = entry.url.Host
		}
	} else if net.ParseIP(entry.host) == nil {
		return nil, localErrorf("neoreg 入口域名必须先经出站检查解析为 IP（缺少 DialAddr）")
	}
	path, err := neoregLookPath("neoreg.py")
	if err != nil {
		return nil, localErrorf("未找到 neoreg.py 可执行文件，请先安装 Neo-reGeorg：%v", err)
	}

	localPort, err := allocateLocalPort()
	if err != nil {
		return nil, localErrorf("分配 neoreg 本地 SOCKS 端口失败：%v", err)
	}
	localAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))

	args := []string{"-u", targetURL, "-k", key, "-l", "127.0.0.1", "-p", strconv.Itoa(localPort), "--max-retry", "1"}
	if hostHeader != "" {
		args = append(args, "-H", "Host: "+hostHeader)
	}
	redactions := []string{key}
	if parent != nil {
		proxyURL := strings.TrimSpace(parent.ExternalProxyURL())
		if proxyURL == "" {
			return nil, localErrorf("上级跳板缺少可用的 SOCKS5 代理地址")
		}
		args = append(args, "-x", proxyURL)
		redactions = append(redactions, proxyURL)
		if parsed, perr := url.Parse(proxyURL); perr == nil && parsed.User != nil {
			if token, ok := parsed.User.Password(); ok && token != "" {
				redactions = append(redactions, token)
			}
		}
	}

	output := &chiselOutput{limit: chiselOutputLimit}
	cmd := exec.Command(path, args...)
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return nil, localErrorf("启动 neoreg.py 失败：%v", err)
	}
	exited := make(chan struct{})
	driver := &neoregDriver{
		localAddr:  localAddr,
		cmd:        cmd,
		tree:       attachNeoregProcessTree(cmd.Process.Pid),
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
		return nil, localErrorf("创建 neoreg 本地 SOCKS 客户端失败：%v", err)
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		driver.stopProcess()
		return nil, localErrorf("neoreg 本地 SOCKS 客户端不支持上下文取消")
	}
	driver.dialer = contextDialer
	return driver, nil
}

func splitNeoregDialAddr(addr string) (string, string, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", "", fmt.Errorf("neoreg 入口拨号地址无效：%v", err)
	}
	port, perr := strconv.Atoi(portText)
	if perr != nil || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("neoreg 入口拨号端口无效：%q", portText)
	}
	if host == "" || net.ParseIP(host) == nil {
		return "", "", fmt.Errorf("neoreg 入口拨号地址必须是已检查 IP：%q", host)
	}
	return host, portText, nil
}

func (d *neoregDriver) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(neoregReadyTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	var lastPortErr error
	for {
		select {
		case <-d.exited:
			return d.startupExitError()
		default:
		}
		conn, err := net.DialTimeout("tcp", d.localAddr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			select {
			case <-d.exited:
				return d.startupExitError()
			default:
				return nil
			}
		}
		lastPortErr = err
		if !time.Now().Before(deadline) {
			d.stopProcess()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return localErrorf("等待 neoreg.py 本地 SOCKS 就绪超时：%v", ctxErr)
			}
			if detail := d.errorOutput(); detail != "" {
				return localErrorf("等待 neoreg.py 本地 SOCKS 就绪超时：%s", detail)
			}
			if lastPortErr != nil {
				return localErrorf("等待 neoreg.py 本地 SOCKS 端口就绪超时：%v", lastPortErr)
			}
			return localErrorf("等待 neoreg.py 本地 SOCKS 就绪超时")
		}
		select {
		case <-ctx.Done():
			d.stopProcess()
			return localErrorf("等待 neoreg.py 本地 SOCKS 就绪超时：%v", ctx.Err())
		case <-d.exited:
			return d.startupExitError()
		case <-ticker.C:
		}
	}
}

func (d *neoregDriver) startupExitError() error {
	if detail := d.errorOutput(); detail != "" {
		return localErrorf("neoreg.py 启动失败：%s", detail)
	}
	d.mu.Lock()
	waitErr := d.waitErr
	d.mu.Unlock()
	if waitErr != nil {
		return localErrorf("neoreg.py 提前退出：%v", waitErr)
	}
	return localErrorf("neoreg.py 提前退出")
}

func (d *neoregDriver) errorOutput() string {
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

func (d *neoregDriver) stopProcess() {
	if d == nil {
		return
	}
	if d.tree != nil {
		d.tree.kill(d.cmd)
	} else if d.cmd != nil && d.cmd.Process != nil {
		_ = d.cmd.Process.Kill()
	}
	if d.exited != nil {
		<-d.exited
	}
	if d.tree != nil {
		d.tree.close()
		d.tree = nil
	}
}

func (d *neoregDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d == nil || d.dialer == nil {
		return nil, errors.New("neoreg 通道未建立")
	}
	select {
	case <-d.exited:
		return nil, fmt.Errorf("neoreg 进程已退出：%s", d.exitDetail())
	default:
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, errors.New("neoreg 通道已关闭")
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

func (d *neoregDriver) Healthy(ctx context.Context) error {
	if d == nil {
		return errors.New("neoreg 驱动为空")
	}
	select {
	case <-d.exited:
		return fmt.Errorf("neoreg 进程已退出：%s", d.exitDetail())
	default:
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return errors.New("neoreg 通道已关闭")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", d.localAddr)
	if err != nil {
		return fmt.Errorf("neoreg 本地 SOCKS 端口不可用：%w", err)
	}
	_ = conn.Close()
	select {
	case <-d.exited:
		return fmt.Errorf("neoreg 进程已退出：%s", d.exitDetail())
	default:
	}
	return nil
}

func (d *neoregDriver) exitDetail() string {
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

func (d *neoregDriver) MaxConcurrency() int { return 16 }

func (d *neoregDriver) Capabilities() DriverCapabilities {
	return DriverCapabilities{
		HealthStatus:      HealthAlive,
		TransportMode:     ModeNeoreg,
		SupportsStreaming: new(true),
		HealthDetail:      "Neo-reGeorg SOCKS5 隧道",
	}
}

func (d *neoregDriver) Close() error {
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
