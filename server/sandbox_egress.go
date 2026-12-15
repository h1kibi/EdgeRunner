package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/internal/egressproxy"
	"github.com/Autumn-27/artex/internal/sandbox"
)

const defaultSandboxProxyIdleTimeout = 30 * time.Minute

// sandboxTaskProxyManager owns one authenticated, default-deny egress proxy per
// task. Proxies are started lazily and closed after an idle period.
type sandboxTaskProxyManager struct {
	m           *Manager
	idleTimeout time.Duration
	now         func() time.Time
	loadCIDRs   func(taskID int64) ([]string, error)
	resolver    egressproxy.ResolveFunc
	dialer      egressproxy.Dialer
	listenAddr  string
	logf        func(format string, args ...any)

	mu      sync.Mutex
	entries map[int64]*sandboxTaskProxy
	closed  bool
}

type sandboxTaskProxy struct {
	taskID    int64
	proxy     *egressproxy.Proxy
	cancel    context.CancelFunc
	auditFile *os.File
	url       string
	active    int
	lastUsed  time.Time
	idleTimer *time.Timer
	closed    bool
	closeOnce sync.Once
}

func newSandboxTaskProxyManager(m *Manager) *sandboxTaskProxyManager {
	return &sandboxTaskProxyManager{
		m:           m,
		idleTimeout: defaultSandboxProxyIdleTimeout,
		now:         time.Now,
		listenAddr:  "0.0.0.0:0",
		entries:     make(map[int64]*sandboxTaskProxy),
	}
}

func (p *sandboxTaskProxyManager) loadTaskCIDRs(taskID int64) ([]string, error) {
	if p.loadCIDRs != nil {
		return p.loadCIDRs(taskID)
	}
	if p.m == nil || p.m.pg == nil {
		return nil, errors.New("任务授权范围存储不可用")
	}
	cidrs, err := p.m.pg.ListTaskAuthorizedCIDRs(taskID)
	if err != nil {
		return nil, fmt.Errorf("读取任务授权范围失败: %w", err)
	}
	out := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		if cidr == nil {
			continue
		}
		if text := cidr.String(); text != "" {
			out = append(out, text)
		}
	}
	return out, nil
}

func (p *sandboxTaskProxyManager) nowTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *sandboxTaskProxyManager) idle() time.Duration {
	if p.idleTimeout <= 0 {
		return defaultSandboxProxyIdleTimeout
	}
	return p.idleTimeout
}

func (p *sandboxTaskProxyManager) logLine(format string, args ...any) {
	if p.logf != nil {
		p.logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (p *sandboxTaskProxyManager) start(taskID int64) (*sandboxTaskProxy, error) {
	cidrs, err := p.loadTaskCIDRs(taskID)
	if err != nil {
		return nil, err
	}
	policy, err := egressproxy.NewPolicy(egressproxy.PolicyConfig{AllowedCIDRs: cidrs})
	if err != nil {
		return nil, fmt.Errorf("构造任务出站策略失败: %w", err)
	}
	if p.m == nil || strings.TrimSpace(p.m.dir) == "" {
		return nil, errors.New("数据目录未配置")
	}
	auditDir := filepath.Join(p.m.dir, "egress-proxy")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建审计目录失败: %w", err)
	}
	_ = os.Chmod(auditDir, 0o700)
	auditPath := filepath.Join(auditDir, fmt.Sprintf("task-%d.jsonl", taskID))
	auditFile, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开审计文件失败: %w", err)
	}
	_ = auditFile.Chmod(0o600)

	authUser, err := randomHex(16)
	if err != nil {
		_ = auditFile.Close()
		return nil, errors.New("生成代理凭据失败")
	}
	authPass, err := randomHex(32)
	if err != nil {
		_ = auditFile.Close()
		return nil, errors.New("生成代理凭据失败")
	}

	listenAddr := strings.TrimSpace(p.listenAddr)
	if listenAddr == "" {
		listenAddr = "0.0.0.0:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = auditFile.Close()
		return nil, fmt.Errorf("监听任务代理失败: %w", err)
	}
	proxy, err := egressproxy.NewProxy(egressproxy.ProxyOptions{
		Policy:   policy,
		Resolver: p.resolver,
		Dialer:   p.dialer,
		Audit:    egressproxy.NewAuditWriter(auditFile),
		Clock:    p.now,
		Listener: ln,
		AuthUser: authUser,
		AuthPass: authPass,
		Logf:     p.logLine,
	})
	if err != nil {
		_ = ln.Close()
		_ = auditFile.Close()
		return nil, fmt.Errorf("初始化任务代理失败: %w", err)
	}
	port := 0
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		port = addr.Port
	}
	if port <= 0 {
		_, portStr, splitErr := net.SplitHostPort(ln.Addr().String())
		if splitErr == nil {
			port, _ = strconv.Atoi(portStr)
		}
	}
	if port <= 0 {
		_ = proxy.Close()
		_ = auditFile.Close()
		return nil, errors.New("任务代理端口无效")
	}
	u := url.URL{
		Scheme: "http",
		User:   url.UserPassword(authUser, authPass),
		Host:   net.JoinHostPort("host.docker.internal", strconv.Itoa(port)),
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		if serveErr := proxy.Serve(ctx); serveErr != nil {
			p.logLine("[sandbox-egress] task %d 代理退出: %v", taskID, serveErr)
		}
	}()
	return &sandboxTaskProxy{
		taskID:    taskID,
		proxy:     proxy,
		cancel:    cancel,
		auditFile: auditFile,
		url:       u.String(),
		active:    1,
		lastUsed:  p.nowTime(),
	}, nil
}

// Acquire returns the authenticated proxy URL for taskID and a release function
// that must be called when the sandbox run finishes.
func (p *sandboxTaskProxyManager) Acquire(taskID int64) (string, func(), error) {
	if taskID <= 0 {
		return "", nil, errors.New("任务 ID 无效")
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return "", nil, errors.New("出站代理管理器已关闭")
	}
	if p.entries == nil {
		p.entries = make(map[int64]*sandboxTaskProxy)
	}
	if entry, ok := p.entries[taskID]; ok && !entry.closed {
		if entry.idleTimer != nil {
			entry.idleTimer.Stop()
			entry.idleTimer = nil
		}
		entry.active++
		entry.lastUsed = p.nowTime()
		proxyURL := entry.url
		p.mu.Unlock()
		return proxyURL, p.releaseFunc(entry), nil
	}
	entry, err := p.start(taskID)
	if err != nil {
		p.mu.Unlock()
		return "", nil, err
	}
	p.entries[taskID] = entry
	proxyURL := entry.url
	p.mu.Unlock()
	return proxyURL, p.releaseFunc(entry), nil
}

func (p *sandboxTaskProxyManager) releaseFunc(entry *sandboxTaskProxy) func() {
	var once sync.Once
	return func() {
		once.Do(func() { p.release(entry) })
	}
}

func (p *sandboxTaskProxyManager) release(entry *sandboxTaskProxy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry.closed {
		return
	}
	if entry.active > 0 {
		entry.active--
	}
	if entry.active > 0 {
		return
	}
	entry.lastUsed = p.nowTime()
	if entry.idleTimer != nil {
		entry.idleTimer.Stop()
	}
	entry.idleTimer = time.AfterFunc(p.idle(), func() { p.expire(entry) })
}

func (p *sandboxTaskProxyManager) expire(entry *sandboxTaskProxy) {
	p.mu.Lock()
	if p.closed || entry.closed || entry.active > 0 {
		p.mu.Unlock()
		return
	}
	entry.closed = true
	entry.idleTimer = nil
	if p.entries[entry.taskID] == entry {
		delete(p.entries, entry.taskID)
	}
	p.mu.Unlock()
	entry.shutdown()
}

func (entry *sandboxTaskProxy) shutdown() {
	entry.closeOnce.Do(func() {
		if entry.cancel != nil {
			entry.cancel()
		}
		if entry.proxy != nil {
			_ = entry.proxy.Close()
			entry.proxy.Wait()
		}
		if entry.auditFile != nil {
			_ = entry.auditFile.Close()
		}
	})
}

func (p *sandboxTaskProxyManager) entryCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// Close stops every task proxy and closes its audit file.
func (p *sandboxTaskProxyManager) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	entries := make([]*sandboxTaskProxy, 0, len(p.entries))
	for id, entry := range p.entries {
		entry.closed = true
		if entry.idleTimer != nil {
			entry.idleTimer.Stop()
			entry.idleTimer = nil
		}
		entries = append(entries, entry)
		delete(p.entries, id)
	}
	p.mu.Unlock()
	for _, entry := range entries {
		entry.shutdown()
	}
}

type sandboxProxyExecutor struct {
	base    sandbox.Executor
	proxies *sandboxTaskProxyManager
}

func (e *sandboxProxyExecutor) Run(ctx context.Context, cfg sandbox.Config) (string, error) {
	if e == nil || e.base == nil {
		return "", errors.New("沙箱执行器未初始化")
	}
	if e.proxies == nil {
		return "", errors.New("沙箱出站代理管理器未初始化")
	}
	if cfg.TaskID <= 0 {
		return "", errors.New("沙箱出站代理需要当前任务 ID（taskID > 0），已拒绝执行")
	}
	proxyURL, release, err := e.proxies.Acquire(cfg.TaskID)
	if err != nil {
		return "", fmt.Errorf("沙箱出站代理启动失败：%w", err)
	}
	defer release()
	cfg.ProxyURL = proxyURL
	return e.base.Run(ctx, cfg)
}

func sandboxNeedsTaskProxy(settings config.SandboxSettings) bool {
	return settings.Enabled() && settings.Network != "none" && strings.TrimSpace(settings.ProxyURL) == ""
}

// applySandboxTaskProxy wraps the sandbox runner with per-task egress proxy
// injection only when the operator explicitly enabled Docker sandbox on a
// non-none network without an explicit proxy_url.
func applySandboxTaskProxy(m *Manager, settings config.SandboxSettings, runner sandbox.Executor) (sandbox.Executor, *sandboxTaskProxyManager) {
	if !sandboxNeedsTaskProxy(settings) {
		return runner, nil
	}
	pm := newSandboxTaskProxyManager(m)
	return &sandboxProxyExecutor{base: runner, proxies: pm}, pm
}
