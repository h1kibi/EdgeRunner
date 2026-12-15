// Package pivot 提供任务级跳板会话、回环 SOCKS5 入口与通道驱动。
package pivot

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

const (
	ModeSSH         = "ssh"
	ModeHTTPBridge  = "http_bridge"
	ModePortForward = "port_forward"
	ModeChisel      = "chisel"
	ModeNeoreg      = "neoreg"
	// ModeAuto 只用于 pivot_open：按可用输入依次尝试 ssh、http_bridge、port_forward。
	ModeAuto = "auto"

	// DefaultIdleTimeout 控制无连接会话的回收时间；30 分钟与意图的默认执行周期对齐。
	DefaultIdleTimeout = 30 * time.Minute
	// DegradedFailureThreshold 是通道传输故障的连续次数阈值。
	DegradedFailureThreshold = 3

	// HealthAlive 表示通道健康检查通过且能力已实测。
	HealthAlive = "alive"
	// HealthCapabilityUnverified 表示健康接口有响应，但流式能力尚未端到端验证。
	HealthCapabilityUnverified = "capability_unverified"
	// HealthDegraded 表示运行期连续传输故障。
	HealthDegraded = "degraded"
)

// ErrSessionNotFound identifies a close with no currently registered session.
var ErrSessionNotFound = errors.New("跳板不存在")

// CloseReasonIdleTimeout identifies an idle session reclaimed by the manager.
const CloseReasonIdleTimeout = "idle_timeout"

// DriverCapabilities 描述通道驱动报告的运行能力。SupportsStreaming 为 nil 表示
// 尚未验证；false 表示已验证不支持流式长连接。
type DriverCapabilities struct {
	HealthStatus      string
	TransportMode     string
	SupportsStreaming *bool
	HealthDetail      string
	EntryFingerprint  string
}

// CapabilityReporter 由能够报告能力状态的驱动实现。
type CapabilityReporter interface {
	Capabilities() DriverCapabilities
}

// CapabilityMarker 由能在真实隧道验证后更新能力状态的驱动实现。
type CapabilityMarker interface {
	MarkVerified(streaming bool)
}

// Spec 描述一次跳板会话的建立参数。
type Spec struct {
	Name       string
	Mode       string // ssh | http_bridge | port_forward | chisel | neoreg
	ViaPivot   string
	Host       string
	Port       int
	User       string
	Credential int64
	LoginURL   string // 预设凭据的目标绑定；空 = 仅允许当前任务已授权的私网与同族资产
	// BridgeURL 是 HTTP 桥接地址或 Neo-reGeorg 上传后的隧道脚本 URL；
	// BridgeToken 是桥接令牌或 Neo-reGeorg -k key。ModeNeoreg 复用这两个字段。
	BridgeURL   string
	BridgeToken string
	BridgeLang  string // php | jsp | aspx | node | python
	BridgeMode  string // full | half | oneshot；空值默认 full
	// ChiselServer 是目标侧 chisel server 的 http/https 地址。
	ChiselServer string
	// ChiselFingerprint 是可选的服务端公钥指纹，用于校验外链隧道服务端。
	ChiselFingerprint string
	TargetHint        string
	// DialAddr is the checked host:port the driver dials. Empty means Host:Port
	// (or the bridge URL host). Host stays the identity used for registration,
	// fingerprints and SSH host-key checks; this pins the socket to an address
	// the outbound policy already inspected.
	DialAddr string
}

// Driver 是通道驱动接口。DialContext 的 addr 应为已检查的 IP:port；
// 调用方先用 Guard 解析并核验，远端解析的域名会被 SOCKS5 前检查拒绝。
type Driver interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Healthy(ctx context.Context) error
	MaxConcurrency() int
	Close() error
}

// Auth 保存 SSH 密码或私钥。
type Auth struct {
	Password   string
	PrivateKey []byte
}

// TargetStats 记录单个目标的存活连接与字节统计。
type TargetStats struct {
	Active      int    `json:"active"`
	Connections uint64 `json:"connections"`
	BytesUp     uint64 `json:"bytes_up"`
	BytesDown   uint64 `json:"bytes_down"`
}

// Stats 是会话维度的连接统计。
type Stats struct {
	Accepted                  uint64                 `json:"accepted"`
	RejectedAuth              uint64                 `json:"rejected_auth"`
	Denied                    uint64                 `json:"denied"`
	Failed                    uint64                 `json:"failed"`
	ActiveConnections         int                    `json:"active_connections"`
	TotalConnections          uint64                 `json:"total_connections"`
	BytesUp                   uint64                 `json:"bytes_up"`
	BytesDown                 uint64                 `json:"bytes_down"`
	ConsecutiveTunnelFailures int                    `json:"consecutive_tunnel_failures"`
	Degraded                  bool                   `json:"degraded"`
	Targets                   map[string]TargetStats `json:"targets"`
}

// Session 是已建立的跳板会话快照。
type Session struct {
	ID        int64
	Index     int
	Name      string
	Mode      string
	ViaPivot  string
	LocalURL  string
	StartedAt time.Time
	Healthy   bool
	RTT       time.Duration

	// HealthStatus / TransportMode / SupportsStreaming / HealthDetail 如实描述
	// 已验证的能力；未验证的流式能力以 nil 表示，不等同于不可用。
	HealthStatus      string
	TransportMode     string
	SupportsStreaming *bool
	HealthDetail      string
	// EntryFingerprint hashes the entry identity material (bridge URL/token for
	// HTTP, host/port/user for SSH) so a re-uploaded or rebuilt entry with a new
	// token creates a new instance instead of reusing a stale foothold.
	EntryFingerprint string

	port  int
	token string
	rt    *sessionRuntime
}

// InternalProxyURL 返回供内部 Go 客户端使用的 socks5 地址。
func (s *Session) InternalProxyURL() string {
	if s == nil {
		return ""
	}
	return "socks5://artex:" + s.token + "@127.0.0.1:" + strconv.Itoa(s.port)
}

// ExternalProxyURL 返回供外部 CLI 使用的 socks5 地址。使用 socks5（而不是
// socks5h）让客户端在本地解析域名，SOCKS5 服务端看到的才是实际拨号地址；
// 远端解析无法在连接前核验，服务端已拒绝域名目标。
func (s *Session) ExternalProxyURL() string {
	if s == nil {
		return ""
	}
	return "socks5://artex:" + s.token + "@127.0.0.1:" + strconv.Itoa(s.port)
}

// Stats 返回会话当前统计快照。
func (s *Session) Stats() Stats {
	if s == nil || s.rt == nil {
		return Stats{Targets: map[string]TargetStats{}}
	}
	return s.rt.snapshot()
}

// IsHealthy reports the session's current transport state.
func (s *Session) IsHealthy() bool {
	return s != nil && s.rt != nil && s.rt.healthyState()
}

// Driver 返回会话底层驱动，用于健康检查或批量探测扩展。
func (s *Session) Driver() Driver {
	if s == nil || s.rt == nil {
		return nil
	}
	return s.rt.driver
}

// Config 保存 Manager 的出站检查规则与凭据来源。
type Config struct {
	TaskID             int64
	Guard              *egress.Guard
	BlockRules         []db.AssetInterceptRule
	AllowRules         []db.AssetInterceptRule
	AutoPivotScope     bool
	PivotCloudMetadata bool

	// CredentialLoader 按任务凭据编号解出认证信息。
	CredentialLoader func(ctx context.Context, id int64) (Auth, error)
	// HostKeys 保存 (host,port) 到公钥的首次记录。nil 时创建内存存储。
	HostKeys *HostKeyStore
	// InsecureHostKeys 显式关闭跳板公钥校验。
	InsecureHostKeys bool
	// OnDegraded 在连续传输故障达到阈值时调用一次。
	OnDegraded func(Session)
	// OnClosed records revocation after the transport has been closed.
	OnClosed func(name string, epoch int64, reason string) error
	// IdleTimeout 覆盖默认空闲回收时间。
	IdleTimeout time.Duration
	// Now 供测试替换时钟。
	Now func() time.Time
}

// LocalError marks a pivot-open failure caused by local configuration or
// registration. TargetContacted distinguishes a failure before any target
// connection from one after the target was reached, so credential accounting
// does not treat either as an authentication rejection.
type LocalError struct {
	err       error
	contacted bool
}

func (e *LocalError) Error() string         { return e.err.Error() }
func (e *LocalError) Unwrap() error         { return e.err }
func (e *LocalError) TargetContacted() bool { return e.contacted }

func localErrorf(format string, args ...any) error {
	return &LocalError{err: fmt.Errorf(format, args...)}
}

func postContactLocalErrorf(format string, args ...any) error {
	return &LocalError{err: fmt.Errorf(format, args...), contacted: true}
}

// Manager 在进程内管理任务的全部跳板会话。
type Manager struct {
	cfg Config

	mu       sync.Mutex
	sessions map[string]*Session
	order    []*Session
	nextID   int64
	nextIdx  int64
	closed   bool

	factory       func(spec Spec) (Driver, error)
	customFactory bool

	done     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	now      func() time.Time
}

// NewManager 创建管理器并启动空闲会话回收协程。
func NewManager(cfg Config) *Manager {
	if cfg.Guard == nil {
		cfg.Guard = egress.NewGuard()
	}
	if cfg.HostKeys == nil {
		cfg.HostKeys = NewHostKeyStore("")
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	m := &Manager{
		cfg:      cfg,
		sessions: make(map[string]*Session),
		done:     make(chan struct{}),
		now:      now,
	}
	m.factory = m.defaultFactory
	m.wg.Add(1)
	go m.reapLoop()
	return m
}

// SetDriverFactory 替换驱动构造逻辑，供集成测试注入本地通道。
func (m *Manager) SetDriverFactory(fn func(spec Spec) (Driver, error)) {
	if fn == nil {
		m.factory = m.defaultFactory
		m.customFactory = false
		return
	}
	m.factory = fn
	m.customFactory = true
}

// Guard 返回出站保护实例。
func (m *Manager) Guard() *egress.Guard { return m.cfg.Guard }

// Open 按 Spec 与任务凭据建立会话。
func (m *Manager) Open(ctx context.Context, spec Spec) (*Session, error) {
	auth := Auth{}
	if spec.Credential > 0 {
		if m.cfg.CredentialLoader == nil {
			return nil, errors.New("未配置任务凭据读取器")
		}
		loaded, err := m.cfg.CredentialLoader(ctx, spec.Credential)
		if err != nil {
			return nil, fmt.Errorf("读取任务凭据失败：%w", err)
		}
		auth = loaded
	}
	return m.OpenWithAuth(ctx, spec, auth)
}

// OpenWithAuth 使用显式认证信息建立会话。
func hashFingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func entryFingerprint(spec Spec) string {
	parts := []string{
		spec.Mode, spec.ViaPivot, spec.Host, strconv.Itoa(spec.Port), spec.User,
		spec.BridgeURL, spec.BridgeToken, spec.BridgeLang, spec.TargetHint,
	}
	if spec.Mode == ModeChisel {
		parts = append(parts, spec.ChiselServer, spec.ChiselFingerprint)
	}
	return hashFingerprint(parts...)
}

func (m *Manager) OpenWithAuth(ctx context.Context, spec Spec, auth Auth) (*Session, error) {
	if spec.Name == "" {
		return nil, localErrorf("跳板名称不能为空")
	}
	switch spec.Mode {
	case ModeSSH:
		if spec.Host == "" || spec.Port <= 0 || spec.User == "" {
			return nil, localErrorf("SSH 跳板必须填写 host、port 与 user")
		}
		if auth.Password == "" && len(auth.PrivateKey) == 0 {
			return nil, localErrorf("SSH 跳板缺少密码或私钥")
		}
	case ModeHTTPBridge:
		if spec.BridgeURL == "" {
			return nil, localErrorf("HTTP 桥接必须填写 bridge_url")
		}
	case ModePortForward:
		if spec.Host == "" || spec.Port <= 0 {
			return nil, localErrorf("端口转发必须填写 host 与 port")
		}
	case ModeChisel:
		if strings.TrimSpace(spec.ChiselServer) == "" {
			return nil, localErrorf("Chisel 跳板必须填写 chisel_server")
		}
		if _, err := parseChiselServer(spec.ChiselServer); err != nil {
			return nil, localErrorf("%s", err.Error())
		}
		if _, err := validateChiselFingerprint(spec.ChiselFingerprint); err != nil {
			return nil, localErrorf("%s", err.Error())
		}
		if _, _, err := chiselCredentials(spec, auth); err != nil {
			return nil, localErrorf("%s", err.Error())
		}
	case ModeNeoreg:
		if _, err := parseNeoregURL(spec.BridgeURL); err != nil {
			return nil, localErrorf("%s", err.Error())
		}
		if _, err := neoregKey(spec.BridgeToken); err != nil {
			return nil, localErrorf("%s", err.Error())
		}
	default:
		return nil, localErrorf("不支持的跳板模式：%s", spec.Mode)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, localErrorf("跳板管理器已关闭")
	}
	if _, exists := m.sessions[spec.Name]; exists {
		m.mu.Unlock()
		return nil, localErrorf("跳板名称已存在：%s", spec.Name)
	}
	m.mu.Unlock()

	var parent *Session
	if spec.ViaPivot != "" {
		var ok bool
		parent, ok = m.Get(spec.ViaPivot)
		if !ok {
			return nil, localErrorf("上级跳板不存在：%s", spec.ViaPivot)
		}
	}

	driver, err := m.buildDriver(ctx, spec, auth, parent)
	if err != nil {
		return nil, err
	}

	healthCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	start := m.now()
	healthErr := driver.Healthy(healthCtx)
	rtt := m.now().Sub(start)
	cancel()
	if healthErr != nil {
		_ = driver.Close()
		return nil, fmt.Errorf("跳板健康检查失败：%w", healthErr)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = driver.Close()
		return nil, postContactLocalErrorf("创建回环监听失败：%w", err)
	}
	token, err := randomToken(24)
	if err != nil {
		_ = listener.Close()
		_ = driver.Close()
		return nil, postContactLocalErrorf("生成回环口令失败：%w", err)
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		_ = driver.Close()
		return nil, postContactLocalErrorf("回环监听地址类型异常")
	}

	rt := newSessionRuntime(driver, token, m.cfg.OnDegraded)
	caps := sessionCapabilities(driver, spec)
	healthy := spec.Mode == ModeSSH || spec.Mode == ModePortForward || spec.Mode == ModeChisel || spec.Mode == ModeNeoreg
	sess := &Session{
		ID:        atomic.AddInt64(&m.nextID, 1),
		Index:     int(atomic.AddInt64(&m.nextIdx, 1)),
		Name:      spec.Name,
		Mode:      spec.Mode,
		ViaPivot:  spec.ViaPivot,
		LocalURL:  "socks5://" + addr.String(),
		StartedAt: m.now(),
		Healthy:   healthy,
		RTT:       rtt,

		HealthStatus:      caps.HealthStatus,
		TransportMode:     caps.TransportMode,
		SupportsStreaming: caps.SupportsStreaming,
		HealthDetail:      caps.HealthDetail,
		EntryFingerprint:  firstNonEmpty(caps.EntryFingerprint, entryFingerprint(spec)),

		port:  addr.Port,
		token: token,
		rt:    rt,
	}
	rt.session = sess
	rt.manager = m
	rt.listener = listener

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = listener.Close()
		_ = driver.Close()
		return nil, postContactLocalErrorf("跳板管理器已关闭")
	}
	if _, exists := m.sessions[spec.Name]; exists {
		m.mu.Unlock()
		_ = listener.Close()
		_ = driver.Close()
		return nil, postContactLocalErrorf("跳板名称已存在：%s", spec.Name)
	}
	m.sessions[spec.Name] = sess
	m.order = append(m.order, sess)
	m.mu.Unlock()
	go rt.serve()

	return sess, nil
}

func sessionCapabilities(driver Driver, spec Spec) DriverCapabilities {
	if reporter, ok := driver.(CapabilityReporter); ok {
		return reporter.Capabilities()
	}
	switch spec.Mode {
	case ModeSSH, ModePortForward, ModeChisel, ModeNeoreg:
		return DriverCapabilities{
			HealthStatus:      HealthAlive,
			TransportMode:     spec.Mode,
			SupportsStreaming: new(true),
		}
	}
	return DriverCapabilities{}
}

func (m *Manager) buildDriver(ctx context.Context, spec Spec, auth Auth, parent *Session) (Driver, error) {
	if m.customFactory {
		return m.factory(spec)
	}
	switch spec.Mode {
	case ModeSSH:
		return newSSHDriver(ctx, spec, auth, parent, m.cfg)
	case ModeHTTPBridge:
		return newHTTPBridgeDriver(ctx, spec, parent)
	case ModePortForward:
		return newPortForwardDriver(spec, parent)
	case ModeChisel:
		return newChiselDriver(ctx, spec, auth, parent)
	case ModeNeoreg:
		return newNeoregDriver(ctx, spec, parent)
	default:
		return nil, fmt.Errorf("不支持的跳板模式：%s", spec.Mode)
	}
}

func (m *Manager) defaultFactory(spec Spec) (Driver, error) {
	return nil, errors.New("缺少认证信息，无法构造驱动")
}

// ActivePorts returns the loopback ports currently held by live sessions. The
// guard uses it to permit exactly those platform-created endpoints.
func (m *Manager) ActivePorts() map[int]struct{} {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int]struct{}, len(m.sessions))
	for _, s := range m.sessions {
		if s.port > 0 {
			out[s.port] = struct{}{}
		}
	}
	return out
}

// Get 按名称返回会话。
func (m *Manager) Get(name string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[name]
	return s, ok
}

// GetByIndex returns the live session addressed by a proxy tag.
func (m *Manager) GetByIndex(index int) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.order {
		if s.Index == index {
			return s
		}
	}
	return nil
}

// List 返回当前全部会话快照。
func (m *Manager) List() []Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Session, 0, len(m.order))
	for _, s := range m.order {
		snapshot := *s
		snapshot.Healthy = s.rt.healthyState()
		snapshot.RTT = s.rt.currentRTT()
		if reporter, ok := s.rt.driver.(CapabilityReporter); ok {
			caps := reporter.Capabilities()
			snapshot.HealthStatus = caps.HealthStatus
			snapshot.TransportMode = caps.TransportMode
			snapshot.SupportsStreaming = caps.SupportsStreaming
			snapshot.HealthDetail = caps.HealthDetail
		}
		if !snapshot.Healthy {
			snapshot.HealthStatus = HealthDegraded
		}
		out = append(out, snapshot)
	}
	return out
}

// Close 关闭指定会话并返回其统计。
func (m *Manager) Close(name string) (Stats, error) {
	m.mu.Lock()
	s, ok := m.sessions[name]
	if !ok {
		m.mu.Unlock()
		return Stats{}, fmt.Errorf("%w：%s", ErrSessionNotFound, name)
	}
	delete(m.sessions, name)
	for i, item := range m.order {
		if item == s {
			copy(m.order[i:], m.order[i+1:])
			m.order[len(m.order)-1] = nil
			m.order = m.order[:len(m.order)-1]
			break
		}
	}
	m.mu.Unlock()
	s.rt.close()
	err := m.notifyClosed(s, "manual")
	return s.Stats(), err
}

func (m *Manager) notifyClosed(s *Session, reason string) error {
	if m.cfg.OnClosed != nil {
		return m.cfg.OnClosed(s.Name, s.StartedAt.UnixNano(), reason)
	}
	return nil
}

func (m *Manager) closeSessions(sessions []*Session, reason string) {
	// Release every transport even if the first ledger write stalls.
	for _, s := range sessions {
		s.rt.close()
	}
	for _, s := range sessions {
		if err := m.notifyClosed(s, reason); err != nil {
			log.Printf("[pivot] task_id=%d session_id=%d reason=%s: %v", m.cfg.TaskID, s.ID, reason, err)
		}
	}
}

// UpdateScope refreshes the task switches for active sessions.
func (m *Manager) UpdateScope(autoPivotScope, pivotCloudMetadata bool) {
	m.mu.Lock()
	m.cfg.AutoPivotScope = autoPivotScope
	m.cfg.PivotCloudMetadata = pivotCloudMetadata
	m.mu.Unlock()
}

// CloseAll closes and revokes all sessions without shutting down the manager.
func (m *Manager) CloseAll() {
	m.closeAll("task_suspended")
}

func (m *Manager) closeAll(reason string) {
	m.mu.Lock()
	items := m.order
	m.order = nil
	clear(m.sessions)
	m.mu.Unlock()
	m.closeSessions(items, reason)
}

// Shutdown 停止回收协程并关闭全部会话。
func (m *Manager) Shutdown() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.mu.Unlock()
	m.stopOnce.Do(func() { close(m.done) })
	m.closeAll("shutdown")
	m.wg.Wait()
}

func (m *Manager) reapLoop() {
	defer m.wg.Done()
	interval := m.cfg.IdleTimeout / 4
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-ticker.C:
			m.reapIdle()
		}
	}
}

func (m *Manager) reapIdle() {
	cutoff := m.now().Add(-m.cfg.IdleTimeout).UnixNano()
	m.mu.Lock()
	var idle []*Session
	live := m.order[:0]
	for _, s := range m.order {
		if s.rt.activeCount() == 0 && s.rt.lastUsed() < cutoff {
			idle = append(idle, s)
			delete(m.sessions, s.Name)
		} else {
			live = append(live, s)
		}
	}
	clear(m.order[len(live):])
	m.order = live
	m.mu.Unlock()
	m.closeSessions(idle, CloseReasonIdleTimeout)
}

func (m *Manager) checkTarget(session *Session, host string, port int) egress.Decision {
	m.mu.Lock()
	if m.sessions[session.Name] != session {
		m.mu.Unlock()
		return egress.Decision{ReasonCode: egress.ReasonCodeObservationNotMatched, Reason: "转发会话已失效"}
	}
	cfg := m.cfg
	m.mu.Unlock()
	check := func() egress.Decision {
		return cfg.Guard.Check(egress.CheckRequest{
			Mode:               egress.ModePivot,
			TaskID:             cfg.TaskID,
			Host:               host,
			Port:               port,
			BlockRules:         cfg.BlockRules,
			AllowRules:         cfg.AllowRules,
			AutoPivotScope:     cfg.AutoPivotScope,
			PivotCloudMetadata: cfg.PivotCloudMetadata,
			PivotName:          session.Name,
			PivotEpoch:         session.StartedAt.UnixNano(),
		})
	}
	decision := check()
	if !decision.Allowed || cfg.Guard == nil {
		return decision
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	paced, err := cfg.Guard.Wait(ctx, cfg.TaskID)
	if err != nil {
		return egress.Decision{Reason: "出站限速等待失败：" + err.Error()}
	}
	if paced {
		decision = check()
	}
	return decision
}

func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成跳板口令失败：%w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// sessionRuntime 保存单个会话的监听、信号量与统计。
type sessionRuntime struct {
	session  *Session
	driver   Driver
	manager  *Manager
	listener net.Listener
	token    string
	sem      chan struct{}
	done     chan struct{}
	once     sync.Once

	mu            sync.Mutex
	accepted      uint64
	rejectedAuth  uint64
	denied        uint64
	failed        uint64
	totalConns    uint64
	bytesUp       uint64
	bytesDown     uint64
	active        int
	targets       map[string]TargetStats
	tunnelFails   int
	degraded      bool
	probing       bool
	rtt           time.Duration
	healthy       bool
	onDegraded    func(Session)
	lastUsedNanos atomic.Int64
}

func newSessionRuntime(driver Driver, token string, onDegraded func(Session)) *sessionRuntime {
	max := driver.MaxConcurrency()
	if max <= 0 {
		max = 1
	}
	rt := &sessionRuntime{
		driver:     driver,
		token:      token,
		sem:        make(chan struct{}, max),
		done:       make(chan struct{}),
		targets:    make(map[string]TargetStats),
		onDegraded: onDegraded,
		healthy:    true,
	}
	rt.touch()
	return rt
}

func (rt *sessionRuntime) serve() {
	for {
		conn, err := rt.listener.Accept()
		if err != nil {
			return
		}
		go rt.handleConn(conn)
	}
}

func (rt *sessionRuntime) handleConn(conn net.Conn) {
	defer conn.Close()
	rt.touch()
	if !rt.authenticate(conn) {
		return
	}
	host, port, ok := rt.readConnectRequest(conn)
	if !ok {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if decision := rt.manager.checkTarget(rt.session, host, port); !decision.Allowed {
		rt.recordDenial(decision)
		_ = writeSocksReply(conn, socksReplyNotAllowed)
		return
	}
	if !rt.acquire() {
		_ = writeSocksReply(conn, socksReplyGeneralFailure)
		return
	}
	defer rt.release(target)
	rt.countTarget(target)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-rt.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	upstream, err := rt.driver.DialContext(ctx, "tcp", target)
	if err != nil {
		rt.recordDialFailure(err)
		_ = writeSocksReply(conn, socksReplyForError(err))
		return
	}
	defer upstream.Close()
	if err := writeSocksReply(conn, socksReplySuccess); err != nil {
		return
	}
	rt.markDialSuccess()
	rt.touch()
	up, down := relay(conn, upstream)
	rt.addBytes(target, up, down)
	rt.touch()
}

func (rt *sessionRuntime) acquire() bool {
	select {
	case rt.sem <- struct{}{}:
		return true
	case <-rt.done:
		return false
	}
}

func (rt *sessionRuntime) release(target string) {
	<-rt.sem
	rt.mu.Lock()
	stats := rt.targets[target]
	if stats.Active > 0 {
		stats.Active--
	}
	rt.targets[target] = stats
	if rt.active > 0 {
		rt.active--
	}
	rt.mu.Unlock()
	rt.touch()
}

func (rt *sessionRuntime) close() {
	rt.once.Do(func() {
		close(rt.done)
		if rt.listener != nil {
			_ = rt.listener.Close()
		}
		_ = rt.driver.Close()
	})
}

func (rt *sessionRuntime) snapshot() Stats {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	out := Stats{
		Accepted:                  rt.accepted,
		RejectedAuth:              rt.rejectedAuth,
		Denied:                    rt.denied,
		Failed:                    rt.failed,
		ActiveConnections:         rt.active,
		TotalConnections:          rt.totalConns,
		BytesUp:                   rt.bytesUp,
		BytesDown:                 rt.bytesDown,
		ConsecutiveTunnelFailures: rt.tunnelFails,
		Degraded:                  rt.degraded,
		Targets:                   make(map[string]TargetStats, len(rt.targets)),
	}
	for k, v := range rt.targets {
		out.Targets[k] = v
	}
	return out
}

func (rt *sessionRuntime) recordDenial(decision egress.Decision) {
	rt.mu.Lock()
	rt.denied++
	requestID := rt.denied
	rt.mu.Unlock()
	log.Printf("[egress] SOCKS5 请求被拒绝 task_id=%d session_id=%d request_id=%d reply=0x02 reason=%s rule_id=%d",
		rt.manager.cfg.TaskID, rt.session.ID, requestID, decision.ReasonCode, decision.RuleID)
}

func (rt *sessionRuntime) recordDialFailure(err error) {
	tunnel := isTunnelFailure(err)
	rt.mu.Lock()
	rt.failed++
	if !tunnel {
		rt.mu.Unlock()
		return
	}
	rt.tunnelFails++
	if rt.tunnelFails < DegradedFailureThreshold || rt.degraded || rt.probing {
		rt.mu.Unlock()
		return
	}
	rt.probing = true
	rt.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	healthErr := rt.driver.Healthy(probeCtx)
	cancel()

	rt.mu.Lock()
	rt.probing = false
	if healthErr == nil {
		rt.tunnelFails = 0
		rt.healthy = true
		rt.degraded = false
		rt.mu.Unlock()
		return
	}
	var (
		sess    Session
		hasSess bool
		cb      func(Session)
	)
	if !rt.degraded {
		rt.degraded = true
		rt.healthy = false
		if rt.session != nil {
			sess = *rt.session
			hasSess = true
		}
		cb = rt.onDegraded
	}
	rt.mu.Unlock()
	if cb != nil && hasSess {
		cb(sess)
	}
}

func (rt *sessionRuntime) markDialSuccess() {
	rt.mu.Lock()
	rt.tunnelFails = 0
	rt.degraded = false
	rt.healthy = true
	rt.mu.Unlock()
}

func (rt *sessionRuntime) addBytes(target string, up, down uint64) {
	rt.mu.Lock()
	stats := rt.targets[target]
	stats.BytesUp += up
	stats.BytesDown += down
	rt.targets[target] = stats
	rt.bytesUp += up
	rt.bytesDown += down
	rt.mu.Unlock()
}

func (rt *sessionRuntime) countTarget(target string) {
	rt.mu.Lock()
	stats := rt.targets[target]
	stats.Active++
	stats.Connections++
	rt.active++
	rt.totalConns++
	rt.accepted++
	rt.targets[target] = stats
	rt.mu.Unlock()
}

func (rt *sessionRuntime) touch()          { rt.lastUsedNanos.Store(time.Now().UnixNano()) }
func (rt *sessionRuntime) lastUsed() int64 { return rt.lastUsedNanos.Load() }
func (rt *sessionRuntime) activeCount() int {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.active
}

func (rt *sessionRuntime) healthyState() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.healthy
}

func (rt *sessionRuntime) currentRTT() time.Duration {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.rtt
}
