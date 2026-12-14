package egress

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	ModeDirect = "direct"
	ModePivot  = "pivot"
)

// CheckRequest 描述一次出站请求的保护检查输入。
type CheckRequest struct {
	Mode       string // ModeDirect 表示宿主机直连，ModePivot 表示经跳板拨出
	TaskID     int64
	Host       string
	Port       int
	RawURL     string
	BlockRules []db.AssetInterceptRule
	AllowRules []db.AssetInterceptRule
	RuleErr    error
	// RulesLoaded tells Check that the caller already resolved this task's rules
	// (direct CONNECT paths do so deliberately). Without it, a task guard with a
	// rule loader fetches the current rules at request time.
	RulesLoaded bool
	// SkipAllowRules keeps the task's block rules loaded while ignoring the
	// operator allow list. It is used for a platform-created verification
	// endpoint: the platform opened that address, but an operator block on it
	// still applies.
	SkipAllowRules     bool
	AutoPivotScope     bool
	PivotCloudMetadata bool
	PivotName          string
	PivotEpoch         int64
	FootholdCIDRs      []*net.IPNet
	// ResolvedIPs are the addresses already resolved for Host. A pivot-mode
	// hostname needs them because the remote side, not the host, resolves names;
	// without them the request is refused instead of being reported as checked.
	ResolvedIPs []net.IP
	// AuthorizedCIDRs 是任务级预授权上限；配置读取器时以当前存储为准。
	AuthorizedCIDRs   []*net.IPNet
	AllowBoundedProbe bool
}

const (
	ReasonCodeBlockRule             = "block_rule"
	ReasonCodeAllowNotConfigured    = "allow_not_configured"
	ReasonCodeAllowNotMatched       = "allow_not_matched"
	ReasonCodeRuleReadFailed        = "rule_read_failed"
	ReasonCodeHostControlPort       = "host_control_port"
	ReasonCodeHostInterface         = "host_interface"
	ReasonCodeCloudMetadataDisabled = "cloud_metadata_disabled"
	ReasonCodeObservationNotMatched = "observation_not_matched"
	ReasonCodeEnvelopeNotConfigured = "envelope_not_configured"
	ReasonCodeEnvelopeNotMatched    = "envelope_not_matched"
	ReasonCodeTaskRequired          = "task_required"
	ReasonCodeDNSUncontrolled       = "dns_uncontrolled"
	ReasonCodeDNSResolutionFailed   = "dns_resolution_failed"
	ReasonCodeWindowClosed          = "program_window_closed"
	ReasonCodeServiceNotAllowed     = "program_service_not_allowed"
	ReasonCodeScopeNotAllowed       = "program_scope_not_allowed"
	ReasonCodePolicyReadFailed      = "program_policy_read_failed"
)

// Decision 表示出站保护检查的判定结果。
type Decision struct {
	Allowed    bool
	Reason     string
	ReasonCode string // fixed category for audit; Reason can contain rule text
	RuleID     int64
}

// Guard 保存宿主机网卡地址与控制端口集合，供直连与跳板检查共用。
type Guard struct {
	hostIPs       []net.IP
	controlPorts  map[int]struct{}
	loadTaskRules func(taskID int64) (block, allow []db.AssetInterceptRule, err error)
	// loadAuthorizedCIDRs 由 server 注入，让工具层不必直接读任务预授权范围表。
	loadAuthorizedCIDRs func(taskID int64) ([]*net.IPNet, error)
	loadFootholdCIDRs   func(taskID int64, pivotName string, epoch int64) ([]*net.IPNet, error)
	// loadProgram supplies the task's ProgramProfile so window, service and scope
	// limits are enforced at every egress check rather than only in the planner
	// prompt.
	loadProgram func(taskID int64) (db.ProgramProfile, error)
	// resolver turns a hostname into the addresses that will actually be dialed.
	// Tests replace it; production uses net.DefaultResolver.
	resolver func(ctx context.Context, host string) ([]net.IP, error)
	now      func() time.Time
	rateMu   sync.Mutex
	rates    map[int64]*rateWindow
	rateSeq  uint64
}

type rateWindow struct {
	next     time.Time
	interval time.Duration
	// pending holds every claimed slot that is not yet consumed or cancelled,
	// ordered by slot time. Tracking the middle of the queue lets a cancellation
	// reschedule the waiters behind it instead of leaving a hole.
	pending []rateReservation
	changed chan struct{}
}

// rateReservation is one claimed pacing slot. It is kept so a cancelled wait can
// give its slot back instead of making the next caller wait behind an idle one.
type rateReservation struct {
	id       uint64
	at       time.Time
	interval time.Duration
}

// NewGuard 采集宿主机全部网卡地址，并记录需要始终拒绝的控制端口。
func NewGuard(controlPorts ...int) *Guard {
	g := &Guard{controlPorts: make(map[int]struct{}, len(controlPorts)), rates: map[int64]*rateWindow{}}
	g.now = func() time.Time { return time.Now() }
	for _, port := range controlPorts {
		if port > 0 {
			g.controlPorts[port] = struct{}{}
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			var ip net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil {
				g.hostIPs = append(g.hostIPs, canonicalIP(ip))
			}
		}
	}
	return g
}

// NewTaskGuard reads operator-configured rules at every forwarded request.
func NewTaskGuard(loadRules func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error), controlPorts ...int) *Guard {
	g := NewGuard(controlPorts...)
	g.loadTaskRules = loadRules
	return g
}

// SetAuthorizedCIDRsLoader 注入任务预授权内网范围读取器；直连与跳板共用。
func (g *Guard) SetAuthorizedCIDRsLoader(fn func(taskID int64) ([]*net.IPNet, error)) {
	g.loadAuthorizedCIDRs = fn
}

// SetFootholdCIDRsLoader supplies verified observations for one live session epoch.
func (g *Guard) SetFootholdCIDRsLoader(fn func(taskID int64, pivotName string, epoch int64) ([]*net.IPNet, error)) {
	g.loadFootholdCIDRs = fn
}

// SetProgramLoader supplies the task's ProgramProfile. Production wires it to
// the task row; without it, window, service, scope and pacing limits are not
// enforced. It is read on every decision, never cached.
func (g *Guard) SetProgramLoader(fn func(taskID int64) (db.ProgramProfile, error)) {
	g.loadProgram = fn
}

// programFor reads the task's current policy. It is deliberately not cached: an
// operator's policy change, including a closed window or a narrowed service
// list, must affect the next outbound decision, not one up to a TTL later.
func (g *Guard) programFor(taskID int64) (db.ProgramProfile, error) {
	if g == nil || taskID <= 0 || g.loadProgram == nil {
		return db.ProgramProfile{}, nil
	}
	return g.loadProgram(taskID)
}

// SetClock replaces the wall clock used by window checks and rate pacing (tests).
func (g *Guard) SetClock(fn func() time.Time) {
	if fn != nil {
		g.now = fn
	}
}

// Wait paces the task's next outbound request to ProgramProfile.RPS. A zero RPS
// (the default for benchmark tasks) waits for nothing. Each caller holds its slot
// from the moment it asks; concurrent callers queue in arrival order. Pacing is
// framed by the current policy: the window is checked before the caller takes a
// slot and again after any delay, because a wait can cross the window boundary or
// a policy change. The boolean reports whether the caller actually waited, so a
// caller re-runs its destination check only when a policy change could have
// landed during the delay. A cancelled wait releases its slot and lets the
// waiters behind it move up.
func (g *Guard) Wait(ctx context.Context, taskID int64) (bool, error) {
	if g == nil || taskID <= 0 || g.loadProgram == nil {
		return false, nil
	}
	profile, err := g.programFor(taskID)
	if err != nil {
		return false, fmt.Errorf("读取任务执行策略失败：%w", err)
	}
	if allowed, reason := db.ProgramWindowAllows(profile, g.now()); !allowed {
		return false, fmt.Errorf("任务执行时间窗不允许出站：%s", reason)
	}
	if profile.RPS <= 0 {
		return false, nil
	}
	reservation, delay := g.reserveRateSlot(taskID, time.Second/time.Duration(profile.RPS))
	if delay <= 0 && g.isRateHead(taskID, reservation.id) {
		g.consumeRateSlot(taskID, reservation)
		return false, nil
	}
	if err := g.awaitRateSlot(ctx, taskID, reservation); err != nil {
		g.releaseRateSlot(taskID, reservation)
		return false, err
	}
	current, err := g.programFor(taskID)
	if err != nil {
		g.releaseRateSlot(taskID, reservation)
		return true, fmt.Errorf("等待限速后读取任务执行策略失败：%w", err)
	}
	if allowed, reason := db.ProgramWindowAllows(current, g.now()); !allowed {
		g.releaseRateSlot(taskID, reservation)
		return true, fmt.Errorf("等待限速后任务执行时间窗已关闭：%s", reason)
	}
	g.consumeRateSlot(taskID, reservation)
	return true, nil
}

// awaitRateSlot blocks until reservation is the earliest pending slot and its
// time has arrived. A cancellation or consumption ahead of it closes the window's
// change channel, so the waiter recomputes its (possibly advanced) slot instead
// of sleeping through a gap that no longer exists.
func (g *Guard) awaitRateSlot(ctx context.Context, taskID int64, reservation rateReservation) error {
	for {
		g.rateMu.Lock()
		window := g.rates[taskID]
		if window == nil {
			g.rateMu.Unlock()
			return fmt.Errorf("限速预约已失效")
		}
		index := -1
		for i := range window.pending {
			if window.pending[i].id == reservation.id {
				index = i
				break
			}
		}
		if index < 0 {
			g.rateMu.Unlock()
			return fmt.Errorf("限速预约已失效")
		}
		slot := window.pending[index].at
		changed := window.changed
		g.rateMu.Unlock()

		now := g.now()
		if index == 0 && !slot.After(now) {
			return nil
		}
		delay := slot.Sub(now)
		if delay <= 0 {
			// Not at the head yet: the slot is due, but an earlier reservation must
			// be consumed or cancelled first. Wake on the next queue change.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-changed:
			}
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
			// The timer measured the delay to this slot. A static test clock does
			// not advance with wall time, so confirm by queue position instead of
			// computing the delay again against an unchanged clock.
			if g.isRateHead(taskID, reservation.id) {
				return nil
			}
		case <-changed:
			timer.Stop()
		}
	}
}

func (g *Guard) isRateHead(taskID int64, id uint64) bool {
	g.rateMu.Lock()
	defer g.rateMu.Unlock()
	window := g.rates[taskID]
	return window != nil && len(window.pending) > 0 && window.pending[0].id == id
}

// reserveRateSlot claims the task's next pacing slot and returns it with how long
// the caller must wait. An elapsed slot is never reused: the claim starts at the
// current time, so an idle period cannot turn into a burst of back-to-back
// requests. A change in RPS re-anchors the schedule to the last claimed slot.
func (g *Guard) reserveRateSlot(taskID int64, interval time.Duration) (rateReservation, time.Duration) {
	g.rateMu.Lock()
	defer g.rateMu.Unlock()
	window := g.rates[taskID]
	if window == nil {
		window = &rateWindow{changed: make(chan struct{})}
		g.rates[taskID] = window
	}
	if window.changed == nil {
		window.changed = make(chan struct{})
	}
	if window.interval != interval {
		// Re-anchor the schedule to the last claimed slot so a slower RPS is
		// measured from the last request, not from the old interval's next slot.
		if !window.next.IsZero() && window.interval > 0 {
			lastClaim := window.next.Add(-window.interval)
			window.next = lastClaim.Add(interval)
		}
		window.interval = interval
		if n := len(window.pending); n > 0 {
			if minNext := window.pending[n-1].at.Add(interval); window.next.Before(minNext) {
				window.next = minNext
			}
		}
	}
	now := g.now()
	slot := window.next
	if slot.Before(now) {
		slot = now
	}
	window.next = slot.Add(interval)
	g.rateSeq++
	reservation := rateReservation{id: g.rateSeq, at: slot, interval: interval}
	window.pending = append(window.pending, reservation)
	return reservation, slot.Sub(now)
}

// releaseRateSlot withdraws a reservation whose caller gave up before sending.
// Removing a middle slot advances the waiters behind it by one interval while
// keeping their spacing, then wakes them so they can use the earlier time.
func (g *Guard) releaseRateSlot(taskID int64, reservation rateReservation) {
	if reservation.interval <= 0 {
		return
	}
	g.rateMu.Lock()
	defer g.rateMu.Unlock()
	window := g.rates[taskID]
	if window == nil {
		return
	}
	index := -1
	for i := range window.pending {
		if window.pending[i].id == reservation.id {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	removedAt := window.pending[index].at
	window.pending = append(window.pending[:index], window.pending[index+1:]...)
	now := g.now()
	for i := index; i < len(window.pending); i++ {
		earliest := removedAt
		if i > 0 {
			previous := window.pending[i-1]
			earliest = previous.at.Add(previous.interval)
		}
		if earliest.Before(now) {
			earliest = now
		}
		if window.pending[i].at.After(earliest) {
			window.pending[i].at = earliest
		}
	}
	if n := len(window.pending); n > 0 {
		window.next = window.pending[n-1].at.Add(window.interval)
	} else {
		window.next = removedAt
		if window.next.Before(now) {
			window.next = now
		}
	}
	g.notifyRateWaitersLocked(window)
}

// consumeRateSlot removes a slot whose request is about to proceed. Its time is
// already part of the schedule, so it is not shifted back.
func (g *Guard) consumeRateSlot(taskID int64, reservation rateReservation) {
	g.rateMu.Lock()
	defer g.rateMu.Unlock()
	window := g.rates[taskID]
	if window == nil {
		return
	}
	for i := range window.pending {
		if window.pending[i].id != reservation.id {
			continue
		}
		window.pending = append(window.pending[:i], window.pending[i+1:]...)
		g.notifyRateWaitersLocked(window)
		return
	}
}

func (g *Guard) notifyRateWaitersLocked(window *rateWindow) {
	if window.changed != nil {
		close(window.changed)
	}
	window.changed = make(chan struct{})
}

// SetHostIPs 替换宿主机网卡地址集合，供单元测试注入固定地址。
func (g *Guard) SetHostIPs(ips []net.IP) {
	g.hostIPs = make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip != nil {
			g.hostIPs = append(g.hostIPs, canonicalIP(ip))
		}
	}
}

func canonicalIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...)
	}
	return append(net.IP(nil), ip...)
}

func (g *Guard) isHostIP(ip net.IP) bool {
	for _, candidate := range g.hostIPs {
		if candidate.Equal(ip) {
			return true
		}
	}
	return false
}

func (g *Guard) isControlPort(port int) bool {
	_, ok := g.controlPorts[port]
	return ok
}

// Check 按直连或跳板模式执行出站保护检查。
func (g *Guard) Check(req CheckRequest) Decision {
	if req.Mode == ModePivot && req.TaskID <= 0 && g.loadTaskRules != nil {
		return Decision{ReasonCode: ReasonCodeTaskRequired, Reason: "缺少有效任务，已拒绝转发请求"}
	}
	if !req.RulesLoaded && req.RuleErr == nil && g.loadTaskRules != nil && req.TaskID > 0 {
		req.BlockRules, req.AllowRules, req.RuleErr = g.loadTaskRules(req.TaskID)
	}
	if req.SkipAllowRules {
		req.AllowRules = nil
	}
	if req.RuleErr != nil {
		return Decision{ReasonCode: ReasonCodeRuleReadFailed, Reason: "任务拦截规则读取失败，已拒绝出站请求"}
	}
	if req.TaskID > 0 && g.loadAuthorizedCIDRs != nil {
		cidrs, err := g.loadAuthorizedCIDRs(req.TaskID)
		if err != nil {
			return Decision{ReasonCode: ReasonCodeRuleReadFailed, Reason: "任务预授权内网范围读取失败，已拒绝出站请求"}
		}
		req.AuthorizedCIDRs = cidrs
	}
	host, port := requestHostPort(req)
	ip, ipOK := NormalizeIP(host)
	mode := req.Mode
	if mode == "" {
		mode = ModeDirect
	}
	// A pivot-side hostname is resolved by the remote host, so the addresses this
	// guard sees are not necessarily the addresses the tunnel dials. Refuse the
	// name unless the caller already resolved it locally and will dial that IP.
	if mode == ModePivot && host != "" && !ipOK && len(req.ResolvedIPs) == 0 {
		return Decision{ReasonCode: ReasonCodeDNSUncontrolled, Reason: "经跳板访问域名时解析由远端控制，无法在连接前核验实际地址；请改用 IP 或由本地解析后传入地址"}
	}

	candidates := candidateIPs(ip, ipOK, req.ResolvedIPs)

	if req.TaskID > 0 && g.loadProgram != nil {
		profile, err := g.programFor(req.TaskID)
		if err != nil {
			return Decision{ReasonCode: ReasonCodePolicyReadFailed, Reason: "任务执行策略读取失败，已拒绝出站请求"}
		}
		if allowed, reason := db.ProgramWindowAllows(profile, g.now()); !allowed {
			return Decision{ReasonCode: ReasonCodeWindowClosed, Reason: reason}
		}
		if allowed, reason := db.ProgramServiceAllowed(profile, port); !allowed {
			return Decision{ReasonCode: ReasonCodeServiceNotAllowed, Reason: reason}
		}
		// Scope is read from the same current profile rather than the task
		// snapshot the tool or proxy captured when the run started. The hostname
		// check does not constrain the addresses a name resolves to, so every
		// address that may be dialed is checked against the address entries too.
		if allowed, reason := db.ProgramScopeAllows(profile, host, req.RawURL); !allowed {
			return Decision{ReasonCode: ReasonCodeScopeNotAllowed, Reason: reason}
		}
		for _, candidate := range candidates {
			if allowed, reason := db.ProgramAddressScopeAllows(profile, candidate); !allowed {
				return Decision{ReasonCode: ReasonCodeScopeNotAllowed, Reason: reason}
			}
		}
	}
	domains := make([]string, 0, 2+len(candidates))
	ips := make([]string, 0, len(candidates))
	if host != "" {
		domains = append(domains, host)
	}
	for _, candidate := range candidates {
		canonical := candidate.String()
		ips = append(ips, canonical)
		domains = append(domains, canonical)
	}
	urls := make([]string, 0, 1)
	if req.RawURL != "" {
		urls = append(urls, req.RawURL)
	}

	if mode == ModePivot {
		return g.checkPivot(req, host, port, candidates, domains, ips, urls)
	}
	return g.checkDirect(req, host, port, candidates, domains, ips, urls)
}

// requestHostPort extracts the destination from Host or, when Host omits it,
// from RawURL. Check and ResolveAndCheck share it so both resolve the same name.
func requestHostPort(req CheckRequest) (string, int) {
	host := trimHost(req.Host)
	port := req.Port
	if rawHost, rawPort := ExtractHostPort(req.Host); rawHost != "" {
		host = rawHost
		if port == 0 {
			port = rawPort
		}
	}
	if host == "" || port == 0 {
		urlHost, urlPort := ExtractHostPort(req.RawURL)
		if host == "" {
			host = urlHost
		}
		if port == 0 {
			port = urlPort
		}
	}
	return host, port
}

// candidateIPs merges the literal address and the caller-provided resolution.
// Duplicates are dropped; the order keeps the literal address first.
func candidateIPs(literal net.IP, literalOK bool, resolved []net.IP) []net.IP {
	out := make([]net.IP, 0, len(resolved)+1)
	seen := make(map[string]struct{}, len(resolved)+1)
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		canonical := canonicalIP(ip)
		key := canonical.String()
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, canonical)
	}
	if literalOK {
		add(literal)
	}
	for _, ip := range resolved {
		add(ip)
	}
	return out
}

func (g *Guard) checkDirect(req CheckRequest, host string, port int, candidates []net.IP, domains, ips, urls []string) Decision {
	for _, ip := range candidates {
		if g.isControlPort(port) && (ip.IsLoopback() || g.isHostIP(ip)) {
			return Decision{ReasonCode: ReasonCodeHostControlPort, Reason: "目标端口是 EdgeRunner 控制端口，直连已拒绝"}
		}
		switch {
		case IsLoopbackOrLinkLocal(ip):
			return Decision{Reason: "目标地址是回环、链路本地或未指定地址，直连已拒绝"}
		case IsCloudMetadataIP(ip):
			return Decision{ReasonCode: ReasonCodeCloudMetadataDisabled, Reason: "目标地址是云元数据服务地址，直连已拒绝"}
		case g.isHostIP(ip):
			return Decision{Reason: "目标地址是 EdgeRunner 宿主机自身网卡地址，直连已拒绝"}
		}
	}
	if rule, _, ok := db.MatchAssetInterceptRules(req.BlockRules, domains, ips, urls); ok {
		return Decision{ReasonCode: ReasonCodeBlockRule, Reason: rule.Reason(), RuleID: rule.ID}
	}
	// An empty envelope means no pre-authorization restriction. When the operator
	// provides CIDRs, they are an upper bound: internal targets outside the
	// envelope are refused, while public addresses remain unaffected.
	internalTarget := isInternalHostname(strings.TrimSpace(host))
	for _, ip := range candidates {
		if IsPrivateOrSharedIP(ip) {
			internalTarget = true
		}
	}
	// A private target needs one of: a task context (whose authorization
	// envelope/rules can be resolved), an explicit allow rule, or the bounded
	// probe mode. Without any of them, a bare guard must fail closed; this is
	// the same rule the net_probe contract states ("private targets need a
	// registered foothold or a bounded probe").
	if internalTarget && req.TaskID <= 0 && !req.AllowBoundedProbe && len(req.AllowRules) == 0 {
		return Decision{ReasonCode: ReasonCodeAllowNotConfigured, Reason: "私网目标缺少任务上下文或显式允许规则，已拒绝"}
	}
	if internalTarget && len(req.AuthorizedCIDRs) > 0 {
		if len(candidates) == 0 {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标主机名无法与预授权内网 CIDR 匹配；请改用 IP 或配置 allow 规则"}
		}
		for _, ip := range candidates {
			if IsPrivateOrSharedIP(ip) && !containsCIDR(req.AuthorizedCIDRs, ip) {
				return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标地址不在任务预授权内网范围内，已拒绝访问"}
			}
		}
	}
	if gate := db.EvaluateAssetGate(nil, req.AllowRules, domains, ips, urls); !gate.Allowed {
		return Decision{ReasonCode: ReasonCodeAllowNotMatched, Reason: gate.Reason}
	}
	return Decision{Allowed: true}
}

func (g *Guard) checkPivot(req CheckRequest, host string, port int, candidates []net.IP, domains, ips, urls []string) Decision {
	if rule, _, ok := db.MatchAssetInterceptRules(req.BlockRules, domains, ips, urls); ok {
		return Decision{ReasonCode: ReasonCodeBlockRule, Reason: rule.Reason(), RuleID: rule.ID}
	}
	metadata := false
	for _, ip := range candidates {
		hostIP := g.isHostIP(ip)
		if g.isControlPort(port) && (hostIP || IsLoopbackOrLinkLocal(ip)) {
			return Decision{ReasonCode: ReasonCodeHostControlPort, Reason: "目标是本地控制端口，已拒绝转发请求"}
		}
		if hostIP && !ip.IsLoopback() {
			return Decision{ReasonCode: ReasonCodeHostInterface, Reason: "目标是 EdgeRunner 宿主机网卡地址，已拒绝转发请求"}
		}
		if IsCloudMetadataIP(ip) {
			metadata = true
			if !req.PivotCloudMetadata {
				return Decision{ReasonCode: ReasonCodeCloudMetadataDisabled, Reason: "目标地址是云元数据服务地址，需要开启任务云元数据开关后才允许经跳板访问"}
			}
		}
	}

	internalTarget := isInternalHostname(host)
	for _, ip := range candidates {
		if IsPrivateOrSharedIP(ip) {
			internalTarget = true
		}
	}
	// Empty envelope = no pre-authorization restriction. A provided envelope is
	// enforced for internal targets; hard metadata/host/control blocks above are
	// independent of it.
	if internalTarget && len(req.AuthorizedCIDRs) > 0 {
		if len(candidates) == 0 {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标主机名无法与预授权内网 CIDR 匹配；请改用 IP 或配置 allow 规则"}
		}
		for _, ip := range candidates {
			if IsPrivateOrSharedIP(ip) && !containsCIDR(req.AuthorizedCIDRs, ip) {
				return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标地址不在任务预授权内网范围内，已拒绝访问"}
			}
		}
	}
	if gate := db.EvaluateAssetGate(nil, req.AllowRules, domains, ips, urls); !gate.Allowed {
		return Decision{ReasonCode: ReasonCodeAllowNotMatched, Reason: gate.Reason}
	}

	// Reachability can narrow a provided authorization. An empty envelope means
	// the operator chose no pre-authorization restriction, so auto scope does not
	// impose an observation-only block.
	needsObservation := false
	for _, ip := range candidates {
		if IsPrivateOrSharedIP(ip) && !ip.IsLoopback() && !IsCloudMetadataIP(ip) {
			needsObservation = true
			break
		}
	}
	if internalTarget && needsObservation && len(req.AuthorizedCIDRs) > 0 && !metadata && req.AutoPivotScope && !req.AllowBoundedProbe {
		cidrs := req.FootholdCIDRs
		if g.loadFootholdCIDRs != nil && req.TaskID > 0 {
			cidrs = nil
			if req.PivotName != "" && req.PivotEpoch > 0 {
				var err error
				cidrs, err = g.loadFootholdCIDRs(req.TaskID, req.PivotName, req.PivotEpoch)
				if err != nil {
					return Decision{ReasonCode: ReasonCodeRuleReadFailed, Reason: "当前通道的可达地址读取失败，已拒绝出站请求"}
				}
			}
		}
		for _, ip := range candidates {
			if !IsPrivateOrSharedIP(ip) || ip.IsLoopback() || IsCloudMetadataIP(ip) {
				continue
			}
			if !containsCIDR(cidrs, ip) {
				return Decision{ReasonCode: ReasonCodeObservationNotMatched, Reason: "任务已授权，但目标未命中当前通道的可达地址记录"}
			}
		}
	}
	return Decision{Allowed: true}
}

// SetResolver replaces the hostname resolver used by ResolveAndCheck (tests).
func (g *Guard) SetResolver(fn func(ctx context.Context, host string) ([]net.IP, error)) {
	g.resolver = fn
}

// ResolveHost turns host into canonical dial addresses. A literal address is
// returned as-is without consulting DNS.
func (g *Guard) ResolveHost(ctx context.Context, host string) ([]net.IP, error) {
	host = trimHost(host)
	if host == "" {
		return nil, fmt.Errorf("目标主机为空")
	}
	if ip, ok := NormalizeIP(host); ok {
		return []net.IP{ip}, nil
	}
	var (
		ips []net.IP
		err error
	)
	if g != nil && g.resolver != nil {
		ips, err = g.resolver(ctx, host)
	} else {
		var addrs []net.IPAddr
		addrs, err = net.DefaultResolver.LookupIPAddr(ctx, host)
		for _, addr := range addrs {
			ips = append(ips, addr.IP)
		}
	}
	if err != nil {
		return nil, err
	}
	ips = candidateIPs(nil, false, ips)
	if len(ips) == 0 {
		return nil, fmt.Errorf("目标域名 %q 没有解析结果", host)
	}
	return ips, nil
}

// ResolveAndCheck resolves a hostname and checks every resulting address before
// the caller dials one. A pivot hostname without caller-provided addresses is
// refused because the remote side would choose the address.
func (g *Guard) ResolveAndCheck(ctx context.Context, req CheckRequest) (Decision, []net.IP) {
	mode := req.Mode
	if mode == "" {
		mode = ModeDirect
	}
	host, _ := requestHostPort(req)
	resolved := candidateIPs(nil, false, req.ResolvedIPs)
	if len(resolved) == 0 && host != "" {
		if ip, ok := NormalizeIP(host); ok {
			resolved = []net.IP{ip}
		} else if mode == ModePivot {
			return Decision{ReasonCode: ReasonCodeDNSUncontrolled, Reason: "经跳板访问域名时解析由远端控制，无法在连接前核验实际地址；请改用 IP 或由本地解析后传入地址"}, nil
		} else {
			ips, err := g.ResolveHost(ctx, host)
			if err != nil {
				return Decision{ReasonCode: ReasonCodeDNSResolutionFailed, Reason: "目标域名解析失败，已拒绝出站请求"}, nil
			}
			resolved = ips
		}
	}
	req.ResolvedIPs = resolved
	return g.Check(req), resolved
}

func containsCIDR(networks []*net.IPNet, ip net.IP) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func isInternalHostname(host string) bool {
	if host == "" {
		return false
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".lan", ".corp", ".home", ".intra"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// CheckHostIdentityExfil 检查出站请求参数或正文是否携带本机计算机名或工作目录绝对路径。
func CheckHostIdentityExfil(hostName, _ string, workDir string, payload []byte) (bool, string) {
	body := strings.ToLower(string(payload))
	if body == "" {
		return false, ""
	}
	genericNames := map[string]struct{}{
		"root":          {},
		"admin":         {},
		"user":          {},
		"administrator": {},
		"test":          {},
	}
	token := strings.ToLower(strings.TrimSpace(hostName))
	if len(token) >= 4 {
		if _, generic := genericNames[token]; !generic && strings.Contains(body, token) {
			return true, "计算机名"
		}
	}
	dir := strings.TrimSpace(workDir)
	if len(dir) >= 4 {
		candidates := []string{
			strings.ToLower(dir),
			strings.ToLower(strings.ReplaceAll(dir, `\`, "/")),
		}
		for _, candidate := range candidates {
			if candidate != "" && strings.Contains(body, candidate) {
				return true, "工作目录路径"
			}
		}
	}
	return false, ""
}
