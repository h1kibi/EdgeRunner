package egress

import (
	"net"
	"strings"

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
	RulesLoaded        bool
	AutoPivotScope     bool
	PivotCloudMetadata bool
	FootholdCIDRs      []*net.IPNet
	// AuthorizedCIDRs 是任务级预授权内网上限；仅在没有 allow 规则时作为跳板内网授权。
	AuthorizedCIDRs   []*net.IPNet
	AllowBoundedProbe bool
}

const (
	ReasonCodeBlockRule             = "block_rule"
	ReasonCodeAllowNotConfigured    = "allow_not_configured"
	ReasonCodeAllowNotMatched       = "allow_not_matched"
	ReasonCodeRuleReadFailed        = "rule_read_failed"
	ReasonCodeHostControlPort       = "host_control_port"
	ReasonCodeCloudMetadataDisabled = "cloud_metadata_disabled"
	ReasonCodeObservationNotMatched = "observation_not_matched"
	ReasonCodeEnvelopeNotConfigured = "envelope_not_configured"
	ReasonCodeEnvelopeNotMatched    = "envelope_not_matched"
	ReasonCodeTaskRequired          = "task_required"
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
}

// NewGuard 采集宿主机全部网卡地址，并记录需要始终拒绝的控制端口。
func NewGuard(controlPorts ...int) *Guard {
	g := &Guard{controlPorts: make(map[int]struct{}, len(controlPorts))}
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
	if req.RuleErr != nil {
		return Decision{ReasonCode: ReasonCodeRuleReadFailed, Reason: "任务拦截规则读取失败，已拒绝出站请求"}
	}
	if len(req.AuthorizedCIDRs) == 0 && req.TaskID > 0 && g.loadAuthorizedCIDRs != nil {
		if cidrs, err := g.loadAuthorizedCIDRs(req.TaskID); err == nil {
			req.AuthorizedCIDRs = cidrs
		}
	}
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

	ip, ipOK := NormalizeIP(host)
	domains := make([]string, 0, 2)
	ips := make([]string, 0, 1)
	if host != "" {
		domains = append(domains, host)
	}
	if ipOK {
		canonical := ip.String()
		ips = append(ips, canonical)
		domains = append(domains, canonical)
	}
	urls := make([]string, 0, 1)
	if req.RawURL != "" {
		urls = append(urls, req.RawURL)
	}

	mode := req.Mode
	if mode == "" {
		mode = ModeDirect
	}
	if mode == ModePivot {
		return g.checkPivot(req, host, port, ip, ipOK, domains, ips, urls)
	}
	return g.checkDirect(req, port, ip, ipOK, domains, ips, urls)
}

func (g *Guard) checkDirect(req CheckRequest, port int, ip net.IP, ipOK bool, domains, ips, urls []string) Decision {
	if ipOK {
		if g.isControlPort(port) && (ip.IsLoopback() || g.isHostIP(ip)) {
			return Decision{ReasonCode: ReasonCodeHostControlPort, Reason: "目标端口是 ARTEX 控制端口，直连已拒绝"}
		}
		switch {
		case IsLoopbackOrLinkLocal(ip):
			return Decision{Reason: "目标地址是回环、链路本地或未指定地址，直连已拒绝"}
		case IsCloudMetadataIP(ip):
			return Decision{ReasonCode: ReasonCodeCloudMetadataDisabled, Reason: "目标地址是云元数据服务地址，直连已拒绝"}
		case g.isHostIP(ip):
			return Decision{Reason: "目标地址是 ARTEX 宿主机自身网卡地址，直连已拒绝"}
		}
	}
	if rule, _, ok := db.MatchAssetInterceptRules(req.BlockRules, domains, ips, urls); ok {
		return Decision{ReasonCode: ReasonCodeBlockRule, Reason: rule.Reason(), RuleID: rule.ID}
	}
	// Direct and pivot share one authorization contract: an internal target without
	// an enabled allow rule must fall inside the task's pre-authorized envelope.
	// This closes the "direct wide, pivot strict" asymmetry that pushed workers
	// into hand-rolled port forwards.
	internalTarget := (ipOK && IsPrivateOrSharedIP(ip)) || isInternalHostname(strings.TrimSpace(req.Host))
	// The task envelope is an upper bound, not a fallback for an empty allow
	// table. An explicit allow rule may narrow this range, but can never widen it.
	if internalTarget && (req.TaskID > 0 || len(req.AuthorizedCIDRs) > 0) {
		if len(req.AuthorizedCIDRs) == 0 {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotConfigured, Reason: "任务未配置预授权内网范围，已拒绝访问内部地址"}
		}
		if !ipOK {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标主机名无法与预授权内网 CIDR 匹配；请改用 IP 或配置 allow 规则"}
		}
		if !containsCIDR(req.AuthorizedCIDRs, ip) {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标地址不在任务预授权内网范围内，已拒绝访问"}
		}
	}
	if gate := db.EvaluateAssetGate(nil, req.AllowRules, domains, ips, urls); !gate.Allowed {
		return Decision{ReasonCode: ReasonCodeAllowNotMatched, Reason: gate.Reason}
	}
	return Decision{Allowed: true}
}

func (g *Guard) checkPivot(req CheckRequest, host string, port int, ip net.IP, ipOK bool, domains, ips, urls []string) Decision {
	if rule, _, ok := db.MatchAssetInterceptRules(req.BlockRules, domains, ips, urls); ok {
		return Decision{ReasonCode: ReasonCodeBlockRule, Reason: rule.Reason(), RuleID: rule.ID}
	}
	if ipOK && (ip.IsLoopback() || g.isHostIP(ip)) && g.isControlPort(port) {
		return Decision{ReasonCode: ReasonCodeHostControlPort, Reason: "目标地址是 ARTEX 控制面自身网卡地址且端口为控制端口，跳板请求已拒绝"}
	}
	metadata := ipOK && IsCloudMetadataIP(ip)
	if metadata && !req.PivotCloudMetadata {
		return Decision{ReasonCode: ReasonCodeCloudMetadataDisabled, Reason: "目标地址是云元数据服务地址，需要开启任务云元数据开关后才允许经跳板访问"}
	}

	protectedAddress := ipOK && IsLoopbackOrLinkLocal(ip)
	internalTarget := (ipOK && IsPrivateOrSharedIP(ip)) || isInternalHostname(host)
	allowConfigured := db.HasEnabledAssetRule(req.AllowRules)
	// Pivot requests use the same hard envelope. Reachability and allow rules
	// may narrow it, never bypass it.
	if internalTarget && (req.TaskID > 0 || len(req.AuthorizedCIDRs) > 0) {
		if len(req.AuthorizedCIDRs) == 0 {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotConfigured, Reason: "任务未配置预授权内网范围，已拒绝访问内部地址"}
		}
		if !ipOK {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标主机名无法与预授权内网 CIDR 匹配；请改用 IP 或配置 allow 规则"}
		}
		if !containsCIDR(req.AuthorizedCIDRs, ip) {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标地址不在任务预授权内网范围内，已拒绝访问"}
		}
	} else if internalTarget && !allowConfigured {
		if len(req.AuthorizedCIDRs) == 0 {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotConfigured, Reason: "任务未配置预授权内网范围，已拒绝访问内部地址"}
		}
		if !ipOK {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标主机名无法与预授权内网 CIDR 匹配；请改用 IP 或配置 allow 规则"}
		}
		if !containsCIDR(req.AuthorizedCIDRs, ip) {
			return Decision{ReasonCode: ReasonCodeEnvelopeNotMatched, Reason: "目标地址不在任务预授权内网范围内，已拒绝访问"}
		}
	} else if (protectedAddress || metadata || internalTarget) && !allowConfigured {
		return Decision{ReasonCode: ReasonCodeAllowNotConfigured, Reason: "任务未配置启用的 allow 规则，已拒绝访问内部地址"}
	}
	if gate := db.EvaluateAssetGate(nil, req.AllowRules, domains, ips, urls); !gate.Allowed {
		return Decision{ReasonCode: ReasonCodeAllowNotMatched, Reason: gate.Reason}
	}

	// Reachability can narrow an existing authorization, never grant one.
	if internalTarget && !(ipOK && ip.IsLoopback()) && !metadata && req.AutoPivotScope &&
		!req.AllowBoundedProbe && !(ipOK && containsCIDR(req.FootholdCIDRs, ip)) {
		return Decision{ReasonCode: ReasonCodeObservationNotMatched, Reason: "任务已授权，但目标未命中当前通道的可达地址记录"}
	}
	return Decision{Allowed: true}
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
