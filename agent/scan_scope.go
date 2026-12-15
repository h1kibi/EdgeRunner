package agent

import (
	"net"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

const (
	scanScopeInScope      = "in_scope"
	scanScopeThirdParty   = "third_party"
	scanScopeOutOfScope   = "out_of_scope"
	scanScopeUnclassified = "unclassified"

	scanScopeBasisProgram      = "program"
	scanScopeBasisTaskScope    = "task_scope"
	scanScopeBasisUnclassified = "unclassified"

	scanSkippedSampleLimit = 5
	scanMaxErrors          = 20
	scanMaxErrorRunes      = 300

	scanScopeNote = "第三方或越界扫描结果未写入资产与事实，请人工审查或调整任务/项目范围；系统不会自动扩大授权范围。"
)

type scanScopeDecision struct {
	Status string
	Basis  string
	Reason string
}

type scanScopeCounts struct {
	InScope      int
	ThirdParty   int
	OutOfScope   int
	Unclassified int
	Imported     int
	Skipped      int
}

func (c scanScopeCounts) asMap() map[string]any {
	return map[string]any{
		"in_scope": c.InScope, "third_party": c.ThirdParty,
		"out_of_scope": c.OutOfScope, "unclassified": c.Unclassified,
		"imported": c.Imported, "skipped": c.Skipped,
	}
}

type scanScopePlan struct {
	decisions     []scanScopeDecision
	keptSpecs     []scanFactSpec
	keptDecisions []scanScopeDecision
	counts        scanScopeCounts
	skipped       []map[string]any
}

type scanTaskNetwork struct {
	kind    string // ip | cidr
	ip      net.IP
	network *net.IPNet
}

type scanScopeClassifier struct {
	program          db.ProgramProfile
	programScoped    bool
	taskDomains      []string
	taskNetworks     []scanTaskNetwork
	hasTaskHostScope bool
}

// classifyScanSpecs 只读取任务范围与项目策略，不修改账本、不发网络请求。
func (t *ToolSet) classifyScanSpecs(specs []scanFactSpec) (*scanScopePlan, error) {
	classifier, err := t.newScanScopeClassifier()
	if err != nil {
		return nil, err
	}
	plan := &scanScopePlan{
		decisions:     make([]scanScopeDecision, len(specs)),
		keptSpecs:     make([]scanFactSpec, 0, len(specs)),
		keptDecisions: make([]scanScopeDecision, 0, len(specs)),
		skipped:       make([]map[string]any, 0, scanSkippedSampleLimit),
	}
	for i, spec := range specs {
		decision := classifier.classify(spec)
		plan.decisions[i] = decision
		switch decision.Status {
		case scanScopeInScope:
			plan.counts.InScope++
		case scanScopeThirdParty:
			plan.counts.ThirdParty++
		case scanScopeOutOfScope:
			plan.counts.OutOfScope++
		default:
			plan.counts.Unclassified++
		}
		if decision.Status == scanScopeInScope || decision.Status == scanScopeUnclassified {
			plan.keptSpecs = append(plan.keptSpecs, spec)
			plan.keptDecisions = append(plan.keptDecisions, decision)
			continue
		}
		if len(plan.skipped) < scanSkippedSampleLimit {
			plan.skipped = append(plan.skipped, map[string]any{
				"target":       scanSampleTarget(spec.Target),
				"scope_status": decision.Status,
				"reason":       decision.Reason,
			})
		}
	}
	plan.counts.Imported = len(plan.keptSpecs)
	plan.counts.Skipped = len(specs) - len(plan.keptSpecs)
	return plan, nil
}

func (t *ToolSet) newScanScopeClassifier() (*scanScopeClassifier, error) {
	scopes, err := t.as.ListTaskScopeWithSources(t.taskID)
	if err != nil {
		return nil, err
	}
	c := &scanScopeClassifier{
		program:       t.engagement.Program,
		programScoped: len(t.engagement.Program.Scope) > 0,
	}
	for _, scope := range scopes {
		switch strings.ToLower(strings.TrimSpace(scope.Kind)) {
		case "root_domain", "subdomain":
			domain := scanNormalizeDomainScope(scope.Domain)
			if domain == "" || net.ParseIP(domain) != nil {
				continue
			}
			c.taskDomains = append(c.taskDomains, domain)
			c.hasTaskHostScope = true
		case "ip":
			if ip := scanTaskScopeIP(scope); ip != nil {
				c.taskNetworks = append(c.taskNetworks, scanTaskNetwork{kind: "ip", ip: ip})
				c.hasTaskHostScope = true
			}
		case "cidr":
			if network := scanTaskScopeCIDR(scope); network != nil {
				c.taskNetworks = append(c.taskNetworks, scanTaskNetwork{kind: "cidr", network: network})
				c.hasTaskHostScope = true
			}
		}
	}
	return c, nil
}

func (c *scanScopeClassifier) classify(spec scanFactSpec) scanScopeDecision {
	host, ip, rawURL := scanTargetHost(spec)
	if host == "" && ip == nil {
		return scanScopeDecision{
			Status: scanScopeUnclassified, Basis: scanScopeBasisUnclassified,
			Reason: "无法解析目标主机，未判定范围",
		}
	}
	if host == "" {
		host = ip.String()
	}
	// 排除项优先于任何允许范围。
	if c.programExcluded(host, ip, rawURL) {
		return scanScopeDecision{Status: scanScopeOutOfScope, Basis: scanScopeBasisProgram, Reason: "命中 ProgramProfile excluded"}
	}
	if (ip != nil && scanForbiddenIP(ip)) || scanForbiddenHost(host) {
		return scanScopeDecision{Status: scanScopeOutOfScope, Basis: "special_address", Reason: "目标地址属于禁止访问的特殊地址"}
	}
	if c.programScoped {
		allowed, _ := db.ProgramScopeAllows(c.program, host, rawURL)
		if allowed {
			if ip == nil {
				return scanScopeDecision{Status: scanScopeInScope, Basis: scanScopeBasisProgram, Reason: "命中 ProgramProfile scope"}
			}
			if ok, _ := db.ProgramAddressScopeAllows(c.program, ip); ok {
				return scanScopeDecision{Status: scanScopeInScope, Basis: scanScopeBasisProgram, Reason: "命中 ProgramProfile scope"}
			}
			return scanScopeDecision{Status: scanScopeThirdParty, Basis: scanScopeBasisProgram, Reason: "目标地址不在 ProgramProfile scope 内"}
		}
		if ip != nil {
			if ok, _ := db.ProgramAddressScopeAllows(c.program, ip); !ok {
				return scanScopeDecision{Status: scanScopeThirdParty, Basis: scanScopeBasisProgram, Reason: "目标地址不在 ProgramProfile scope 内"}
			}
		}
		return scanScopeDecision{Status: scanScopeThirdParty, Basis: scanScopeBasisProgram, Reason: "目标不在 ProgramProfile scope 内"}
	}
	if c.hasTaskHostScope {
		if c.taskScopeAllows(host, ip) {
			return scanScopeDecision{Status: scanScopeInScope, Basis: scanScopeBasisTaskScope, Reason: "命中任务范围"}
		}
		return scanScopeDecision{Status: scanScopeThirdParty, Basis: scanScopeBasisTaskScope, Reason: "不在任务范围 scope 内"}
	}
	return scanScopeDecision{
		Status: scanScopeUnclassified, Basis: scanScopeBasisUnclassified,
		Reason: "未配置可按主机判定的范围",
	}
}

func (c *scanScopeClassifier) programExcluded(host string, ip net.IP, rawURL string) bool {
	if len(c.program.Excluded) == 0 {
		return false
	}
	if host != "" && db.ProgramTargetMatches(c.program.Excluded, host, rawURL) {
		return true
	}
	return ip != nil && db.ProgramTargetMatches(c.program.Excluded, ip.String(), "")
}

func (c *scanScopeClassifier) taskScopeAllows(host string, ip net.IP) bool {
	host = scanNormalizeHost(host)
	if host == "" {
		return false
	}
	hostIP := scanNormalizeIP(host)
	if ip == nil {
		ip = hostIP
	}
	if hostIP == nil {
		for _, domain := range c.taskDomains {
			if host == domain || strings.HasSuffix(host, "."+domain) {
				return true
			}
		}
	}
	if ip == nil {
		return false
	}
	for _, network := range c.taskNetworks {
		switch network.kind {
		case "ip":
			if network.ip != nil && network.ip.Equal(ip) {
				return true
			}
		case "cidr":
			if network.network != nil && network.network.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func scanForbiddenIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if egress.IsLoopbackOrLinkLocal(ip) || egress.IsCloudMetadataIP(ip) || ip.IsMulticast() {
		return true
	}
	return ip.To4() != nil && ip.Equal(net.IPv4bcast)
}

func scanForbiddenHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// scanTargetHost 只从明确的 URL/域名/IP 字段提取主机，避免把 query 参数值当作 host。
func scanTargetHost(spec scanFactSpec) (host string, ip net.IP, rawURL string) {
	urlRaw := scanAssetString(spec.Asset, "url")
	domainRaw := scanAssetString(spec.Asset, "domain")
	ipRaw := scanAssetString(spec.Asset, "ip")
	if urlRaw != "" {
		rawURL = urlRaw
		host = scanURLHostname(urlRaw)
	}
	if host == "" && domainRaw != "" {
		host = scanNormalizeHost(domainRaw)
	}
	if ipRaw != "" {
		if parsed := scanNormalizeIP(ipRaw); parsed != nil {
			ip = parsed
			if host == "" {
				host = parsed.String()
			}
		}
	}
	if host == "" && ip == nil {
		target := strings.TrimSpace(spec.Target)
		if target != "" {
			if parsed := scanNormalizeIP(target); parsed != nil {
				ip = parsed
				host = parsed.String()
			} else if strings.Contains(target, "://") {
				rawURL = target
				host = scanURLHostname(target)
			} else if parsedURL, err := url.Parse("http://" + target); err == nil && parsedURL.Hostname() != "" {
				host = scanNormalizeHost(parsedURL.Hostname())
			}
		}
	}
	if ip == nil && host != "" {
		ip = scanNormalizeIP(host)
	}
	if host == "" && ip != nil {
		host = ip.String()
	}
	return host, ip, rawURL
}

func scanAssetString(asset map[string]any, key string) string {
	if asset == nil {
		return ""
	}
	value, _ := asset[key].(string)
	return strings.TrimSpace(value)
}

func scanURLHostname(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return scanNormalizeHost(u.Hostname())
}

func scanNormalizeHost(value string) string {
	host := strings.TrimSpace(value)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if host == "" {
		return ""
	}
	if ip, ok := egress.NormalizeIP(host); ok {
		return ip.String()
	}
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	return db.DomainKey(host)
}

func scanNormalizeDomainScope(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if ip, ok := egress.NormalizeIP(value); ok {
		return ip.String()
	}
	if parsedHost, _, err := net.SplitHostPort(value); err == nil {
		value = parsedHost
	}
	return db.DomainKey(strings.Trim(value, "[]"))
}

func scanNormalizeIP(value string) net.IP {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if ip, ok := egress.NormalizeIP(value); ok {
		return ip
	}
	return nil
}

func scanTaskScopeIP(scope db.TaskScope) net.IP {
	for _, raw := range []string{scope.Net, scope.Value, scope.Domain} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if slash := strings.IndexByte(raw, '/'); slash > 0 {
			raw = raw[:slash]
		}
		if ip := scanNormalizeIP(raw); ip != nil {
			return ip
		}
	}
	return nil
}

func scanTaskScopeCIDR(scope db.TaskScope) *net.IPNet {
	for _, raw := range []string{scope.Net, scope.Value, scope.Domain} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(raw); err == nil {
			return network
		}
		if ip := scanNormalizeIP(raw); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
			}
			return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
		}
	}
	return nil
}

func scanSampleTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			u.User = nil
			u.RawQuery = ""
			u.ForceQuery = false
			u.Fragment = ""
			raw = u.String()
		}
	} else if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	return truncateRunes(raw, scanMaxErrorRunes)
}

func scanTrimErrors(errs []string) []string {
	if len(errs) == 0 {
		return errs
	}
	limit := len(errs)
	if limit > scanMaxErrors {
		limit = scanMaxErrors
	}
	out := make([]string, 0, limit)
	for i := range limit {
		out = append(out, truncateRunes(errs[i], scanMaxErrorRunes))
	}
	return out
}
