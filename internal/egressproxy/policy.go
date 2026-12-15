// Package egressproxy implements a standalone default-deny outbound proxy with
// HTTP CONNECT, plain HTTP and SOCKS5 support, DNS pinning and JSONL auditing.
package egressproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ResolveFunc resolves a hostname to all of its addresses. It is injectable so
// tests never touch DNS or the network.
type ResolveFunc func(ctx context.Context, host string) ([]net.IP, error)

// Dialer is the TCP connection constructor used after a destination has been
// authorized and pinned. *net.Dialer satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// SystemResolver resolves through the operating system resolver.
func SystemResolver(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP != nil {
			out = append(out, addr.IP)
		}
	}
	return out, nil
}

// PolicyConfig is the declarative policy input. Every list is optional; an
// empty allow list denies everything.
type PolicyConfig struct {
	AllowedDomains []string
	AllowedCIDRs   []string
	DeniedDomains  []string
	DeniedCIDRs    []string
	// BlockedHosts adds hostnames that are always refused, even if an allow
	// rule matches. Exact names and ".suffix" entries are supported.
	BlockedHosts []string
}

// Decision is one policy evaluation result. PinnedIPs contains every resolved
// address that passed the checks, in resolver order; callers must dial only
// these addresses and never resolve again.
type Decision struct {
	Allowed   bool
	Reason    string
	Rule      string
	Match     string
	Host      string
	Port      int
	PinnedIPs []net.IP
}

// PinnedIP returns the first pinned address, or nil when denied.
func (d Decision) PinnedIP() net.IP {
	if len(d.PinnedIPs) == 0 {
		return nil
	}
	return d.PinnedIPs[0]
}

type domainRule struct {
	raw    string
	host   string
	suffix bool
}

type cidrRule struct {
	raw    string
	prefix netip.Prefix
}

// Policy is immutable after construction and safe for concurrent use.
type Policy struct {
	allowedDomains []domainRule
	allowedCIDRs   []cidrRule
	deniedDomains  []domainRule
	deniedCIDRs    []cidrRule
	blockedHosts   []domainRule
}

var (
	defaultBlockedHosts = []string{
		"localhost",
		".localhost",
		"metadata",
		"metadata.google.internal",
		"metadata.goog",
		"instance-data",
		"instance-data.ec2.internal",
	}
	metadataPrefixes = mustPrefixes(
		"169.254.169.254/32",
		"169.254.170.2/32",
		"100.100.100.200/32",
		"fd00:ec2::254/128",
	)
	alwaysBlockedIPv4 = []namedPrefix{
		{"blocked_loopback", mustPrefix("127.0.0.0/8")},
		{"blocked_link_local", mustPrefix("169.254.0.0/16")},
		{"blocked_unspecified", mustPrefix("0.0.0.0/8")},
		{"blocked_multicast", mustPrefix("224.0.0.0/4")},
		{"blocked_broadcast", mustPrefix("255.255.255.255/32")},
		{"blocked_reserved", mustPrefix("240.0.0.0/4")},
	}
	alwaysBlockedIPv6 = []namedPrefix{
		{"blocked_loopback", mustPrefix("::1/128")},
		{"blocked_link_local", mustPrefix("fe80::/10")},
		{"blocked_unspecified", mustPrefix("::/128")},
		{"blocked_multicast", mustPrefix("ff00::/8")},
	}
)

type namedPrefix struct {
	name   string
	prefix netip.Prefix
}

func mustPrefix(s string) netip.Prefix {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		panic(err)
	}
	return p
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, mustPrefix(s))
	}
	return out
}

// NewPolicy compiles and validates a Policy. Invalid rules fail construction
// instead of silently widening or narrowing the policy.
func NewPolicy(cfg PolicyConfig) (*Policy, error) {
	p := &Policy{}
	var err error
	if p.allowedDomains, err = parseDomainRules("allowed domain", cfg.AllowedDomains); err != nil {
		return nil, err
	}
	if p.deniedDomains, err = parseDomainRules("denied domain", cfg.DeniedDomains); err != nil {
		return nil, err
	}
	blocked := append(append([]string{}, defaultBlockedHosts...), cfg.BlockedHosts...)
	if p.blockedHosts, err = parseDomainRules("blocked host", blocked); err != nil {
		return nil, err
	}
	if p.allowedCIDRs, err = parseCIDRRules("allowed CIDR", cfg.AllowedCIDRs); err != nil {
		return nil, err
	}
	if p.deniedCIDRs, err = parseCIDRRules("denied CIDR", cfg.DeniedCIDRs); err != nil {
		return nil, err
	}
	return p, nil
}

func parseDomainRules(kind string, entries []string) ([]domainRule, error) {
	out := make([]domainRule, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		rule, err := parseDomainRule(raw)
		if err != nil {
			return nil, fmt.Errorf("%s %q: %w", kind, raw, err)
		}
		key := rule.host
		if rule.suffix {
			key = "." + key
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, rule)
	}
	return out, nil
}

func parseDomainRule(raw string) (domainRule, error) {
	if raw == "" {
		return domainRule{}, errors.New("规则为空")
	}
	if len(raw) > 254 {
		return domainRule{}, errors.New("规则过长")
	}
	if !utf8.ValidString(raw) {
		return domainRule{}, errors.New("规则不是有效 UTF-8")
	}
	if hasSpaceOrControl(raw) {
		return domainRule{}, errors.New("规则包含空白或控制字符")
	}
	for i := range len(raw) {
		if raw[i] >= 0x80 {
			return domainRule{}, errors.New("域名必须为 ASCII 规范化形式（拒绝未规范化 IDN）")
		}
	}
	suffix := false
	s := raw
	if strings.HasPrefix(s, ".") {
		suffix = true
		s = s[1:]
	}
	if strings.HasPrefix(s, ".") {
		return domainRule{}, errors.New("存在空标签")
	}
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".")
	host, err := validateDomainName(s)
	if err != nil {
		return domainRule{}, err
	}
	return domainRule{raw: raw, host: host, suffix: suffix}, nil
}

func parseCIDRRules(kind string, entries []string) ([]cidrRule, error) {
	out := make([]cidrRule, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		if raw == "" || len(raw) > 64 {
			return nil, fmt.Errorf("%s %q: 无效或超长", kind, raw)
		}
		if hasSpaceOrControl(raw) {
			return nil, fmt.Errorf("%s %q: 包含空白或控制字符", kind, raw)
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("%s %q: 无效 CIDR", kind, raw)
		}
		addr := prefix.Addr()
		if addr.Zone() != "" {
			return nil, fmt.Errorf("%s %q: 不允许携带地址区域", kind, raw)
		}
		if addr.Is4In6() {
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		key := prefix.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cidrRule{raw: raw, prefix: prefix})
	}
	return out, nil
}

func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func validateDomainName(s string) (string, error) {
	if s == "" {
		return "", errors.New("域名为空")
	}
	if len(s) > 253 {
		return "", errors.New("域名过长")
	}
	if strings.ContainsAny(s, ":/@?#\\[]*%") {
		return "", errors.New("域名包含 URL 或非法字符")
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if label == "" {
			return "", errors.New("存在空标签")
		}
		if len(label) > 63 {
			return "", errors.New("域名标签过长")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("域名标签不能以连字符开头或结尾")
		}
		for i := range len(label) {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return "", errors.New("域名包含非法字符")
		}
	}
	if isAllDigitsAndDots(s) {
		return "", errors.New("形似 IP 的域名无效")
	}
	return s, nil
}

func isAllDigitsAndDots(s string) bool {
	hasDot := false
	for i := range len(s) {
		switch {
		case s[i] == '.':
			hasDot = true
		case s[i] >= '0' && s[i] <= '9':
		default:
			return false
		}
	}
	return hasDot
}

func normalizeIP(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

func (p *Policy) matchDomain(rules []domainRule, host string) (domainRule, bool) {
	for _, r := range rules {
		if r.suffix {
			if strings.HasSuffix(host, "."+r.host) {
				return r, true
			}
			continue
		}
		if host == r.host {
			return r, true
		}
	}
	return domainRule{}, false
}

func (p *Policy) matchCIDR(rules []cidrRule, addr netip.Addr) (cidrRule, bool) {
	for _, r := range rules {
		if r.prefix.Contains(addr) {
			return r, true
		}
	}
	return cidrRule{}, false
}

// SplitHostPort normalizes host, IPv4, bracketed or bare IPv6 and host:port
// target forms. defaultPort is used only when the input carries no port; pass
// 0 to require an explicit port.
func SplitHostPort(raw string, defaultPort int) (host string, port int, err error) {
	if raw == "" {
		return "", 0, errors.New("目标为空")
	}
	if hasSpaceOrControl(raw) {
		return "", 0, errors.New("目标包含空白或控制字符")
	}
	hostPart := raw
	portStr := ""
	hasPort := false
	switch {
	case strings.HasPrefix(raw, "["):
		end := strings.Index(raw, "]")
		if end < 0 {
			return "", 0, errors.New("IPv6 地址缺少右括号")
		}
		hostPart = raw[1:end]
		rest := raw[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, errors.New("IPv6 地址后存在非法字符")
			}
			portStr = rest[1:]
			hasPort = true
		}
	case strings.Count(raw, ":") == 1:
		var splitErr error
		hostPart, portStr, splitErr = net.SplitHostPort(raw)
		if splitErr != nil {
			return "", 0, errors.New("目标端口格式无效")
		}
		hasPort = true
	case strings.Count(raw, ":") > 1:
		// Bare IPv6 literal.
		hostPart = raw
	default:
		hostPart = raw
	}
	if hasPort {
		if portStr == "" {
			return "", 0, errors.New("端口为空")
		}
		n, convErr := strconv.Atoi(portStr)
		if convErr != nil || n < 1 || n > 65535 {
			return "", 0, errors.New("端口必须在 1-65535 之间")
		}
		port = n
	} else if defaultPort != 0 {
		if defaultPort < 1 || defaultPort > 65535 {
			return "", 0, errors.New("默认端口必须在 1-65535 之间")
		}
		port = defaultPort
	} else {
		return "", 0, errors.New("缺少端口")
	}
	host = strings.TrimPrefix(strings.TrimSuffix(hostPart, "]"), "[")
	if host == "" {
		return "", 0, errors.New("主机为空")
	}
	return host, port, nil
}

// normalizeHost lowers and strips a single trailing dot from domain names,
// strips IPv6 brackets, and rejects raw IDN, whitespace and control characters.
func normalizeHost(host string) (string, netip.Addr, bool, error) {
	if host == "" {
		return "", netip.Addr{}, false, errors.New("主机为空")
	}
	if len(host) > 512 {
		return "", netip.Addr{}, false, errors.New("主机过长")
	}
	if !utf8.ValidString(host) {
		return "", netip.Addr{}, false, errors.New("主机不是有效 UTF-8")
	}
	if hasSpaceOrControl(host) {
		return "", netip.Addr{}, false, errors.New("主机包含空白或控制字符")
	}
	for i := range len(host) {
		if host[i] >= 0x80 {
			return "", netip.Addr{}, false, errors.New("主机必须为 ASCII 规范化形式（拒绝未规范化 IDN）")
		}
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", netip.Addr{}, false, errors.New("不允许携带 IPv6 区域标识")
		}
		addr = addr.Unmap()
		if !addr.IsValid() {
			return "", netip.Addr{}, false, errors.New("IP 地址无效")
		}
		return addr.String(), addr, true, nil
	}
	if strings.Contains(host, ":") {
		return "", netip.Addr{}, false, errors.New("主机包含非法冒号")
	}
	lower := strings.ToLower(host)
	lower = strings.TrimSuffix(lower, ".")
	name, err := validateDomainName(lower)
	if err != nil {
		return "", netip.Addr{}, false, err
	}
	return name, netip.Addr{}, false, nil
}

// ParseTarget accepts either a bare host together with port or a combined
// target form ("host:port", "[v6]:port", bare IPv4/IPv6). When raw already
// carries a port it must agree with port, or port must be 0.
func ParseTarget(raw string, port int) (host string, outPort int, err error) {
	if port < 0 || port > 65535 {
		return "", 0, errors.New("端口必须在 1-65535 之间")
	}
	// SplitHostPort with default 0 is attempted only when the string carries
	// a port; otherwise the explicit port argument is authoritative.
	if raw == "" {
		return "", 0, errors.New("主机为空")
	}
	hasEmbeddedPort := false
	if strings.HasPrefix(raw, "[") {
		if end := strings.Index(raw, "]"); end >= 0 && len(raw) > end+1 && raw[end+1] == ':' {
			hasEmbeddedPort = true
		}
	} else if !strings.Contains(raw, ":") {
		hasEmbeddedPort = false
	} else if strings.Count(raw, ":") == 1 {
		hasEmbeddedPort = true
	}
	if hasEmbeddedPort {
		h, p, splitErr := SplitHostPort(raw, 0)
		if splitErr != nil {
			return "", 0, splitErr
		}
		if port != 0 && port != p {
			return "", 0, errors.New("主机中的端口与显式端口不一致")
		}
		return h, p, nil
	}
	if port == 0 {
		return "", 0, errors.New("端口必须在 1-65535 之间")
	}
	h, ip, isIP, normErr := normalizeHost(raw)
	if normErr != nil {
		return "", 0, normErr
	}
	if isIP {
		return ip.String(), port, nil
	}
	return h, port, nil
}

// CheckHost evaluates one destination. An error is returned for malformed
// targets and DNS resolution failures; the Decision is always populated and
// denied in every failure case. Policy denials return a nil error.
func (p *Policy) CheckHost(ctx context.Context, resolve ResolveFunc, host string, port int) (Decision, error) {
	dec := Decision{Port: port}
	norm, literal, isIP, err := normalizeHost(host)
	if err != nil {
		dec.Reason = "invalid_host"
		dec.Rule = "validation"
		dec.Match = err.Error()
		return dec, err
	}
	if port < 1 || port > 65535 {
		dec.Host = norm
		dec.Reason = "invalid_port"
		dec.Rule = "validation"
		dec.Match = "port out of range"
		return dec, errors.New("端口必须在 1-65535 之间")
	}
	dec.Host = norm

	if rule, blocked := p.matchDomain(p.blockedHosts, norm); blocked && !isIP {
		dec.Reason = "blocked_host"
		dec.Rule = "blocked_host"
		dec.Match = rule.raw
		return dec, nil
	}

	if isIP {
		return p.checkLiteralIP(dec, literal)
	}

	if rule, denied := p.matchDomain(p.deniedDomains, norm); denied {
		dec.Reason = "denied_domain"
		dec.Rule = "deny_domain"
		dec.Match = rule.raw
		return dec, nil
	}
	if len(p.allowedDomains) == 0 {
		dec.Reason = "default_deny"
		dec.Rule = "default_deny"
		dec.Match = "allowed_domains empty"
		return dec, nil
	}
	allowedRule, allowed := p.matchDomain(p.allowedDomains, norm)
	if !allowed {
		dec.Reason = "domain_not_allowed"
		dec.Rule = "default_deny"
		dec.Match = norm
		return dec, nil
	}

	if resolve == nil {
		resolve = SystemResolver
	}
	ips, resolveErr := resolve(ctx, norm)
	if resolveErr != nil {
		dec.Reason = "dns_resolution_failed"
		dec.Rule = "dns"
		dec.Match = norm
		return dec, resolveErr
	}
	if len(ips) == 0 {
		dec.Reason = "dns_no_addresses"
		dec.Rule = "dns"
		dec.Match = norm
		return dec, nil
	}

	pinned := make([]net.IP, 0, len(ips))
	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, rawIP := range ips {
		addr, ok := normalizeIP(rawIP)
		if !ok {
			dec.Reason = "dns_invalid_address"
			dec.Rule = "dns"
			dec.Match = norm
			return dec, nil
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if deny := p.checkIPRules(addr, len(p.allowedCIDRs) > 0); deny != nil {
			dec.Reason = deny.Reason
			dec.Rule = deny.Rule
			dec.Match = deny.Match
			return dec, nil
		}
		ip := net.IP(addr.AsSlice())
		pinned = append(pinned, ip)
	}
	dec.Allowed = true
	dec.Reason = "allowed_domain"
	dec.Rule = "allow_domain"
	dec.Match = allowedRule.raw
	dec.PinnedIPs = pinned
	return dec, nil
}

func (p *Policy) checkLiteralIP(dec Decision, addr netip.Addr) (Decision, error) {
	deny := p.checkIPRules(addr, true)
	if deny != nil {
		dec.Reason = deny.Reason
		dec.Rule = deny.Rule
		dec.Match = deny.Match
		return dec, nil
	}
	dec.Allowed = true
	dec.Reason = "allowed_ip"
	dec.Rule = "allow_cidr"
	dec.Match = addr.String()
	dec.PinnedIPs = []net.IP{net.IP(addr.AsSlice())}
	return dec, nil
}

func (p *Policy) checkIPRules(addr netip.Addr, requireAllowedCIDR bool) *Decision {
	for _, prefix := range metadataPrefixes {
		if prefix.Contains(addr) {
			return &Decision{Reason: "blocked_metadata", Rule: "always_block_metadata", Match: addr.String()}
		}
	}
	list := alwaysBlockedIPv4
	if addr.Is6() {
		list = alwaysBlockedIPv6
	}
	for _, entry := range list {
		if entry.prefix.Contains(addr) {
			return &Decision{Reason: entry.name, Rule: "always_block_ip", Match: addr.String()}
		}
	}
	if rule, denied := p.matchCIDR(p.deniedCIDRs, addr); denied {
		return &Decision{Reason: "denied_cidr", Rule: "deny_cidr", Match: rule.raw}
	}
	if len(p.allowedCIDRs) > 0 {
		if _, allowed := p.matchCIDR(p.allowedCIDRs, addr); !allowed {
			return &Decision{Reason: "ip_not_allowed", Rule: "default_deny", Match: addr.String()}
		}
	} else if requireAllowedCIDR {
		return &Decision{Reason: "ip_not_allowed", Rule: "default_deny", Match: addr.String()}
	}
	return nil
}

// DialContext authorizes host:port, dials only the pinned resolved IPs and
// never falls back to the system resolver. The Decision is returned for audit
// even on failure.
func (p *Policy) DialContext(ctx context.Context, dial Dialer, resolve ResolveFunc, host string, port int) (net.Conn, Decision, error) {
	dec, err := p.CheckHost(ctx, resolve, host, port)
	if !dec.Allowed {
		return nil, dec, err
	}
	if dial == nil {
		dial = &net.Dialer{}
	}
	var lastErr error
	for _, ip := range dec.PinnedIPs {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(dec.Port))
		conn, dialErr := dial.DialContext(ctx, "tcp", addr)
		if dialErr == nil {
			return conn, dec, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("没有可拨号的已授权地址")
	}
	return nil, dec, lastErr
}

// DialTimeout is a small helper for callers constructing a default dialer.
func DialTimeout(d time.Duration) Dialer {
	return &net.Dialer{Timeout: d}
}
