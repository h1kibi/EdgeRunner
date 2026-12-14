package db

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// 内网域后缀：小型办公网常用单标签或这些保留后缀，公网无法解析。
var internalDomainSuffixes = []string{".local", ".internal", ".lan", ".corp", ".home", ".intra"}

var taskZoneSuffix = regexp.MustCompile(`^(direct|via:\d+|via:fh:\d+)$`)

// NormalizeTaskNetworkZone validates a caller-supplied trust zone. Empty means
// "resolve from the task asset"; global and task:<id>: suffixes produced by the
// asset resolver are accepted so one task cannot pin a cell into another
// task's namespace or invent a namespace suffix.
func NormalizeTaskNetworkZone(taskID int64, zone string) (string, error) {
	zone = strings.ToLower(strings.TrimSpace(zone))
	if zone == "" {
		return "", nil
	}
	if zone == "global" {
		return zone, nil
	}
	prefix := fmt.Sprintf("task:%d:", taskID)
	if taskID > 0 && strings.HasPrefix(zone, prefix) && taskZoneSuffix.MatchString(strings.TrimPrefix(zone, prefix)) {
		return zone, nil
	}
	return "", fmt.Errorf("network_zone 必须是 global 或 task:%d: 的 direct/via 子域", taskID)
}

// ResolveAssetNetworkZone 决定一条资产记录所属的网络域。
// 显式 network_zone 优先；私网/内部目标在任务上下文中按任务隔离，
// 其余情况返回 global，保持 taskID 为 0 与公网目标的历史行为。
func ResolveAssetNetworkZone(explicitZone string, taskID int64, viaAssetID int64, domain, ip, rawURL string) string {
	if zone := strings.TrimSpace(explicitZone); zone != "" {
		return zone
	}
	host := targetHost(domain, ip, rawURL)
	if !isPrivateTarget(host) || taskID <= 0 {
		return "global"
	}
	if viaAssetID > 0 {
		return fmt.Sprintf("task:%d:via:%d", taskID, viaAssetID)
	}
	return fmt.Sprintf("task:%d:direct", taskID)
}

// targetHost 从显式地址、域名或 URL 中取出用于私网判定的主机。
func targetHost(domain, ip, rawURL string) string {
	if ip = strings.TrimSpace(ip); ip != "" {
		return ip
	}
	if domain = DomainKey(domain); domain != "" {
		return domain
	}
	if rawURL = strings.TrimSpace(rawURL); rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return DomainKey(parsed.Hostname())
}

func isPrivateTarget(host string) bool {
	if host == "" {
		return false
	}
	if ip := parseIPOrCIDR(host); ip != nil {
		return isPrivateIP(ip)
	}
	return isInternalDomain(host)
}

// parseIPOrCIDR 接受裸地址或 CIDR，返回其中的地址前缀。
func parseIPOrCIDR(value string) net.IP {
	if ip := net.ParseIP(value); ip != nil {
		return ip
	}
	if _, network, err := net.ParseCIDR(value); err == nil {
		return network.IP
	}
	return nil
}

func isPrivateIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 10:
			return true
		case v4[0] == 172 && v4[1]&0xf0 == 16:
			return true
		case v4[0] == 192 && v4[1] == 168:
			return true
		case v4[0] == 100 && v4[1]&0xc0 == 64:
			return true
		case v4[0] == 127:
			return true
		}
		return false
	}
	if v6 := ip.To16(); v6 != nil {
		return v6[0]&0xfe == 0xfc
	}
	return false
}

func isInternalDomain(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range internalDomainSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}
