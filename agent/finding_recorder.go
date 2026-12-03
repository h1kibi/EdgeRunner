package agent

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**漏洞流量证据（可选）**：调用 report_finding 上报漏洞时，如有已查看并确认支持漏洞结论的 HTTP 请求/响应，可用 traffic_refs 按复现顺序绑定真实 ID；域名和时间只作候选筛选，不推定关联。TCP 等非 HTTP 漏洞、未采集或无确切匹配时省略或传 []，在 evidence 保留命令输出、日志等其他可验证证据，建议说明未绑定原因。不要猜测 ID，也不要仅为补包重复探测。"

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }

var (
	urlHostPattern       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
	ipv4Pattern          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6TokenPattern     = regexp.MustCompile(`[0-9A-Fa-f:.]+`)
	hostnameTokenPattern = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`)
)

// reconcileFindingAssetIDs corrects a report whose asset_ids name only a public
// entry point while the evidence names a different in-scope host. Corrections
// are limited to assets already registered for this task.
func (t *ToolSet) reconcileFindingAssetIDs(summary, evidence string, requested []int64) (resolved []int64, corrected bool) {
	if t.as == nil || t.taskID <= 0 {
		return requested, false
	}
	hosts := mentionedHosts(summary, evidence)
	if len(hosts) == 0 {
		return requested, false
	}
	assets, err := t.as.QueryByTask(t.taskID, "", 500, 0)
	if err != nil {
		return requested, false
	}
	byID := make(map[int64]*db.Asset, len(assets))
	matched := make([]int64, 0, len(assets))
	for _, ast := range assets {
		byID[ast.ID] = ast
		if assetMatchesHosts(ast, hosts) {
			matched = append(matched, ast.ID)
		}
	}
	if len(matched) == 0 {
		return requested, false
	}
	requestedMatches := false
	missing := false
	for _, id := range requested {
		if ast := byID[id]; ast != nil && assetMatchesHosts(ast, hosts) {
			requestedMatches = true
		}
	}
	for _, id := range matched {
		if !containsAssetID(requested, id) {
			missing = true
			break
		}
	}
	if !missing {
		return requested, false
	}
	if !requestedMatches {
		return matched, true
	}
	return appendUniqueInt64(append([]int64(nil), requested...), matched...), true
}

func mentionedHosts(texts ...string) map[string]bool {
	hosts := map[string]bool{}
	for _, text := range texts {
		for _, raw := range urlHostPattern.FindAllString(text, -1) {
			u, err := url.Parse(strings.TrimRight(raw, ".,;)]}"))
			if err != nil {
				continue
			}
			if host := strings.ToLower(u.Hostname()); host != "" {
				hosts[host] = true
			}
		}
		for _, raw := range ipv4Pattern.FindAllString(text, -1) {
			if ip := net.ParseIP(raw); ip != nil {
				hosts[ip.String()] = true
			}
		}
		for _, raw := range ipv6TokenPattern.FindAllString(text, -1) {
			candidate := strings.Trim(raw, "[](),.;")
			if !strings.Contains(candidate, ":") {
				continue
			}
			if ip := net.ParseIP(candidate); ip != nil {
				hosts[ip.String()] = true
			}
		}
		for _, raw := range hostnameTokenPattern.FindAllString(text, -1) {
			host := strings.ToLower(strings.TrimSuffix(raw, "."))
			if host != "" && net.ParseIP(host) == nil {
				hosts[host] = true
			}
		}
	}
	return hosts
}

func assetMatchesHosts(asset *db.Asset, hosts map[string]bool) bool {
	if asset == nil {
		return false
	}
	if ip := net.ParseIP(strings.TrimSpace(asset.IP)); ip != nil && hosts[ip.String()] {
		return true
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(asset.Domain), "."))
	if domain != "" && hosts[domain] {
		return true
	}
	if raw := strings.TrimSpace(asset.URL); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			host := strings.ToLower(u.Hostname())
			if host != "" && hosts[host] {
				return true
			}
			if ip := net.ParseIP(host); ip != nil && hosts[ip.String()] {
				return true
			}
		}
	}
	return false
}

func containsAssetID(values []int64, want int64) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
