package agent

import (
	"context"
	"fmt"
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

// reproductionArg is the report_finding input shape. It deliberately omits
// evidence_status: that field is derived by the host, so a model cannot mark its
// own traffic reference as verified.
type reproductionArg struct {
	EntryPoint    string   `json:"entry_point"`
	Prerequisites []string `json:"prerequisites"`
	Steps         []struct {
		Request      string   `json:"request"`
		Response     string   `json:"response"`
		Expected     string   `json:"expected"`
		Proves       string   `json:"proves"`
		EvidenceRefs []string `json:"evidence_refs"`
		TrafficID    string   `json:"traffic_id"`
	} `json:"steps"`
	Provenance string `json:"provenance"`
}

func (a *reproductionArg) reproduction() *db.Reproduction {
	if a == nil {
		return nil
	}
	rep := &db.Reproduction{
		EntryPoint:    a.EntryPoint,
		Prerequisites: append([]string(nil), a.Prerequisites...),
		Steps:         make([]db.ReproductionStep, 0, len(a.Steps)),
		Provenance:    a.Provenance,
	}
	for _, step := range a.Steps {
		rep.Steps = append(rep.Steps, db.ReproductionStep{
			Request:      step.Request,
			Response:     step.Response,
			Expected:     step.Expected,
			Proves:       step.Proves,
			EvidenceRefs: append([]string(nil), step.EvidenceRefs...),
			TrafficID:    step.TrafficID,
		})
	}
	return rep
}

func reproductionSchema() map[string]any {
	return obj(map[string]any{
		"entry_point":   str("必填：复现入口，例如 GET /api/orders?user_id=2"),
		"prerequisites": map[string]any{"type": "array", "items": str("前置条件，例如已登录的普通用户身份"), "description": "可选，最多 20 条"},
		"steps": map[string]any{"type": "array", "description": "可选，最多 30 步；每步 request/response/expected/proves 至少一项非空，空步骤会被丢弃", "items": obj(map[string]any{
			"request":       str("请求报文"),
			"response":      str("响应报文"),
			"expected":      str("预期结果"),
			"proves":        str("该步证明的结论"),
			"evidence_refs": map[string]any{"type": "array", "items": str("证据引用 traffic:<id> / artifact:<path> / activity:<id> / node:<id> / finding:<id> / oast:<id> / listener:<name>:<seq> / db:<id> / credential:<id>")},
			"traffic_id":    str("可选：该步对应的真实流量编号，无法解析时标记为未核验"),
		})},
		"provenance": str("可选：复现来源说明"),
	}, "entry_point")
}

// validateReproductionRefs applies the same evidence-reference validation used
// by report_finding's top-level refs to every step. In particular an
// artifact:<path> must resolve inside a registered task root; the resolver in
// information.go rejects missing files and path escapes.
func (t *ToolSet) validateReproductionRefs(ctx context.Context, rep *db.Reproduction) error {
	if rep == nil {
		return nil
	}
	for i := range rep.Steps {
		step := &rep.Steps[i]
		normalized, err := db.NormalizeEvidenceRefs(t.normalizeEvidenceRefPaths(step.EvidenceRefs))
		if err != nil {
			return fmt.Errorf("复现第 %d 步 evidence_refs 无效：%w", i+1, err)
		}
		step.EvidenceRefs = normalized
		for _, ref := range normalized {
			parsed, err := db.ParseEvidenceRef(ref)
			if err != nil {
				return fmt.Errorf("复现第 %d 步 evidence_refs 无效：%w", i+1, err)
			}
			// Traffic/activity/node/finding refs are resolved by
			// resolveReproductionEvidence with the reproduction's own
			// inheritance rules; artifacts are filesystem claims, so their
			// existence and containment are checked here and now.
			if parsed.Kind != "artifact" {
				continue
			}
			if err := t.validateEvidenceRef(ctx, parsed); err != nil {
				return fmt.Errorf("复现第 %d 步：%w", i+1, err)
			}
		}
	}
	return nil
}

// resolveReproductionEvidence marks each step's traffic reference as verified
// only when it resolves to the current task or one of its direct source tasks.
// Unresolvable ids are preserved verbatim with evidence_status=unverified.
func (t *ToolSet) resolveReproductionEvidence(rep *db.Reproduction) {
	if rep == nil {
		return
	}
	var scope map[int64]bool
	for i := range rep.Steps {
		step := &rep.Steps[i]
		step.TrafficID = strings.TrimSpace(step.TrafficID)
		// A step may cite traffic only through evidence_refs. Treat a single
		// unambiguous traffic ref as the step's exchange id, so the persisted
		// reproduction still has a concrete packet reference.
		if step.TrafficID == "" {
			var trafficRefs []string
			for _, ref := range step.EvidenceRefs {
				ref = strings.TrimSpace(ref)
				if len(ref) > len("traffic:") && strings.EqualFold(ref[:len("traffic:")], "traffic:") {
					trafficRefs = append(trafficRefs, strings.TrimSpace(ref[len("traffic:"):]))
				}
			}
			if len(trafficRefs) == 1 {
				step.TrafficID = trafficRefs[0]
			}
		}
		if step.TrafficID == "" {
			if len(step.EvidenceRefs) > 0 {
				step.EvidenceStatus = db.ReproductionEvidenceUnverified
			} else {
				step.EvidenceStatus = ""
			}
			continue
		}
		step.EvidenceStatus = db.ReproductionEvidenceUnverified
		if t.trafficEv == nil || t.taskID <= 0 {
			continue
		}
		owner, err := t.trafficEv.ExchangeTaskID(step.TrafficID)
		if err != nil || owner <= 0 {
			continue
		}
		if scope == nil {
			scope = map[int64]bool{t.taskID: true}
			if t.ts != nil {
				if sourceIDs, sourceErr := t.ts.TaskSourceIDs(t.taskID); sourceErr == nil {
					for _, id := range sourceIDs {
						scope[id] = true
					}
				}
			}
		}
		if scope[owner] {
			step.EvidenceStatus = db.ReproductionEvidenceVerified
		}
	}
}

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
