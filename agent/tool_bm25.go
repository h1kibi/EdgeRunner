package agent

import (
	"encoding/json"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	bm25K1   = 1.2
	bm25B    = 0.75
	bm25TopK = 8
)

// deferredWorkerDomainTools lists specialized intranet and protocol tools whose
// full JSON schemas are withheld from the Worker prompt unless matched by the
// claimed intent text. Core execution, graph, traffic, and collaboration tools
// never enter this set.
var deferredWorkerDomainTools = map[string]bool{
	// Intranet / foothold group: mounted together by task state.
	"pivot_open":        true,
	"pivot_list":        true,
	"pivot_close":       true,
	"pivot_bridge":      true,
	"pivot_env":         true,
	"net_context":       true,
	"ssh_exec":          true,
	"db_inspect":        true,
	"tcp_send":          true,
	"listener_start":    true,
	"listener_sessions": true,
	"listener_stop":     true,
	"credential_list":   true,
	"credential_add":    true,
	"credential_verify": true,
	"credential_matrix": true,
	"channel_list":      true,
	"channel_register":  true,
	"channel_state":     true,
	// SRC business / whitebox / intelligence / traffic-model tools: unlocked
	// from the claimed intent text via BM25, not permanently present in every
	// worker schema. Core execution/state/evidence tools stay active.
	"business_probe":                 true,
	"business_health":                true,
	"business_hypotheses":            true,
	"application_model_set":          true,
	"application_model_list":         true,
	"application_model_from_traffic": true,
	"whitebox_scan":                  true,
	"lookup_intel":                   true,
	"identity_ingest":                true,
	"identity_query":                 true,
	// AD 域只读枚举适配器：按意图 BM25 解锁，不随内网分组无条件挂载到所有内网任务。
	"ad_adapter": true,
}

// intranetWorkerTools is the whole group mounted together once the task shows
// any intranet signal. Splitting it by keyword would let one tool in while its
// collaborator stays hidden, so the gate is the task state, not the wording.
var intranetWorkerTools = map[string]bool{
	"pivot_open":        true,
	"pivot_list":        true,
	"pivot_close":       true,
	"pivot_bridge":      true,
	"pivot_env":         true,
	"foothold_report":   true,
	"ssh_exec":          true,
	"db_inspect":        true,
	"tcp_send":          true,
	"credential_list":   true,
	"credential_add":    true,
	"credential_verify": true,
	"credential_matrix": true,
	"channel_list":      true,
	"channel_register":  true,
	"channel_state":     true,
}

var internalTargetText = regexp.MustCompile(`(?i)\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3})\b`)

var intranetIntentKeywords = []string{
	"pivot", "跳板", "内网", "横向", "intranet", "internal network", "socks", "via:",
}

// nonHTTPProtocolPorts are the service ports that make a target internal even
// without a private IP literal in the intent text.
var nonHTTPProtocolPorts = map[int]bool{
	22: true, 88: true, 389: true, 445: true, 1433: true,
	3306: true, 5432: true, 6379: true,
}

func intentReferencesIntranet(intent *db.Node) bool {
	text := extractIntentQueryText(intent)
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, keyword := range intranetIntentKeywords {
		if strings.Contains(lower, keyword) {
			return true
		}
	}
	return internalTargetText.MatchString(text)
}

func assetNeedsIntranetToolset(a *db.Asset) bool {
	if a == nil {
		return false
	}
	if a.ViaAssetID != nil || strings.Contains(strings.ToLower(a.NetworkZone), ":via:") {
		return true
	}
	if ip := net.ParseIP(strings.TrimSpace(a.IP)); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return true
		}
	}
	if a.Port != nil && nonHTTPProtocolPorts[*a.Port] {
		return true
	}
	for _, entry := range a.OpenPorts {
		value, ok := entry["port"]
		if !ok {
			continue
		}
		var port int
		switch v := value.(type) {
		case int:
			port = v
		case float64:
			port = int(v)
		case string:
			port, _ = strconv.Atoi(v)
		}
		if nonHTTPProtocolPorts[port] {
			return true
		}
	}
	return false
}

// workerNeedsIntranetTools answers the deterministic mounting question: does the
// task already hold an intranet foothold, a private/via asset, an untested
// credential, or an intent that explicitly names the pivot/internal network?
func workerNeedsIntranetTools(t *ToolSet, intent *db.Node) bool {
	if intentReferencesIntranet(intent) {
		return true
	}
	if t == nil {
		return false
	}
	if t.pivots != nil && len(t.pivots.List()) > 0 {
		return true
	}
	if t.footholds != nil && t.taskID > 0 {
		if footholds, err := t.footholds.ListTaskFootholds(t.taskID); err == nil {
			for _, f := range footholds {
				if f.State == "active" {
					return true
				}
			}
		}
	}
	if intent != nil && t.ts != nil && t.as != nil {
		if anchors, err := t.ts.AssetIDsForNodes([]int64{intent.ID}); err == nil {
			if assets, err := t.as.GetByIDs(anchors[intent.ID]); err == nil {
				for _, a := range assets {
					if assetNeedsIntranetToolset(a) {
						return true
					}
				}
			}
		}
	}
	if t.creds != nil && t.taskID > 0 {
		if lister, ok := t.creds.(credentialAttemptLister); ok {
			if rows, err := lister.ListCredentialAttempts(t.taskID, 50); err == nil {
				for _, row := range rows {
					if row.Status == db.AttemptUntested {
						return true
					}
				}
			}
		}
		if creds, err := t.creds.List(t.taskID); err == nil {
			for _, c := range creds {
				if c.Health == "" || c.Health == "unknown" {
					return true
				}
			}
		}
	}
	return false
}

var intentQueryFields = []string{
	"summary",
	"objective",
	"detail",
	"phase",
	"path_phase",
	"success_condition",
}

// cjkStopUnigrams filters generic functional/action Han single characters so
// single-character morpheme collisions (for example "查" in "检查" vs "查询", or
// "型" in "反射型" vs "类型") do not activate unrelated tools, while all CJK
// bigrams and domain-bearing single characters remain indexed.
var cjkStopUnigrams = buildRuneSet(
	"的了和与或在是有无不只可用按把被从到对为及等中上下内外前后单多次条个种类" +
		"型检查测试探返回发送读取写入输出结果目标任务地址名称状态参数信息内容方式模" +
		"认自本该每最已未再先后续做用由给让向并或且但如若则即都也还更很太极其" +
		"一二三四五六七八九十百千万零" +
		"大小多少长短高低新旧好坏真假正反全半空满" +
		"能会要可应该须得受限允许禁止支持包含保留提取生成创建删除修改更新设置配置" +
		"开启关闭启动停止运行执行调用请求响应处理验证校验确认判断选择指定传入接受",
)

func buildRuneSet(s string) map[rune]bool {
	out := make(map[rune]bool, len(s))
	for _, r := range s {
		out[r] = true
	}
	return out
}

// extractIntentQueryText extracts only Planner-authored intent metadata fields
// from intent.Payload and ignores any target responses, HTTP bodies, or other
// untrusted keys.
func extractIntentQueryText(intent *db.Node) string {
	if intent == nil || len(intent.Payload) == 0 {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal(intent.Payload, &payload); err != nil {
		return ""
	}
	var parts []string
	for _, key := range intentQueryFields {
		val, ok := payload[key].(string)
		if !ok {
			continue
		}
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return strings.Join(parts, " ")
}

func isASCIIWordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_'
}

func isCJKRune(r rune) bool {
	return unicode.Is(unicode.Han, r)
}

// tokenizeBM25 emits lowercase ASCII alphanumeric words (plus underscore-split
// subtokens) together with CJK character unigrams and bigrams.
func tokenizeBM25(text string) []string {
	lower := strings.ToLower(text)
	var tokens []string
	var asciiBuf []rune
	var cjkBuf []rune

	flushASCII := func() {
		if len(asciiBuf) == 0 {
			return
		}
		word := string(asciiBuf)
		asciiBuf = asciiBuf[:0]
		tokens = append(tokens, word)
		if strings.ContainsRune(word, '_') {
			for _, part := range strings.Split(word, "_") {
				if part != "" {
					tokens = append(tokens, part)
				}
			}
		}
	}

	flushCJK := func() {
		if len(cjkBuf) == 0 {
			return
		}
		for _, r := range cjkBuf {
			if !cjkStopUnigrams[r] {
				tokens = append(tokens, string(r))
			}
		}
		for i := 0; i+1 < len(cjkBuf); i++ {
			tokens = append(tokens, string(cjkBuf[i:i+2]))
		}
		cjkBuf = cjkBuf[:0]
	}

	for _, r := range lower {
		switch {
		case isASCIIWordRune(r):
			flushCJK()
			asciiBuf = append(asciiBuf, r)
		case isCJKRune(r):
			flushASCII()
			cjkBuf = append(cjkBuf, r)
		default:
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()
	return tokens
}

// applyWorkerToolSelection mounts the intranet tool group deterministically from
// task state and uses BM25 only for the remaining peripheral domain tools
// (listeners, net_context, business_probe, ingest_scan). A pure external web
// intent keeps a small toolset without guessing from keywords.
func applyWorkerToolSelection(t *ToolSet, intent *db.Node, tools []actool.CoreTool, def DeferredInfo) DeferredInfo {
	alreadyDeferred := make(map[string]bool, len(def.Deferred))
	for _, name := range def.Deferred {
		alreadyDeferred[name] = true
	}

	seen := make(map[string]bool, len(tools))
	mountIntranet := workerNeedsIntranetTools(t, intent)
	var intranetCandidates, scoredCandidates []actool.CoreTool
	for _, tool := range tools {
		if tool == nil {
			continue
		}
		name := tool.Name()
		if seen[name] || alreadyDeferred[name] || !deferredWorkerDomainTools[name] {
			continue
		}
		seen[name] = true
		if intranetWorkerTools[name] {
			intranetCandidates = append(intranetCandidates, tool)
		} else {
			scoredCandidates = append(scoredCandidates, tool)
		}
	}

	var toDefer []string
	if !mountIntranet {
		for _, tool := range intranetCandidates {
			toDefer = append(toDefer, tool.Name())
		}
	}
	if len(scoredCandidates) == 0 && len(toDefer) == 0 {
		return def
	}

	keepActive := map[string]bool{}
	queryTokens := dedupeTokens(tokenizeBM25(extractIntentQueryText(intent)))
	if len(queryTokens) > 0 && len(scoredCandidates) > 0 {
		type docEntry struct {
			name string
			tf   map[string]int
			dl   int
		}
		docs := make([]docEntry, len(scoredCandidates))
		df := map[string]int{}
		totalDL := 0
		for i, c := range scoredCandidates {
			toks := tokenizeBM25(c.Name() + " " + c.Description())
			tf := make(map[string]int, len(toks))
			for _, tok := range toks {
				tf[tok]++
			}
			for tok := range tf {
				df[tok]++
			}
			docs[i] = docEntry{name: c.Name(), tf: tf, dl: len(toks)}
			totalDL += len(toks)
		}

		avgDL := float64(totalDL) / float64(len(docs))
		if avgDL <= 0 {
			avgDL = 1
		}
		nDocs := float64(len(docs))

		type scoredTool struct {
			name  string
			score float64
		}
		var scored []scoredTool
		for _, doc := range docs {
			var score float64
			dl := float64(doc.dl)
			for _, qt := range queryTokens {
				count := doc.tf[qt]
				if count == 0 {
					continue
				}
				docFreq := float64(df[qt])
				idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
				tf := float64(count)
				norm := (tf * (bm25K1 + 1.0)) / (tf + bm25K1*(1.0-bm25B+bm25B*(dl/avgDL)))
				score += idf * norm
			}
			if score > 0 {
				scored = append(scored, scoredTool{name: doc.name, score: score})
			}
		}

		sort.Slice(scored, func(i, j int) bool {
			if scored[i].score != scored[j].score {
				return scored[i].score > scored[j].score
			}
			return scored[i].name < scored[j].name
		})
		if len(scored) > bm25TopK {
			scored = scored[:bm25TopK]
		}
		for _, item := range scored {
			keepActive[item.name] = true
		}
	}

	for _, tool := range scoredCandidates {
		if name := tool.Name(); !keepActive[name] {
			toDefer = append(toDefer, name)
		}
	}
	if len(toDefer) == 0 {
		return def
	}

	if def.Unlock == nil {
		def.Unlock = actool.NewUnlockSet(def.Deferred...)
	}
	def.Deferred = appendUniqueStrings(def.Deferred, toDefer...)
	def.GlobalNames = appendUniqueStrings(def.GlobalNames, toDefer...)
	def.Unlock.Add(toDefer...)
	return def
}

func dedupeTokens(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, tok := range in {
		if tok == "" || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
	}
	return out
}

func appendUniqueStrings(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst)+len(items))
	out := make([]string, 0, len(dst)+len(items))
	for _, s := range dst {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, s := range items {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
