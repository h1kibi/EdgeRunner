package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// impactAssessment is the deterministic WP4 self-check result. It classifies
// evidence into an impact level and names the gaps; it never blocks a finding
// from being recorded and never changes severity or triage state.
type impactAssessment struct {
	ImpactLevel string   `json:"impact_level"`
	Score       int      `json:"score"`
	Missing     []string `json:"missing"`
	SrcReady    bool     `json:"src_ready"`
	Suggestions []string `json:"suggestions"`
}

type impactInput struct {
	Summary      string
	Evidence     string
	ImpactLevel  string
	IdentityA    string
	IdentityB    string
	RecordCount  int
	WriteTest    bool
	ReadBack     bool
	EvidenceRefs []string
}

// boolish accepts true/false plus the string forms a model commonly emits.
type boolish bool

func (b *boolish) UnmarshalJSON(raw []byte) error {
	value := strings.TrimSpace(string(raw))
	switch {
	case value == "true", value == `"true"`, value == `"yes"`, value == `"1"`:
		*b = true
	case value == "false", value == `"false"`, value == `"no"`, value == `"0"`, value == "null", value == "":
		*b = false
	default:
		return fmt.Errorf("bool 字段只接受 true/false")
	}
	return nil
}

func (t *ToolSet) evidenceCheck() actool.CoreTool {
	return readTool("evidence_check",
		"上报前自检影响证据：按 L0（版本/指纹/公开 CVE/登录页 200）、L1（输入到达后端并产生可测变化）、L2（读取真实数据并给出数量、字段或样本）、L3（不同身份的权限差异或管理操作差异）、L4（对自建对象写入或控制并可回读）判定影响层级。返回 impact_level、score、missing、src_ready、suggestions。只做文本与结构化字段判断，不调用模型，不阻断漏洞入库。",
		obj(map[string]any{
			"summary":      str("漏洞摘要"),
			"evidence":     map[string]any{"type": "string", "description": "证据文本；也接受字符串数组，按换行合并"},
			"impact_level": map[string]any{"type": "string", "enum": []string{"L0", "L1", "L2", "L3", "L4"}, "description": "可选：你当前自评的层级，工具会与证据对照并列出差距"},
			"identity_a":   str("可选：身份 A 的描述或凭据标识（不要填秘密）"),
			"identity_b":   str("可选：身份 B 的描述或凭据标识（不要填秘密）"),
			"record_count": intp("可选：实际读取到的记录条数"),
			"write_test":   map[string]any{"type": "boolean", "default": false, "description": "是否对自建对象执行了写入或控制操作"},
			"readback":     map[string]any{"type": "boolean", "default": false, "description": "写入后是否回读并确认影响"},
			"evidence_refs": map[string]any{
				"type": "array", "items": map[string]any{"type": "string"},
				"description": "可回查证据引用，如 traffic:<id> / artifact:<path> / activity:<id> / oast:<id>",
			},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Summary      string          `json:"summary"`
				Evidence     json.RawMessage `json:"evidence"`
				ImpactLevel  string          `json:"impact_level"`
				IdentityA    string          `json:"identity_a"`
				IdentityB    string          `json:"identity_b"`
				RecordCount  int             `json:"record_count"`
				WriteTest    boolish         `json:"write_test"`
				ReadBack     boolish         `json:"readback"`
				EvidenceRefs []string        `json:"evidence_refs"`
			}
			if len(strings.TrimSpace(string(in))) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("evidence_check 参数不是合法 JSON：" + err.Error()), nil
				}
			}
			result := assessImpact(impactInput{
				Summary: a.Summary, Evidence: evidenceText(a.Evidence), ImpactLevel: a.ImpactLevel,
				IdentityA: a.IdentityA, IdentityB: a.IdentityB, RecordCount: a.RecordCount,
				WriteTest: bool(a.WriteTest), ReadBack: bool(a.ReadBack), EvidenceRefs: a.EvidenceRefs,
			})
			return jsonResult(result)
		})
}

func evidenceText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var items []string
	if json.Unmarshal(raw, &items) == nil {
		return strings.Join(items, "\n")
	}
	var values []any
	if json.Unmarshal(raw, &values) == nil {
		parts := make([]string, 0, len(values))
		for _, value := range values {
			parts = append(parts, fmt.Sprint(value))
		}
		return strings.Join(parts, "\n")
	}
	return strings.Trim(string(raw), `"`)
}

var (
	impactDataPattern     = regexp.MustCompile(`(?i)(\d+\s*(?:条|records?|rows?)|读取到|读取了|查询到|查到|导出|泄露了|返回了.*(?:字段|记录|数据|邮箱|手机号|地址)|字段|样本|dump|exported|retrieved)`)
	impactChangePattern   = regexp.MustCompile(`(?i)(延迟|耗时|响应长度|长度变化|状态码变化|响应差异|结果差异|行为差异|时间盲注|布尔|报错|500|time\s*delay|sleep|blind|dns|oob|回调|callback)`)
	impactIdentityPattern = regexp.MustCompile(`(?i)(越权|未授权|不同身份|另一(?:个)?用户|权限差异|身份\s*[AB]|账号\s*[AB]|两个(?:身份|账号|用户)|(?:管理员|普通用户).{0,40}(?:管理员|普通用户|无权|不可|403)|identity|another user|different user)`)
	impactL0Pattern       = regexp.MustCompile(`(?i)(版本|version|指纹|fingerprint|banner|cve-|公开\s*cve|登录页|login page|server:|apache|nginx|php/|tomcat)`)
	impactWritePattern    = regexp.MustCompile(`(?i)(自建|测试对象|测试账号|test object).{0,40}(写入|新增|创建|修改|更新|删除)|(写入|新增|创建|修改|更新|删除).{0,40}(自建|测试对象)`)
	impactReadbackPattern = regexp.MustCompile(`(?i)(回读|再次读取|重新读取|写入后.{0,20}(?:读取|查询|返回)|read\s*-?\s*back)`)
)

func assessImpact(in impactInput) impactAssessment {
	text := strings.ToLower(strings.Join([]string{in.Summary, in.Evidence}, "\n"))
	refs := make([]string, 0, len(in.EvidenceRefs))
	for _, ref := range in.EvidenceRefs {
		if strings.TrimSpace(ref) != "" {
			refs = append(refs, strings.TrimSpace(ref))
		}
	}
	hasData := in.RecordCount > 0 || impactDataPattern.MatchString(text)
	bothIdentities := strings.TrimSpace(in.IdentityA) != "" && strings.TrimSpace(in.IdentityB) != ""
	hasIdentityDiff := (bothIdentities || impactIdentityPattern.MatchString(text)) && hasData
	writeSignal := in.WriteTest || impactWritePattern.MatchString(text)
	readbackSignal := in.ReadBack || impactReadbackPattern.MatchString(text)
	hasWrite := writeSignal && readbackSignal
	hasChange := impactChangePattern.MatchString(text)

	rank := 0
	switch {
	case hasWrite:
		rank = 4
	case hasIdentityDiff:
		rank = 3
	case hasData:
		rank = 2
	case hasChange:
		rank = 1
	}
	claimedRank := parseImpactRank(in.ImpactLevel)
	level := rankName(rank)
	missing := make([]string, 0, 4)
	if rank < 2 {
		missing = append(missing, "影响：尚未证明读取真实数据（至少 L2）")
		missing = append(missing, "数据量：未提供读取记录数量、字段或样本")
		if rank == 0 && impactL0Pattern.MatchString(text) {
			missing = append(missing, "证据：版本、指纹、公开 CVE 或登录页 200 只算线索")
		}
	}
	if writeSignal && !readbackSignal {
		missing = append(missing, "回读：写入测试没有回读结果，不能判 L4")
	}
	if readbackSignal && !writeSignal {
		missing = append(missing, "写入：只有回读声明，缺少对自建对象的写入测试")
	}
	if (strings.TrimSpace(in.IdentityA) == "") != (strings.TrimSpace(in.IdentityB) == "") {
		missing = append(missing, "身份对照：需要同时提供 identity_a 与 identity_b")
	}
	if bothIdentities && !hasData {
		missing = append(missing, "数据量：双身份对照未给出读取记录数量、字段或样本")
	}
	if len(refs) == 0 {
		missing = append(missing, "证据引用：未提供 evidence_refs")
	}
	if claimedRank > rank {
		missing = append(missing, fmt.Sprintf("层级：自评 %s，但当前证据只支持 %s", rankName(claimedRank), level))
	}

	score := []int{10, 30, 55, 78, 92}[rank]
	if len(refs) > 0 && score < 100 {
		score += 5
	}
	if rank >= 2 && score > 100 {
		score = 100
	}
	srcReady := rank >= 2
	return impactAssessment{
		ImpactLevel: level,
		Score:       score,
		Missing:     missing,
		SrcReady:    srcReady,
		Suggestions: impactSuggestions(rank, in, len(refs)),
	}
}

func parseImpactRank(raw string) int {
	value := strings.ToUpper(strings.TrimSpace(raw))
	switch value {
	case "L0", "0":
		return 0
	case "L1", "1":
		return 1
	case "L2", "2":
		return 2
	case "L3", "3":
		return 3
	case "L4", "4":
		return 4
	}
	return -1
}

func rankName(rank int) string {
	if rank < 0 {
		return "L0"
	}
	if rank > 4 {
		rank = 4
	}
	return "L" + strconv.Itoa(rank)
}

func impactSuggestions(rank int, in impactInput, refCount int) []string {
	out := make([]string, 0, 4)
	switch {
	case rank <= 1:
		out = append(out,
			"先用可回查的请求/响应或命令输出证明输入到达后端并产生可测变化（L1）",
			"继续读取真实数据，给出记录数量、字段或样本（L2）；高危与严重漏洞至少做到 L2 再上报",
		)
	case rank == 2:
		out = append(out,
			"如需升级到 L3，用两个身份访问同一资源并对比数量、字段或可管理操作",
			"如需升级到 L4，对自建测试对象执行写入或控制，并回读确认影响",
		)
	case rank == 3:
		out = append(out, "如需升级到 L4，对自建对象执行写入或控制，并回读确认影响")
	default:
		out = append(out, "保持回读证据与可回查引用，避免只写结论")
	}
	if refCount == 0 {
		out = append(out, "补充 evidence_refs（traffic/artifact/activity/oast），让结论可回查")
	}
	if in.RecordCount > 0 {
		out = append(out, "在报告中写明读取来源、数量、字段与脱敏后的样本")
	}
	return out
}
