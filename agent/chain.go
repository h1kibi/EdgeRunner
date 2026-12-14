package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// FindingFollowupReceipt is the report_finding followup summary. It never
// changes the finding itself; it only reports which continuation was attempted.
type FindingFollowupReceipt struct {
	Kind     string `json:"kind,omitempty"`
	State    string `json:"state"`
	IntentID int64  `json:"intent_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// followupKindFor maps a finding to its next step without widening the action
// surface. Unknown classes stay on impact-proof, which only runs below L2.
func followupKindFor(vulnClass, summary string) (kind, acceptance, effort string) {
	text := strings.ToLower(strings.TrimSpace(vulnClass) + " " + strings.TrimSpace(summary))
	has := func(parts ...string) bool {
		for _, part := range parts {
			if strings.Contains(text, part) {
				return true
			}
		}
		return false
	}
	switch {
	case has("rce", "远程代码执行", "命令执行", "命令注入", "command injection", "code execution", "upload", "文件上传", "上传", "webshell"):
		return "credential-reuse", "收集凭据与配置，确认当前权限与可达面", db.EffortStandard
	case has("sql注入", "sqli", "sql injection", "注入", "injection", "xxe", "xml外部实体"):
		return "data-export", "只读取真实数据并给出数量、字段或样本，量化影响范围", db.EffortStandard
	case has("越权", "idor", "访问控制", "认证绕过", "access control", "authorization bypass", "auth bypass", "unauthorized"):
		return "data-export", "回读影响数据或受控状态变化，确认越权范围", db.EffortStandard
	case has("ssrf", "服务端请求伪造"):
		return "intranet", "在授权范围内探测可达内网服务，记录服务、端口与证据", db.EffortProbe
	case has("弱口令", "弱密码", "weak password", "默认密码", "default credential", "凭据复用", "credential reuse", "credential stuffing", "密码喷洒"):
		return "lateral", "在授权范围内验证横向访问，记录成功与失败证据", db.EffortStandard
	case has("支付", "payment", "状态机", "state machine", "业务逻辑", "business logic", "逻辑漏洞", "race condition", "竞态"):
		return "state-impact", "使用自建测试对象回读影响，记录操作前后状态", db.EffortStandard
	default:
		return "impact-proof", "补齐至少 L2 影响证据：读取真实数据并给出数量、字段或样本", db.EffortStandard
	}
}

// followupBefore returns a deterministic skip receipt for a finding that fails
// a precondition. No row is written: nothing was attempted.
func followupBefore(kind, reason string) *FindingFollowupReceipt {
	return &FindingFollowupReceipt{Kind: kind, State: "skipped", Reason: reason}
}

var chainLocks sync.Map // task id -> *sync.Mutex

func taskChainLock(taskID int64) *sync.Mutex {
	v, _ := chainLocks.LoadOrStore(taskID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// addressFindingFollowup evaluates the WP5 trigger after a finding has been
// committed. It must never fail the report: every error is captured in the
// receipt and, once reserved, in the followup row.
func (t *ToolSet) addressFindingFollowup(ctx context.Context, input db.RecordFindingInput, recorded *db.RecordedFinding, triageState, impactLevel string) *FindingFollowupReceipt {
	if t == nil || t.ts == nil || recorded == nil || recorded.FindingID <= 0 {
		return followupBefore("", "缺少漏洞写入上下文")
	}
	if triageState != TriageConfirmed {
		return followupBefore("", fmt.Sprintf("分诊状态为 %s，不生成自动续跳", triageState))
	}
	severity := strings.ToLower(strings.TrimSpace(input.Severity))
	if severity != "high" && severity != "critical" {
		return followupBefore("", fmt.Sprintf("严重度为 %s，不生成自动续跳", severity))
	}
	kind, acceptance, effort := followupKindFor(input.VulnClass, input.Summary)
	if kind == "impact-proof" && parseImpactRank(impactLevel) >= 2 {
		return followupBefore(kind, "影响已达 L2 且类别没有明确下一跳，不派单")
	}
	// Serialize the open-cap check and the intent insert for one task. Workers
	// share this process; without the lock two confirmed findings could both
	// observe cap-1 and both enqueue, exceeding the cap.
	lock := taskChainLock(t.taskID)
	lock.Lock()
	defer lock.Unlock()
	if ok, reason, err := t.ts.TaskFollowupGate(t.taskID); err != nil {
		return &FindingFollowupReceipt{Kind: kind, State: "failed", Reason: "检查任务状态失败：" + err.Error()}
	} else if !ok {
		return followupBefore(kind, reason)
	}
	if existing, err := t.ts.FindingFollowupFor(recorded.FindingID, kind); err != nil {
		return &FindingFollowupReceipt{Kind: kind, State: "failed", Reason: "检查续跳记录失败：" + err.Error()}
	} else if existing != nil {
		return followupBefore(kind, fmt.Sprintf("已有同类别续跳记录（%s）", existing.State))
	}
	reason := fmt.Sprintf("分诊 confirmed，严重度 %s，按 %s 续跳", severity, kind)
	if input.RouteID > 0 {
		streak, err := t.ts.RouteAutoFollowupStreak(input.RouteID)
		if err != nil {
			return &FindingFollowupReceipt{Kind: kind, State: "failed", Reason: "检查路线续跑次数失败：" + err.Error()}
		}
		if streak >= 3 {
			return t.recordFollowupDecision(input, recorded, kind, db.FindingFollowupDeferred,
				"同路线自动续跑达到上限，交规划者或人工复核")
		}
	}
	if t.openIntentCap > 0 {
		open, err := t.ts.CountOpenIntents()
		if err != nil {
			return &FindingFollowupReceipt{Kind: kind, State: "failed", Reason: "检查 open intent 上限失败：" + err.Error()}
		}
		if open+1 > t.openIntentCap {
			return t.recordFollowupDecision(input, recorded, kind, db.FindingFollowupDeferred,
				fmt.Sprintf("open intent 已达上限 %d（当前 %d），不绕过上限", t.openIntentCap, open))
		}
	}
	rowID, inserted, err := t.ts.CreateFindingFollowup(db.FindingFollowup{
		TaskID: t.taskID, FindingID: recorded.FindingID, RouteID: input.RouteID,
		Kind: kind, State: db.FindingFollowupQueued, Reason: reason,
	})
	if err != nil {
		return &FindingFollowupReceipt{Kind: kind, State: "failed", Reason: "记录续跳失败：" + err.Error()}
	}
	if !inserted {
		return followupBefore(kind, "已有同类别续跳记录")
	}
	it := intentItem{
		Summary:              fmt.Sprintf("续跳 finding #%d（%s）：%s", recorded.FindingID, followupVulnLabel(input.VulnClass), acceptance),
		AssetIDs:             followupAssetIDs(input.AssetIDs),
		ParentIDs:            []json.RawMessage{json.RawMessage(strconv.FormatInt(recorded.NodeID, 10))},
		Priority:             t.followupPriority(input, kind, severity),
		Objective:            acceptance,
		SuccessCondition:     acceptance,
		ExpectedEvidence:     []string{"可回查证据引用（traffic/activity/artifact/oast 任一）", acceptance},
		Effort:               effort,
		Dimension:            input.Dimension, // 续跳沿用发现的维度
		RouteID:              input.RouteID,
		ChainParentFindingID: recorded.FindingID,
		ChainKind:            kind,
		ChainExpectedImpact:  acceptance,
	}
	intentID, err := t.addOneIntent(it)
	if err != nil {
		_ = t.ts.UpdateFindingFollowupResult(rowID, db.FindingFollowupFailed, 0, "创建续跳意图失败："+err.Error())
		return &FindingFollowupReceipt{Kind: kind, State: "failed", Reason: "创建续跳意图失败：" + err.Error()}
	}
	if err := t.ts.UpdateFindingFollowupResult(rowID, db.FindingFollowupQueued, intentID, reason); err != nil {
		return &FindingFollowupReceipt{Kind: kind, State: db.FindingFollowupFailed, IntentID: intentID, Reason: "意图已创建但续跳记录更新失败：" + err.Error()}
	}
	return &FindingFollowupReceipt{Kind: kind, State: db.FindingFollowupQueued, IntentID: intentID, Reason: reason}
}

// QueueConfirmedFollowup creates the continuation for a finding promoted to
// confirmed outside report_finding (manual or background triage). It never
// changes the finding; the receipt reports what was attempted.
func (t *ToolSet) QueueConfirmedFollowup(ctx context.Context, finding *db.DBFinding) *FindingFollowupReceipt {
	if t == nil || finding == nil || finding.TaskID == nil || *finding.TaskID <= 0 {
		return followupBefore("", "缺少漏洞任务上下文")
	}
	nodeID := int64(0)
	if finding.NodeID != nil {
		nodeID = *finding.NodeID
	}
	input := db.RecordFindingInput{
		TaskID: *finding.TaskID, VulnClass: finding.VulnClass, Name: finding.Name,
		Severity: finding.Severity, Summary: finding.Summary,
		AssetIDs: append([]int64(nil), finding.AssetIDs...), Dimension: finding.Dimension,
	}
	return t.addressFindingFollowup(ctx, input,
		&db.RecordedFinding{FindingID: finding.ID, NodeID: nodeID}, TriageConfirmed, "")
}

// recordFollowupDecision persists a deferred/failed decision so the operator can
// see why no intent was created.
func (t *ToolSet) recordFollowupDecision(input db.RecordFindingInput, recorded *db.RecordedFinding, kind, state, reason string) *FindingFollowupReceipt {
	_, inserted, err := t.ts.CreateFindingFollowup(db.FindingFollowup{
		TaskID: t.taskID, FindingID: recorded.FindingID, RouteID: input.RouteID,
		Kind: kind, State: state, Reason: reason,
	})
	if err != nil {
		return &FindingFollowupReceipt{Kind: kind, State: "failed", Reason: "记录续跳状态失败：" + err.Error()}
	}
	if !inserted {
		return followupBefore(kind, "已有同类别续跳记录")
	}
	return &FindingFollowupReceipt{Kind: kind, State: state, Reason: reason}
}

// followupPriority keeps the continuation at or below the originating intent:
// 5 by default, 6 only for impact proof, never above the parent intent.
func (t *ToolSet) followupPriority(input db.RecordFindingInput, kind, severity string) int {
	priority := 5
	if kind == "impact-proof" && (severity == "high" || severity == "critical") {
		priority = 6
	}
	if input.IntentID > 0 {
		if n, err := t.ts.GetNode(input.IntentID); err == nil && n != nil && n.Priority > 0 && priority > n.Priority {
			priority = n.Priority
		}
	}
	return priority
}

func followupVulnLabel(vulnClass string) string {
	if label := strings.TrimSpace(vulnClass); label != "" {
		return label
	}
	return "未分类漏洞"
}

func followupAssetIDs(ids []int64) []json.RawMessage {
	if len(ids) == 0 {
		return nil
	}
	out := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			out = append(out, json.RawMessage(strconv.FormatInt(id, 10)))
		}
	}
	return out
}
