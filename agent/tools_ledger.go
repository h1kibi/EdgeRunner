package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// LedgerStore is the task-scoped coverage/capability persistence seen from the
// tool layer. *db.DB satisfies it.
type LedgerStore interface {
	UpsertCoverageEntry(in db.CoverageEntryInput) (db.CoverageEntry, error)
	ListCoverageEntries(taskID int64, limit int) ([]db.CoverageEntry, error)
	SummarizeCoverage(taskID int64) (db.CoverageSummary, error)
	UpsertCapabilityEntry(in db.CapabilityEntryInput) (db.CapabilityEntry, error)
	ListCapabilityEntries(taskID int64, limit int) ([]db.CapabilityEntry, error)
	SummarizeCapabilities(taskID int64) (db.CapabilitySummary, error)
	CapabilityPath(taskID int64, subject, capability string, limit int, includeCandidates bool) (*db.CapabilityPathView, error)
}

// SetLedgerStore wires the task-level coverage and capability ledgers.
func (t *ToolSet) SetLedgerStore(s LedgerStore) { t.ledgers = s }

func (t *ToolSet) recordCoverage() actool.CoreTool {
	return writeTool("record_coverage",
		"登记一个待验证面及其结论：surface 是 URL/endpoint/host/参数或业务对象，hypothesis 是本次要验证的假设（可空，仅表示覆盖面）。verified 必须带 evidence_refs；tested_negative/ruled_out 必须带 evidence_refs，或带 command、scope、exit_code、duration_ms、artifact 的 discovery_artifact；只有 reason 不能关闭方向；needs_human 必须写 reason。discovery_artifact 只记录枚举/扫描范围，不能替代 finding 证据。",
		obj(map[string]any{
			"surface":        str("被检查的面：URL、endpoint、host、参数或业务对象"),
			"hypothesis":     str("要验证的假设；空串表示只记录覆盖"),
			"status":         map[string]any{"type": "string", "enum": []string{db.CoverageUntested, db.CoverageTesting, db.CoverageTestedNegative, db.CoverageVerified, db.CoverageRuledOut, db.CoverageNeedsHuman}, "description": "覆盖状态"},
			"expected_value": intp("预期价值 1-5，默认 3"),
			"cost":           intp("预计成本 1-5，默认 3"),
			"risk":           intp("操作风险 1-5，默认 3"),
			"evidence_refs": map[string]any{
				"type": "array", "items": map[string]any{"type": "string"},
				"description": "可回查证据引用，如 activity:<id>、traffic:<id>、artifact:<path>、finding:<id>、db:<id>、credential:<id>",
			},
			"discovery_artifact": map[string]any{"type": "object", "description": "枚举/扫描覆盖面，如命令、范围、退出码、产物路径"},
			"reason":             str("阴性、排除或需要人工的说明"),
		}, "surface", "status"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ledgers == nil || t.taskID <= 0 {
				return actool.Errorf("record_coverage 需要任务上下文和台账存储；当前运行未配置"), nil
			}
			var a struct {
				Surface           string         `json:"surface"`
				Hypothesis        string         `json:"hypothesis"`
				Status            string         `json:"status"`
				ExpectedValue     int            `json:"expected_value"`
				Cost              int            `json:"cost"`
				Risk              int            `json:"risk"`
				EvidenceRefs      []string       `json:"evidence_refs"`
				DiscoveryArtifact map[string]any `json:"discovery_artifact"`
				Reason            string         `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("record_coverage 参数不是合法 JSON：" + err.Error()), nil
			}
			status, err := db.NormalizeCoverageStatus(a.Status)
			if err != nil {
				return actool.Errorf("status 必须是 untested、testing、tested_negative、verified、ruled_out 或 needs_human"), nil
			}
			refs := cleanEvidenceRefs(a.EvidenceRefs)
			reason := strings.TrimSpace(a.Reason)
			if err := requireCoverageEvidence(status, refs, reason, a.DiscoveryArtifact); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			entry, err := t.ledgers.UpsertCoverageEntry(db.CoverageEntryInput{
				TaskID: t.taskID, Surface: a.Surface, Hypothesis: a.Hypothesis, Status: status,
				ExpectedValue: a.ExpectedValue, Cost: a.Cost, Risk: a.Risk,
				EvidenceRefs: refs, DiscoveryArtifact: a.DiscoveryArtifact, Reason: reason,
			})
			if err != nil {
				return actool.Errorf("写入覆盖账本失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": entry.ID, "surface": entry.Surface, "hypothesis": entry.Hypothesis, "status": entry.Status,
			})
		})
}

func requireCoverageEvidence(status string, refs []string, reason string, artifact map[string]any) error {
	switch status {
	case db.CoverageVerified:
		if len(refs) == 0 {
			return fmt.Errorf("verified 必须提供 evidence_refs")
		}
	case db.CoverageTestedNegative, db.CoverageRuledOut:
		if len(refs) == 0 && !completeDiscoveryArtifact(artifact) {
			return fmt.Errorf("%s 必须提供 evidence_refs，或包含 command、scope、exit_code、duration_ms、artifact 的 discovery_artifact；只有 reason 不能关闭方向", status)
		}
	case db.CoverageNeedsHuman:
		if reason == "" {
			return fmt.Errorf("needs_human 必须提供 reason")
		}
	}
	return nil
}

// completeDiscoveryArtifact reports whether a scan/enumeration record carries
// the command, covered scope, exit status, elapsed time and artifact path that
// make "no hit" reviewable.
func completeDiscoveryArtifact(artifact map[string]any) bool {
	if len(artifact) == 0 {
		return false
	}
	for _, key := range []string{"command", "scope", "exit_code", "duration_ms", "artifact"} {
		value, ok := artifact[key]
		if !ok {
			return false
		}
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) == "" {
				return false
			}
		case float64, int, int64:
		default:
			return false
		}
	}
	return true
}

func (t *ToolSet) recordCapability() actool.CoreTool {
	return writeTool("record_capability",
		"登记已持有、仍需要或已关闭的能力。held 必须带 evidence_refs；closed 必须带 reason 或 evidence_refs；required 可以不带。privilege 默认 user，trust_zone 与资产 network_zone 使用同一命名。channel 记录能力实际经过的执行通道（direct、pivot:<name>），未记录为 unknown；preconditions 写达成或复现该能力仍需满足的条件，引用形式 capability:<名>[@主体]、credential:<id>、channel:<名>、foothold:<id>。",
		obj(map[string]any{
			"capability": str("能力标识，如 ssh_shell、db_read、web_session、domain_user、cloud_token、write_access"),
			"subject":    str("能力主体：用户、主机、服务、租户或身份"),
			"status":     map[string]any{"type": "string", "enum": []string{db.CapabilityHeld, db.CapabilityRequired, db.CapabilityClosed}, "description": "能力状态"},
			"privilege":  str("权限：user/root/system/container/admin/unknown，默认 user"),
			"trust_zone": str("网络域或身份域，与 assets.network_zone 对应"),
			"channel":    str("实际执行通道：direct、pivot:<跳板名> 或 unknown；不依据主体地址推断"),
			"instance":   str("入口实例标识，如立足点编号或实例指纹；未知留空"),
			"preconditions": map[string]any{
				"type": "array", "items": map[string]any{"type": "string"},
				"description": "仍需满足的条件引用：capability:<名>[@主体]、credential:<id>、channel:<名>、foothold:<id>",
			},
			"evidence_refs": map[string]any{
				"type": "array", "items": map[string]any{"type": "string"},
				"description": "可回查证据引用",
			},
			"reason": str("仍需要或已关闭的说明"),
		}, "capability", "subject", "status"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ledgers == nil || t.taskID <= 0 {
				return actool.Errorf("record_capability 需要任务上下文和台账存储；当前运行未配置"), nil
			}
			var a struct {
				Capability    string   `json:"capability"`
				Subject       string   `json:"subject"`
				Status        string   `json:"status"`
				Privilege     string   `json:"privilege"`
				TrustZone     string   `json:"trust_zone"`
				Channel       string   `json:"channel"`
				Instance      string   `json:"instance"`
				Preconditions []string `json:"preconditions"`
				EvidenceRefs  []string `json:"evidence_refs"`
				Reason        string   `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("record_capability 参数不是合法 JSON：" + err.Error()), nil
			}
			status, err := db.NormalizeCapabilityStatus(a.Status)
			if err != nil {
				return actool.Errorf("status 必须是 held、required 或 closed"), nil
			}
			refs := cleanEvidenceRefs(a.EvidenceRefs)
			reason := strings.TrimSpace(a.Reason)
			switch status {
			case db.CapabilityHeld:
				if len(refs) == 0 {
					return actool.Errorf("held 必须提供 evidence_refs"), nil
				}
			case db.CapabilityClosed:
				if len(refs) == 0 && reason == "" {
					return actool.Errorf("closed 必须提供 reason 或 evidence_refs"), nil
				}
			}
			entry, err := t.ledgers.UpsertCapabilityEntry(db.CapabilityEntryInput{
				TaskID: t.taskID, Capability: a.Capability, Subject: a.Subject, Status: status,
				Privilege: a.Privilege, TrustZone: a.TrustZone, EvidenceRefs: refs, Reason: reason,
				Channel: a.Channel, Instance: a.Instance, Preconditions: a.Preconditions,
			})
			if err != nil {
				return actool.Errorf("写入能力账本失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": entry.ID, "capability": entry.Capability, "subject": entry.Subject,
				"status": entry.Status, "trust_zone": entry.TrustZone,
				"channel": entry.Channel, "preconditions": entry.Preconditions,
			})
		})
}

func cleanEvidenceRefs(refs []string) []string {
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref = strings.TrimSpace(ref); ref != "" {
			out = append(out, ref)
		}
	}
	return out
}

func (t *ToolSet) listCoverage() actool.CoreTool {
	return readTool("list_coverage",
		"读取本任务覆盖账本摘要（按状态计数、最高价值未验证缺口、最近更新）和有限条目。可选 limit，默认 20，最大 100。",
		obj(map[string]any{"limit": intp("返回条目上限，默认 20，最大 100")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ledgers == nil || t.taskID <= 0 {
				return actool.Errorf("list_coverage 需要任务上下文和台账存储；当前运行未配置"), nil
			}
			var a struct {
				Limit int `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("list_coverage 参数不是合法 JSON：" + err.Error()), nil
			}
			limit := ledgerListLimit(a.Limit, 20)
			summary, err := t.ledgers.SummarizeCoverage(t.taskID)
			if err != nil {
				return actool.Errorf("读取覆盖摘要失败：" + err.Error()), nil
			}
			entries, err := t.ledgers.ListCoverageEntries(t.taskID, limit)
			if err != nil {
				return actool.Errorf("读取覆盖条目失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"summary": summary, "entries": entries, "limit": limit,
				"query": map[string]any{"task_id": t.taskID, "limit": limit}, "total": summary.Total,
				"returned": len(entries), "truncated": len(entries) < summary.Total,
			})
		})
}

func (t *ToolSet) duplicateAudit() actool.CoreTool {
	return t.readExpTool("duplicate_audit",
		"回放本任务最近工具动作，返回参数与结果一致的候选重复、误拦与样本范围。只读回执，不拦截任何请求；用于判断重复尝试是否真的同一条件。",
		obj(map[string]any{"limit": intp("回放最近多少条工具动作，默认 5000，最大 20000")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit int `json:"limit"`
			}
			if len(in) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("duplicate_audit 参数不是合法 JSON：" + err.Error()), nil
				}
			}
			report, err := t.ts.DuplicateActionAuditForExploration(a.Limit)
			if err != nil {
				return actool.Errorf("重复动作回执失败：" + err.Error()), nil
			}
			return jsonResult(report)
		})
}

func (t *ToolSet) listCapabilities() actool.CoreTool {
	return readTool("list_capabilities",
		"读取本任务能力账本摘要（held/required/closed 计数与已持有能力）和有限条目。可选 limit，默认 20，最大 100。",
		obj(map[string]any{"limit": intp("返回条目上限，默认 20，最大 100")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ledgers == nil || t.taskID <= 0 {
				return actool.Errorf("list_capabilities 需要任务上下文和台账存储；当前运行未配置"), nil
			}
			var a struct {
				Limit int `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("list_capabilities 参数不是合法 JSON：" + err.Error()), nil
			}
			limit := ledgerListLimit(a.Limit, 20)
			summary, err := t.ledgers.SummarizeCapabilities(t.taskID)
			if err != nil {
				return actool.Errorf("读取能力摘要失败：" + err.Error()), nil
			}
			entries, err := t.ledgers.ListCapabilityEntries(t.taskID, limit)
			if err != nil {
				return actool.Errorf("读取能力条目失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"summary": summary, "entries": entries, "limit": limit,
				"query": map[string]any{"task_id": t.taskID, "limit": limit}, "total": summary.Total,
				"returned": len(entries), "truncated": len(entries) < summary.Total,
			})
		})
}

// ledgerQueryFailure marks a projection block whose ledger read failed. It is
// distinct from an empty ledger: the planner must not read a failed query as
// "nothing assessed".
func ledgerQueryFailure(query string, err error) map[string]any {
	return map[string]any{
		"query": query, "error": truncRunesValue(err.Error(), 200).(string),
		"status": "query_failed", "truncated": true,
		"counts": map[string]int{}, "total": 0, "returned": map[string]int{},
	}
}

func ledgerListLimit(limit, fallback int) int {
	if limit <= 0 {
		return fallback
	}
	if limit > 100 {
		return 100
	}
	return limit
}

func compactCoverageLedger(s db.CoverageSummary) map[string]any {
	counts := s.Counts
	if counts == nil {
		counts = map[string]int{}
	}
	gaps := make([]map[string]any, 0, len(s.Gaps))
	for _, entry := range s.Gaps {
		gaps = append(gaps, map[string]any{
			"id": entry.ID, "surface": truncRunesValue(entry.Surface, 96),
			"hypothesis": truncRunesValue(entry.Hypothesis, 96), "status": entry.Status,
			"expected_value": entry.ExpectedValue, "cost": entry.Cost, "risk": entry.Risk,
			"reason": truncRunesValue(entry.Reason, 96), "updated_at": entry.UpdatedAt.UTC().Format(time.RFC3339),
		})
	}
	recent := make([]map[string]any, 0, len(s.Recent))
	for _, entry := range s.Recent {
		recent = append(recent, map[string]any{
			"id": entry.ID, "surface": truncRunesValue(entry.Surface, 96),
			"hypothesis": truncRunesValue(entry.Hypothesis, 96), "status": entry.Status,
			"updated_at": entry.UpdatedAt.UTC().Format(time.RFC3339),
		})
	}
	// The summary query returns windows, not the whole ledger. Report the window
	// totals and mark truncation even when the 4KB pass did not trim anything, so
	// a planner does not read ten returned gaps as the complete backlog.
	gapsTotal := counts[db.CoverageUntested] + counts[db.CoverageTesting] + counts[db.CoverageNeedsHuman]
	recentTotal := s.Total
	out := map[string]any{
		"counts": counts, "total": s.Total,
		"gaps_total": gapsTotal, "recent_total": recentTotal,
		"open_gaps": gaps, "recent": recent,
		"query":            "list_coverage",
		"truncated":        len(gaps) < gapsTotal,
		"recent_truncated": len(recent) < recentTotal,
		"returned":         map[string]int{"open_gaps": len(gaps), "recent": len(recent)},
	}
	for overviewJSONSize(out) > 4096 {
		if len(recent) > 0 {
			recent = recent[:len(recent)-1]
			out["recent"] = recent
			out["truncated"] = true
			continue
		}
		if len(gaps) > 0 {
			gaps = gaps[:len(gaps)-1]
			out["open_gaps"] = gaps
			out["truncated"] = true
			continue
		}
		break
	}
	out["returned"] = map[string]int{"open_gaps": len(gaps), "recent": len(recent)}
	return out
}

func compactCapabilityLedger(s db.CapabilitySummary) map[string]any {
	counts := s.Counts
	if counts == nil {
		counts = map[string]int{}
	}
	held := make([]map[string]any, 0, len(s.Held))
	for _, entry := range s.Held {
		item := map[string]any{
			"id": entry.ID, "capability": truncRunesValue(entry.Capability, 96),
			"subject": truncRunesValue(entry.Subject, 96), "privilege": entry.Privilege,
			"trust_zone": truncRunesValue(entry.TrustZone, 96), "channel": entry.Channel,
			"updated_at": entry.UpdatedAt.UTC().Format(time.RFC3339),
		}
		if entry.Instance != "" {
			item["instance"] = truncRunesValue(entry.Instance, 120)
		}
		if len(entry.Preconditions) > 0 {
			item["preconditions"] = entry.Preconditions
		}
		if entry.LastVerifiedAt != nil {
			item["last_verified_at"] = entry.LastVerifiedAt.UTC().Format(time.RFC3339)
		}
		held = append(held, item)
	}
	required := make([]map[string]any, 0, len(s.Required))
	for _, entry := range s.Required {
		item := map[string]any{
			"id": entry.ID, "capability": truncRunesValue(entry.Capability, 96),
			"subject": truncRunesValue(entry.Subject, 96), "privilege": entry.Privilege,
			"trust_zone": truncRunesValue(entry.TrustZone, 96), "channel": entry.Channel,
			"reason": truncRunesValue(entry.Reason, 160),
		}
		if len(entry.Preconditions) > 0 {
			item["preconditions"] = entry.Preconditions
		}
		required = append(required, item)
	}
	out := map[string]any{
		"counts": counts, "total": s.Total, "held": held, "required": required,
		"query": "capability_path", "query_hint": "按主体或能力查询当前就绪状态、通道状态、条件与候选关系",
		"truncated": len(held) < counts[db.CapabilityHeld] ||
			len(required) < counts[db.CapabilityRequired],
		"returned": map[string]int{},
	}
	for overviewJSONSize(out) > 4096 && len(held) > 0 {
		held = held[:len(held)-1]
		out["held"] = held
		out["truncated"] = true
	}
	for overviewJSONSize(out) > 4096 && len(required) > 0 {
		required = required[:len(required)-1]
		out["required"] = required
		out["truncated"] = true
	}
	out["returned"] = map[string]int{"held": len(held), "required": len(required)}
	return out
}
