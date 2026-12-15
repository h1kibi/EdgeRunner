package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// findingCaseTools returns host tools for root-cause case lookup, duplicate
// search, explicit merge, unified report versions and review completion. They
// operate only on the task bound to the agent run and never change raw finding
// evidence or reports.
func (s *Server) findingCaseTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolGetFindingCase(),
		s.toolSearchFindingDuplicates(),
		s.toolMergeFindingRecords(),
		s.toolUpdateFindingCaseReport(),
		s.toolCompleteFindingCaseReview(),
	}
}

func findingCaseTaskID(ctx context.Context) (int64, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return 0, errors.New("当前会话未绑定任务，无法操作根因组")
	}
	return ri.TaskID, nil
}

func (s *Server) findingCaseForTask(caseID, taskID int64) (*db.FindingCase, error) {
	if caseID <= 0 {
		return nil, errors.New("case_id 必须为正整数")
	}
	item, err := s.m.pg.GetFindingCase(caseID)
	if err != nil {
		return nil, err
	}
	if item == nil {
		return nil, fmt.Errorf("%w：#%d", db.ErrFindingCaseNotFound, caseID)
	}
	if item.TaskID != taskID {
		return nil, fmt.Errorf("%w：case_id=%d 不属于当前任务", db.ErrFindingCaseCrossTask, caseID)
	}
	return item, nil
}

func (s *Server) toolGetFindingCase() actool.CoreTool {
	return roTool("get_finding_case",
		"读取当前任务内一个根因归并组（finding_cases）的详情、成员摘要与统一报告版本/状态。仅能读取当前任务；不能跨任务读取。统一报告独立于成员原始报告，不修改任何 finding。",
		objSchema(map[string]any{
			"case_id": intParam("根因组编号（finding_cases.id）"),
		}, "case_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			taskID, err := findingCaseTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				CaseID int64 `json:"case_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			item, err := s.findingCaseForTask(args.CaseID, taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			members := make([]map[string]any, 0, len(item.Findings))
			for _, f := range item.Findings {
				var caseID any
				if f.CaseID != nil {
					caseID = *f.CaseID
				}
				members = append(members, map[string]any{
					"finding_id": f.ID, "name": f.Name, "vulnclass": f.VulnClass,
					"severity": f.Severity, "status": f.Status, "summary": f.Summary,
					"case_id": caseID, "case_merge_blocked": f.CaseMergeBlocked,
					"asset_ids": f.AssetIDs, "entry_point": f.Reproduction.EntryPoint,
					"reproduction_status": f.Reproduction.Status(), "evidence_version": f.EvidenceVersion,
				})
			}
			version := int64(0)
			status := ""
			if item.Report != nil {
				version = item.Report.Version
				status = item.Report.Status
			}
			return jsonResult(map[string]any{
				"case_id": item.ID, "task_id": item.TaskID, "root_cause_key": item.RootCauseKey,
				"vulnclass": item.VulnClass, "created_at": item.CreatedAt, "updated_at": item.UpdatedAt,
				"member_count": len(members), "members": members,
				"report": item.Report, "report_exists": item.Report != nil,
				"report_version": version, "report_status": status,
			})
		})
}

func normalizeFindingCaseVuln(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(s)), " "))
}

func sharedAssetIDs(a, b []int64) []int64 {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	inB := make(map[int64]bool, len(b))
	for _, id := range b {
		if id > 0 {
			inB[id] = true
		}
	}
	seen := map[int64]bool{}
	var out []int64
	for _, id := range a {
		if id > 0 && inB[id] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (s *Server) toolSearchFindingDuplicates() actool.CoreTool {
	return roTool("search_finding_duplicates",
		"在当前任务内按给定 finding_id 或筛选条件查找同根因/候选重复发现。复用根因键（漏洞类型 + 入口 method/path + 资产）与共享资产/入口信号，区分 root-cause 精确匹配与候选；只读搜索，不自动合并。仅能查询当前任务。",
		objSchema(map[string]any{
			"finding_id":      intParam("可选：作为比对基准的漏洞记录编号（findings.id，必须是当前任务内记录）"),
			"finding_node_id": intParam("可选：作为比对基准的探索节点编号（exploration_nodes.id），与 finding_id 二选一"),
			"vulnclass":       strParam("可选筛选：漏洞类型"),
			"summary":         strParam("可选筛选：漏洞摘要/名称文本"),
			"entry_point":     strParam("可选筛选：入口点，例如 GET /api/orders"),
			"asset_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选筛选：关联资产 ID 列表"},
			"limit":           map[string]any{"type": "integer", "description": "可选：最多返回条数，默认 20，最大 50", "default": 20},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			taskID, err := findingCaseTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				FindingID     int64   `json:"finding_id"`
				FindingNodeID int64   `json:"finding_node_id"`
				VulnClass     string  `json:"vulnclass"`
				Summary       string  `json:"summary"`
				EntryPoint    string  `json:"entry_point"`
				AssetIDs      []int64 `json:"asset_ids"`
				Limit         int     `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := args.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > 50 {
				limit = 50
			}
			sourceID := int64(0)
			seedKey := ""
			seedVuln := ""
			seedEntry := ""
			var seedAssets []int64
			if args.FindingID > 0 || args.FindingNodeID > 0 {
				if args.FindingID > 0 && args.FindingNodeID > 0 {
					return actool.Errorf("finding_id 与 finding_node_id 只能给一个"), nil
				}
				sourceID = args.FindingID
				if args.FindingNodeID > 0 {
					resolved, err := s.m.pg.FindingIDByNodeIDInTask(args.FindingNodeID, taskID)
					if err != nil {
						return actool.Errorf(err.Error()), nil
					}
					if resolved <= 0 {
						return actool.Errorf(fmt.Sprintf("探索节点 #%d 不是当前任务的漏洞节点", args.FindingNodeID)), nil
					}
					sourceID = resolved
				}
				source, err := s.m.pg.GetFinding(sourceID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if source == nil || source.TaskID == nil || *source.TaskID != taskID {
					return actool.Errorf(fmt.Sprintf("漏洞 #%d 不存在或不属于当前任务", sourceID)), nil
				}
				seedKey = db.FindingRootCauseKeyForFinding(source)
				seedVuln = normalizeFindingCaseVuln(source.VulnClass)
				seedEntry = db.FindingRootCauseEntryPointKey(source.Reproduction)
				seedAssets = source.AssetIDs
			} else {
				rep := db.Reproduction{EntryPoint: strings.TrimSpace(args.EntryPoint)}
				seedInput := db.RecordFindingInput{
					VulnClass: args.VulnClass, Name: args.Summary, Summary: args.Summary,
					AssetIDs: args.AssetIDs, Reproduction: &rep,
				}
				seedKey = db.FindingRootCauseKey(seedInput, rep)
				seedVuln = normalizeFindingCaseVuln(args.VulnClass)
				seedEntry = db.FindingRootCauseEntryPointKey(rep)
				seedAssets = args.AssetIDs
				if seedVuln == "" && strings.TrimSpace(args.Summary) == "" && seedEntry == "" && len(seedAssets) == 0 {
					return actool.Errorf("需要 finding_id、finding_node_id 或至少一个筛选条件"), nil
				}
			}

			all, err := s.m.pg.ListTaskFindings(taskID, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			type candidate struct {
				item   map[string]any
				kind   string
				score  int
				itemID int64
			}
			var exact, candidates []candidate
			for _, f := range all {
				if sourceID > 0 && f.ID == sourceID {
					continue
				}
				key := db.FindingRootCauseKeyForFinding(f)
				fVuln := normalizeFindingCaseVuln(f.VulnClass)
				fEntry := db.FindingRootCauseEntryPointKey(f.Reproduction)
				shared := sharedAssetIDs(seedAssets, f.AssetIDs)
				sameVuln := seedVuln != "" && fVuln == seedVuln
				sameEntry := seedEntry != "" && fEntry == seedEntry
				isExact := seedKey != "" && key == seedKey
				related := sameEntry || len(shared) > 0
				if seedVuln != "" {
					related = related && sameVuln
				}
				if !isExact && !related {
					continue
				}
				reasons := make([]string, 0, 3)
				kind := "candidate"
				score := 0
				if isExact {
					kind = "root_cause_exact"
					reasons = append(reasons, "root_cause_key")
					score += 1000
				}
				if sameVuln {
					reasons = append(reasons, "same_vulnclass")
				}
				if sameEntry {
					reasons = append(reasons, "same_entry_point")
					score += 5
				}
				if len(shared) > 0 {
					reasons = append(reasons, "shared_assets")
					score += len(shared) * 10
				}
				var caseID any
				if f.CaseID != nil {
					caseID = *f.CaseID
				}
				entry := candidate{
					kind: kind, score: score, itemID: f.ID,
					item: map[string]any{
						"finding_id": f.ID, "name": f.Name, "vulnclass": f.VulnClass,
						"severity": f.Severity, "status": f.Status, "summary": f.Summary,
						"root_cause_key": key, "match": kind, "match_reasons": reasons,
						"shared_asset_ids": shared, "asset_ids": f.AssetIDs,
						"entry_point": f.Reproduction.EntryPoint,
						"case_id":     caseID, "case_merge_blocked": f.CaseMergeBlocked,
						"score": score,
					},
				}
				if isExact {
					exact = append(exact, entry)
				} else {
					candidates = append(candidates, entry)
				}
			}
			sortCandidates := func(list []candidate) {
				sort.SliceStable(list, func(i, j int) bool {
					if list[i].score != list[j].score {
						return list[i].score > list[j].score
					}
					return list[i].itemID > list[j].itemID
				})
			}
			sortCandidates(exact)
			sortCandidates(candidates)
			totalExact, totalCandidates := len(exact), len(candidates)
			remaining := limit
			outExact := make([]map[string]any, 0, min(len(exact), limit))
			for i := 0; i < len(exact) && remaining > 0; i++ {
				outExact = append(outExact, exact[i].item)
				remaining--
			}
			outCandidates := make([]map[string]any, 0, min(len(candidates), remaining))
			for i := 0; i < len(candidates) && remaining > 0; i++ {
				outCandidates = append(outCandidates, candidates[i].item)
				remaining--
			}
			return jsonResult(map[string]any{
				"finding_id": sourceID, "root_cause_key": seedKey, "limit": limit,
				"exact": outExact, "candidates": outCandidates,
				"total_exact": totalExact, "total_candidates": totalCandidates,
				"truncated": totalExact+totalCandidates > len(outExact)+len(outCandidates),
			})
		})
}

func (s *Server) toolMergeFindingRecords() actool.CoreTool {
	return wrTool("merge_finding_records",
		"把明确给出的漏洞记录合并到目标根因组：写入 findings.case_id，保留原漏洞证据与报告，不删除记录。仅限当前任务；拒绝跨任务、被人工移出阻止的 finding（case_merge_blocked）以及没有共享根因证据的合并。目标可用 case_id 或 root_cause_key 指定，返回结果与任务审计。",
		objSchema(map[string]any{
			"finding_ids": map[string]any{
				"type": "array", "items": map[string]any{"type": "integer"},
				"description": "待合并的漏洞记录编号列表（findings.id）",
			},
			"finding_id":     intParam("可选：单个漏洞记录编号（findings.id），可与 finding_ids 同时提供"),
			"case_id":        intParam("目标根因组编号（finding_cases.id）；与 root_cause_key 至少提供一个"),
			"root_cause_key": strParam("目标根因键；未提供 case_id 时按该键查找或创建目标根因组"),
			"operator":       strParam("可选：操作者标识，默认 agent"),
			"reason":         strParam("可选：合并依据摘要（不要填写证据秘密）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			taskID, err := findingCaseTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				FindingIDs   []int64 `json:"finding_ids"`
				FindingID    int64   `json:"finding_id"`
				CaseID       int64   `json:"case_id"`
				RootCauseKey string  `json:"root_cause_key"`
				Operator     string  `json:"operator"`
				Reason       string  `json:"reason"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ids := append([]int64(nil), args.FindingIDs...)
			if args.FindingID > 0 {
				ids = append(ids, args.FindingID)
			}
			if len(ids) == 0 {
				return actool.Errorf("必须提供 finding_id 或 finding_ids"), nil
			}
			if args.CaseID <= 0 && strings.TrimSpace(args.RootCauseKey) == "" {
				return actool.Errorf("必须提供 case_id 或 root_cause_key"), nil
			}
			operator := strings.TrimSpace(args.Operator)
			if operator == "" {
				operator = "agent"
			}
			result, err := s.m.pg.MergeFindingsIntoCase(ctx, db.FindingCaseMergeInput{
				TaskID: taskID, CaseID: args.CaseID, RootCauseKey: args.RootCauseKey,
				FindingIDs: ids, Operator: operator, Reason: args.Reason,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"case_id": result.CaseID, "root_cause_key": result.RootCauseKey,
				"finding_ids": result.FindingIDs, "moved": result.Moved,
				"audit_activity_id": result.AuditActivityID, "findings_deleted": false,
				"original_evidence_preserved": true,
			})
		})
}

func (s *Server) toolUpdateFindingCaseReport() actool.CoreTool {
	return wrTool("update_finding_case_report",
		"按 expected_version 更新当前任务内根因组的统一报告（Markdown 全文），版本不匹配返回明确错误且不覆盖。统一报告与成员原始 finding 报告/证据分开保存；不会修改任何成员 finding。首次写入 expected_version=0，之后使用 get_finding_case 返回的 report_version。",
		objSchema(map[string]any{
			"case_id":          intParam("根因组编号（finding_cases.id）"),
			"expected_version": intParam("调用者读取到的当前报告版本；首次写入传 0"),
			"report":           strParam("统一报告全文（Markdown）"),
			"status": map[string]any{
				"type": "string", "enum": []string{"draft", "in_review", "completed"},
				"description": "可选：报告状态，默认保持原状态（首次写入为 draft）",
			},
			"operator": strParam("可选：操作者标识，默认 agent"),
			"reason":   strParam("可选：本次更新原因/依据摘要"),
		}, "case_id", "expected_version", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			taskID, err := findingCaseTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				CaseID          int64   `json:"case_id"`
				ExpectedVersion *int64  `json:"expected_version"`
				Report          *string `json:"report"`
				Status          string  `json:"status"`
				Operator        string  `json:"operator"`
				Reason          string  `json:"reason"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if _, err := s.findingCaseForTask(args.CaseID, taskID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.ExpectedVersion == nil || *args.ExpectedVersion < 0 {
				return actool.Errorf("expected_version 必填且不能为负数"), nil
			}
			if args.Report == nil {
				return actool.Errorf("report 必填"), nil
			}
			args.Status = strings.TrimSpace(args.Status)
			if args.Status != "" && !db.ValidFindingCaseReportStatus(args.Status) {
				return actool.Errorf("status 只能是 draft、in_review 或 completed"), nil
			}
			operator := strings.TrimSpace(args.Operator)
			if operator == "" {
				operator = "agent"
			}
			updated, err := s.m.pg.UpdateFindingCaseReport(args.CaseID, db.FindingCaseReportUpdate{
				ExpectedVersion: *args.ExpectedVersion, Report: args.Report, Status: args.Status,
				Operator: operator, Reason: args.Reason,
			})
			if err != nil {
				if errors.Is(err, db.ErrFindingCaseReportConflict) {
					return actool.Errorf(fmt.Sprintf("根因组 #%d %v；请先调用 get_finding_case 读取最新 report_version 后重试", args.CaseID, err)), nil
				}
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(updated)
		})
}

func (s *Server) toolCompleteFindingCaseReview() actool.CoreTool {
	return wrTool("complete_finding_case_review",
		"更新当前任务内根因组的复核状态与结论摘要（operator/reason），默认状态 completed。仅写根因组统一复核记录，不修改任何成员 finding 的 status、报告或证据，不伪造 accepted 结论。",
		objSchema(map[string]any{
			"case_id": intParam("根因组编号（finding_cases.id）"),
			"status": map[string]any{
				"type": "string", "enum": []string{"draft", "in_review", "completed"},
				"description": "可选：复核状态，默认 completed",
			},
			"conclusion": strParam("复核结论摘要"),
			"reason":     strParam("可选：复核原因/依据摘要"),
			"operator":   strParam("可选：操作者标识，默认 agent"),
		}, "case_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			taskID, err := findingCaseTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				CaseID        int64  `json:"case_id"`
				Status        string `json:"status"`
				Conclusion    string `json:"conclusion"`
				ReviewSummary string `json:"review_summary"`
				Operator      string `json:"operator"`
				Reason        string `json:"reason"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if _, err := s.findingCaseForTask(args.CaseID, taskID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			status := strings.TrimSpace(args.Status)
			if status == "" {
				status = db.FindingCaseReportCompleted
			}
			if !db.ValidFindingCaseReportStatus(status) {
				return actool.Errorf("status 只能是 draft、in_review 或 completed"), nil
			}
			conclusion := strings.TrimSpace(args.Conclusion)
			if conclusion == "" {
				conclusion = strings.TrimSpace(args.ReviewSummary)
			}
			operator := strings.TrimSpace(args.Operator)
			if operator == "" {
				operator = "agent"
			}
			updated, err := s.m.pg.UpdateFindingCaseReview(args.CaseID, db.FindingCaseReviewUpdate{
				Status: status, Conclusion: conclusion, Operator: operator, Reason: args.Reason,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(updated)
		})
}

// seedFindingCaseTools seeds the five finding-case tools once and adds default
// planner/reporter bindings without replacing user customizations. The flag
// preserves later explicit unbinding on restart.
func (s *Server) seedFindingCaseTools() {
	const flag = "finding_case_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	agents := []string{"planner", "reporter"}
	for _, t := range s.findingCaseTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(agents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[finding_case] seed %s 失败，下次启动重试: %v", t.Name(), err)
			return
		}
		for _, ak := range agents {
			if err := s.m.pg.AddAgentToToolBinding(ak, []string{t.Name()}); err != nil {
				log.Printf("[finding_case] %s 绑定 %s 失败，下次启动重试: %v", t.Name(), ak, err)
				return
			}
		}
	}
	s.markMigrationDone(flag)
}
