package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/oast"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// 本文件实现 P2「跨任务编排工具集」(docs/跑分编排 §2 P2)。这些是 host 工具——需要
// 访问 Manager(任意任务的 Store)与 Engine(暂停),所以住在 server 层。
// 读类工具把「现有 per-task 工具」重定向到目标任务的 store 上跑(建一个临时 ToolSet
// 并 Call 其对应工具),从而复用完全相同的逻辑;控制类(pause)直接调 Engine。
// 它们像流量工具一样 seed 进 tools 表、按 agent 绑定(只绑给编排 agent 才可见)。

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.findingCaseTools()...)             // 根因组读取/重复搜索/合并/统一报告/复核
	tools = append(tools, s.platformTools()...)                // 平台操作工具(建改 skill/工具/MCP，给 Auto 用)
	tools = append(tools, s.cyberMapTools()...)                // CyberMap 任务候选工具(默认只给 planner/mainagent)
	tools = append(tools, s.cyberMapAgentTools()...)           // CyberMap 独立 agent 工具族(默认给 cybermap，agent_run 同时给 planner/mainagent)
	tools = append(tools, s.applicationModelTrafficTools()...) // 本任务流量抽取应用模型候选(只读本地/可选本地保存)
	tools = append(tools, s.identityTools()...)                // 本任务 AD/ADCS 身份图摄取与只读查询(仅本地)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] 加载失败: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolGetWorkerHealth(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func intParam(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id 为必填"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task 不存在: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // 通用唤醒（无专用回调的写操作走它；读工具为 no-op）
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → 记一条「人新增了 N 条战略提示：…」触发并唤醒 planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"列出所有任务(id/描述/目标/状态/运行时长/父任务/LLM 配置)，编排 agent 用它掌握全局、看哪些任务卡太久、各自用哪个 LLM。运行时长：运行中=创建→现在，终态=创建→最后活动(秒)。llm_profile：任务 planner/worker 用的配置名，(激活配置)=跟随全局激活。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(激活配置)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(已删除)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// task creator can pick one for task creation. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"列出可用的 LLM 配置(profile)：id、名称、模型、格式、是否为当前激活配置。用 id 在创建任务时指定专属 LLM（如侦察用便宜模型、利用用强模型）。不含 API Key。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

// spawnTaskDisabledError is returned by every spawn_task call. Safe inheritance
// must cover every execution channel, but AutoPivotScope is not inherited and a
// child keeps a one-time policy snapshot, so a parent tightening its authorization
// would not constrain a running child. Creation stays disabled until inheritance
// covers all channels; refusing here can never widen scope.
const spawnTaskDisabledError = "spawn_task 已禁用：授权继承不可用。AutoPivotScope 与实时策略无法贯穿子任务执行通道，父任务收紧授权后子任务仍可能按旧策略执行；为避免授权扩大，不创建子任务。"

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"已禁用：授权继承不可用，调用不会创建子任务。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return actool.Errorf(spawnTaskDisabledError), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "暂停指定任务(停止其 planner/worker 循环)。",
		objSchema(map[string]any{"task_id": strParam("要暂停的任务 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task 不存在: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "读指定任务的探索图总览(同 graph_overview：资产计数/frontier/发现/覆盖等)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "读指定任务的确认漏洞(含 flag/PoC；每条带 id/task_id/intent_id/vulnclass/severity/摘要/状态)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "给指定任务注入战略提示(该任务的 planner 下轮生成意图时会读到)。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（返回 ids 数组，与 hints 等长同序，失败项 id=0）；单条则省略 hints 直接给顶层 text。",
		objSchema(map[string]any{
			"task_id":      strParam("任务 id"),
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】提示数组，每个元素字段同顶层（text/asset_ids/traffic_refs）。", "items": objSchema(map[string]any{"text": strParam("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[单条] 提示内容"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个；该任务内的资产 id）"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"看指定任务里某个 work(意图)的执行过程：get_task_worker_trace(task_id, intent_id) 看步骤摘要；再带 step_ids=[...] 取那几步完整内容(一次最多 5 个,多传只返回前 5 个)。",
		objSchema(map[string]any{
			"task_id":   strParam("任务 id"),
			"intent_id": map[string]any{"type": "integer", "description": "意图 id(该任务里的 work)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：要取完整内容的步骤 id(一次最多 5 个,多传只返回前 5 个,其余在 omitted_step_ids 里列出)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "列出指定任务里跑过哪些 work(意图) + 各自步数，用于发现哪些 work 值得翻看(再用 get_task_worker_trace)。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "在指定任务里按关键字搜索所有 work 的执行过程(返回命中步骤摘要 + intent_id)。",
		objSchema(map[string]any{"task_id": strParam("任务 id"), "q": strParam("搜索关键字")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"读指定任务里某个探索图节点的完整内容(发现/事实/意图/目标：摘要 + 详情/证据/PoC)。id 为探索节点 id(如 report_finding 返回、或 list_task_findings 里的 id)。写漏洞报告前用它取该漏洞的完整证据。",
		objSchema(map[string]any{
			"task_id": strParam("任务 id"),
			"id":      map[string]any{"type": "integer", "description": "探索图节点 id(非资产 id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// The caller addresses the finding with exactly one of two independent numberings:
// finding_id (the standalone findings row) or finding_node_id (the exploration node,
// i.e. the number printed by "finding recorded: <id>"). The write is keyed by the
// resolved record and task-agnostic, so this host tool needs no task_id.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"为已登记的漏洞写入/更新【详细报告】(Markdown 全文,整段覆盖旧内容)。两个编号二选一：finding_id 是独立漏洞记录编号（findings.id，report_finding 返回 JSON 里的 finding_id），finding_node_id 是探索节点编号（exploration_nodes.id，即 report_finding 首行 \"finding recorded: <id>\" 中的数字）。按你手上持有的编号类型选择对应参数，不要混用，也不要同时传入。报告建议包含:漏洞概述、影响与危害、复现步骤、证据/PoC、修复建议。",
		objSchema(map[string]any{
			"finding_id":       intParam("漏洞记录编号（findings.id，report_finding 返回的 finding_id）"),
			"finding_node_id":  intParam("探索节点编号（exploration_nodes.id，report_finding 返回的 finding_node_id）"),
			"report":           strParam("详细报告全文,Markdown 格式"),
			"evidence_version": intParam("get_finding_traffic 返回的证据 version；用于防止报告覆盖新的证据变更"),
			"evidence_quotes": map[string]any{
				"type":        "array",
				"description": "可选：报告引用的证据原文，元素为 {\"ref\":\"activity:123\",\"excerpt\":\"读取到 10 条订单记录\"} 或字符串 \"activity:123\"。字符串形式缺少原文，只能核验为 not_assessed。支持 traffic/activity/artifact/node/finding/oast/listener/db。",
			},
		}, "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				EvidenceQuotes  json.RawMessage `json:"evidence_quotes"`
				FindingID       json.RawMessage `json:"finding_id"`
				FindingNodeID   json.RawMessage `json:"finding_node_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			// Resolve by the numbering the caller actually used. The record id and the
			// node id are independent sequences, so the old "either sequence" lookup
			// could land on a DIFFERENT finding whose record id happened to equal the
			// node id — writing the reporter's report onto somebody else's vulnerability.
			id, accessErr := s.resolveFindingArg(ctx, a.FindingID, a.FindingNodeID, true)
			if accessErr != nil {
				return actool.Errorf(accessErr.Error()), nil
			}
			quotesPresent := len(a.EvidenceQuotes) > 0 && string(a.EvidenceQuotes) != "null"
			var quotes []db.FindingEvidenceQuote
			var n int64
			if quotesPresent {
				quoteReqs, err := parseEvidenceQuotesArg(a.EvidenceQuotes)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				quotes, err = s.assessEvidenceQuotes(ctx, quoteReqs)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				n, err = s.m.pg.SetFindingReportAndEvidenceQuotes(ctx, id, a.Report, a.EvidenceVersion, quotes)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			} else {
				var err error
				n, err = s.m.pg.SetFindingReportVersionByID(ctx, id, a.Report, a.EvidenceVersion)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("未找到 finding_id=%d 对应的漏洞记录(先用 report_finding 登记)", id)), nil
			}
			msg := fmt.Sprintf("finding %d report updated (%d chars)", id, len(a.Report))
			if quotesPresent {
				msg += "\n" + s.evidenceQuoteSummary(quotes)
				for _, q := range quotes {
					if q.MatchStatus == db.EvidenceQuoteUnmatched {
						msg += "\n引用未命中：漏洞已转为待复核，不能进入已确认结论。"
						break
					}
				}
			}
			return actool.Text(msg), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	// task-op + platform tools default-bind to the built-in Auto agent (它天生用来
	// 操作平台)。SeedTool 首插入生效;老库已 seed 的行由 seedAutoDefaultBindings 补绑。
	watchdogTools := map[string]bool{}
	for _, name := range watchdogReadToolNames {
		watchdogTools[name] = true
	}
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		agents := []string{"auto"}
		if watchdogTools[t.Name()] {
			agents = append(agents, "watchdog")
		}
		bindings, _ := json.Marshal(agents)
		if t.Name() == "bind_finding_traffic" {
			bindings = json.RawMessage(`["reporter"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	s.seedWatchdogToolBindings()
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	s.seedHTTPRequestBindingsAndIntercept() // http_request 入表默认绑定 + 旧拦截开关补齐
	s.seedMutationLeaseTools()              // lease_status / wait_for_lease 入表并补默认绑定（保留用户自定义绑定）
	s.seedCyberMapTools()                   // cybermap_search 入表并补默认绑定（保留用户自定义绑定）
	s.seedCyberMapAgentTools()              // CyberMap 独立 agent 工具入表并绑定 cybermap（一次性）
	s.seedApplicationModelTrafficTools()    // application_model_from_traffic 入表并补 worker/planner 默认绑定
	s.seedIdentityTools()                   // identity_ingest/identity_query 入表并补 worker/planner 默认绑定
	s.refreshBuiltinToolSchemas()
	s.seedAutoDefaultBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind() // list_facts/list_companies/list_worker_traces 从 worker 默认解绑(一次性)
	s.seedWorkerReadbackRebind()  // 修复旧迁移误删：把 search_all_worker_traces/get_worker_trace/node_detail 补绑回 worker(一次性)
	s.seedPlaywrightSkillVisibility()
	s.seedTrafficToolSchemas()
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	s.reseedGoalsPrompt()              // goals 提示词加入「抽操作约束」步 → 旧库追加一版新默认(一次性)
	s.reseedMainAgentPrompt()          // mainagent 提示词加入「目标达成后 add_intent 反问是否建目标」(一次性)
	s.reseedPlannerPrompt()            // planner 提示词:重写「0 意图」正当理由 + 加量化验收核对(一次性)
	s.reseedWorkerPrompt()             // worker 提示词:fact_type/证据引用/finding 证据门槛(一次性)
	s.reseedWatchdogPrompt()           // watchdog 提示词:路线/checkpoint/预算/进度事件(一次性)
	s.seedReporterAgent()              // 预置「报告撰写」agent + 工具绑定 + finding 触发器(一次性)
	s.reseedReporterPrompt()           // 老库 reporter 提示词仍教「把节点编号填进 finding_id」时追加新默认(一次性)
	s.upgradeReporterTriggerMessage()  // 老库补迁移:让 reporter 回传 evidence_version(一次性)
	s.seedFindingTrafficTools()        // 增加可选证据参数及只读证据工具，保留用户配置
	s.seedFindingEvidenceQuoteSchema() // 增加报告引用核验可选参数（一次性）
	s.seedNetworkZoneToolSchema()      // 凭据工具增加 network_zone 参数（一次性）
	s.seedFindingWorkflowTools()
	s.seedFindingCaseTools()
	s.seedOASTTools()
	s.seedDeferredInterceptTool()
	s.retireDeprecatedToolBindings() // 下线重复工具并解除回退工具的默认绑定(一次性)
	// 注：pentest 的默认工具绑定无需迁移——BuiltinToolSeeds 在全新初始化时就把
	// list_assets/insert_assets/report_finding/list_findings/list_companies 连同
	// pentest 一起 seed 好了（项目尚无旧库，不做迁移）。
}

// seedMutationLeaseTools seeds lease_status and wait_for_lease into existing
// databases and appends their default agent bindings without overwriting any
// custom bindings already present on those tool rows.
func (s *Server) seedMutationLeaseTools() {
	const flag = "mutation_lease_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	wanted := map[string][]string{
		"lease_status":   {"mainagent", "planner", "worker"},
		"wait_for_lease": {"worker"},
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		agents, ok := wanted[sd.Key]
		if !ok {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		bindings, _ := json.Marshal(agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, bindings); err != nil {
			log.Printf("[tools] seed %s 失败，下次启动重试: %v", sd.Key, err)
			return
		}
		for _, ak := range agents {
			if err := s.m.pg.AddAgentToToolBinding(ak, []string{sd.Key}); err != nil {
				log.Printf("[tools] %s 绑定 %s 失败，下次启动重试: %v", sd.Key, ak, err)
				return
			}
		}
	}
	s.markMigrationDone(flag)
}

// seedCyberMapTools seeds cybermap_search into existing databases and adds its
// default planner/mainagent bindings without overwriting any custom bindings
// already present on the tool row.
func (s *Server) seedCyberMapTools() {
	const flag = "cybermap_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	agents := []string{"planner", "mainagent"}
	for _, t := range s.cyberMapTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(agents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[tools] seed %s 失败，下次启动重试: %v", t.Name(), err)
			return
		}
		for _, ak := range agents {
			if err := s.m.pg.AddAgentToToolBinding(ak, []string{t.Name()}); err != nil {
				log.Printf("[tools] %s 绑定 %s 失败，下次启动重试: %v", t.Name(), ak, err)
				return
			}
		}
	}
	s.markMigrationDone(flag)
}

// seedCyberMapAgentTools registers the standalone CyberMap agent tool family.
// The existing cybermap_search task tool keeps its planner/mainagent binding;
// these tools are bound to the built-in cybermap conversational agent, while
// cybermap_agent_run is also exposed to planner/mainagent so tasks can invoke
// CyberMap's own AI reconnaissance workflow.
func (s *Server) seedCyberMapAgentTools() {
	const flag = "cybermap_agent_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, t := range s.cyberMapAgentTools() {
		agents := cyberMapAgentToolDefaultAgents(t.Name())
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(agents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[tools] seed %s 失败，下次启动重试: %v", t.Name(), err)
			return
		}
		for _, ak := range agents {
			if err := s.m.pg.AddAgentToToolBinding(ak, []string{t.Name()}); err != nil {
				log.Printf("[tools] %s 绑定 %s 失败，下次启动重试: %v", t.Name(), ak, err)
				return
			}
		}
	}
	s.markMigrationDone(flag)
}

// seedApplicationModelTrafficTools seeds application_model_from_traffic into
// existing databases and adds its default worker/planner bindings without
// overwriting any custom bindings already present on the tool row.
func (s *Server) seedApplicationModelTrafficTools() {
	const flag = "application_model_traffic_tool_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	agents := []string{"worker", "planner"}
	for _, t := range s.applicationModelTrafficTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(agents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[tools] seed %s 失败，下次启动重试: %v", t.Name(), err)
			return
		}
		for _, ak := range agents {
			if err := s.m.pg.AddAgentToToolBinding(ak, []string{t.Name()}); err != nil {
				log.Printf("[tools] %s 绑定 %s 失败，下次启动重试: %v", t.Name(), ak, err)
				return
			}
		}
	}
	s.markMigrationDone(flag)
}

// seedIdentityTools seeds identity_ingest and identity_query into existing
// databases and appends their default worker/planner bindings without
// overwriting any custom bindings already present on the tool rows.
func (s *Server) seedIdentityTools() {
	const flag = "identity_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	agents := []string{"worker", "planner"}
	for _, t := range s.identityTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(agents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[tools] seed %s 失败，下次启动重试: %v", t.Name(), err)
			return
		}
		for _, ak := range agents {
			if err := s.m.pg.AddAgentToToolBinding(ak, []string{t.Name()}); err != nil {
				log.Printf("[tools] %s 绑定 %s 失败，下次启动重试: %v", t.Name(), ak, err)
				return
			}
		}
	}
	s.markMigrationDone(flag)
}

// seedOASTTools seeds the built-in OAST tools into the tools table, bound to the
// executing agents that actually fire blind payloads (worker / pentest / retester).
// First-insert only, like every other seed: a user's later re-binding survives
// restarts. Runtime availability is independent of the row — hostTools() returns
// the tools only while the listener is running.
func (s *Server) seedOASTTools() {
	// Metadata only: building the tool set on a bare server touches no socket, so
	// the catalog rows exist even while the listener is disabled.
	meta := oast.New(oast.Options{})
	for _, t := range meta.Tools(nil) {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{"worker", "pentest", "retester"})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[oast] seed %s: %v", t.Name(), err)
		}
	}
}

// retireDeprecatedToolBindings performs the one-time catalog cleanup for the
// tool-layer consolidation: retired tools lose every binding and are disabled,
// while tools that remain available only as explicit opt-in fallbacks lose their
// historical default worker/pentest bindings. The settings flag keeps later
// manual opt-in bindings from being undone on every restart.
func (s *Server) retireDeprecatedToolBindings() {
	const flag = "tool_catalog_retire_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tools
SET agents='[]'::jsonb, enabled=false, updated_at=now()
WHERE system AND key IN ('injection_probe','upload_probe','ssrf_encode','response_diff','session_login')`); err != nil {
		log.Printf("[tools] 下线旧工具失败，下次启动重试: %v", err)
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tools
SET agents = agents - 'worker' - 'pentest', updated_at=now()
WHERE system AND key IN ('ssh_file_write','ssh_process','net_probe','web_recon')`); err != nil {
		log.Printf("[tools] 解除回退工具默认绑定失败，下次启动重试: %v", err)
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"http_request"}); err != nil {
		log.Printf("[tools] 为 planner 绑定 http_request 失败，下次启动重试: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// markMigrationDone records a one-shot migration flag. It returns false and logs when
// the write fails, so the migration runs again on the next start instead of being
// considered finished.
func (s *Server) markMigrationDone(flag string) bool {
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[migrate] 写入一次性标记 %s 失败，下次启动重试: %v", flag, err)
		return false
	}
	return true
}

// seedDeferredInterceptTool adds ExecuteExtraTool once to an already-saved
// legacy 8-tool intercept_enabled_tools list so upgraded databases enforce DB
// intercept rules and the LLM judge on deferred MCP/custom tools by default,
// while leaving custom operator lists untouched after the one-time migration.
func (s *Server) seedDeferredInterceptTool() {
	const flag = "intercept_enabled_tools_execute_extra_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if s.m == nil || s.m.interceptor == nil {
		return
	}
	raw, ok, err := s.m.pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		log.Printf("[intercept] 读取工具开关失败，下次启动重试: %v", err)
		return
	}
	if !ok {
		// unset → defaultEnabledTools already includes ExecuteExtraTool
		s.markMigrationDone(flag)
		return
	}
	var names []string
	if json.Unmarshal([]byte(raw), &names) != nil || len(names) != 8 {
		s.markMigrationDone(flag)
		return
	}
	want := map[string]bool{
		"Bash": true, "WebFetch": true, "web_search": true,
		"shell_open": true, "shell_send": true,
		"Write": true, "Edit": true, "MultiEdit": true,
	}
	for _, n := range names {
		if !want[n] {
			// customized list: respect operator choice
			s.markMigrationDone(flag)
			return
		}
	}
	if err := s.m.interceptor.SetEnabledTools(append(names, "ExecuteExtraTool")); err != nil {
		log.Printf("[intercept] 追加 ExecuteExtraTool 失败，保留标记下次重试: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// seedHTTPRequestBindingsAndIntercept puts http_request into the tools table with
// the default worker/pentest binding and adds it once to an operator-saved
// intercept_enabled_tools list that already intercepts WebFetch. Both steps are
// flag-guarded; a custom list without WebFetch is left untouched.
func (s *Server) seedHTTPRequestBindingsAndIntercept() {
	const seedFlag = "http_request_binding_v1"
	if v, _, _ := s.m.pg.GetSetting(seedFlag); v != "true" {
		for _, sd := range agent.BuiltinToolSeeds() {
			if sd.Key != "http_request" {
				continue
			}
			schema, _ := json.Marshal(sd.Schema)
			bindings, _ := json.Marshal([]string{"worker", "pentest"})
			if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, bindings); err != nil {
				log.Printf("[tools] seed http_request 失败，下次启动重试: %v", err)
				return
			}
			s.markMigrationDone(seedFlag)
			break
		}
	}

	const interceptFlag = "intercept_enabled_tools_http_request_v1"
	if v, _, _ := s.m.pg.GetSetting(interceptFlag); v == "true" {
		return
	}
	raw, ok, err := s.m.pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		log.Printf("[intercept] 读取工具开关失败，下次启动重试: %v", err)
		return
	}
	if !ok {
		// 未保存自定义列表时 defaultEnabledTools 已含 http_request。
		s.markMigrationDone(interceptFlag)
		return
	}
	var names []string
	if json.Unmarshal([]byte(raw), &names) != nil {
		s.markMigrationDone(interceptFlag)
		return
	}
	hasWebFetch, hasHTTP := false, false
	for _, n := range names {
		switch n {
		case "WebFetch":
			hasWebFetch = true
		case "http_request":
			hasHTTP = true
		}
	}
	if !hasWebFetch || hasHTTP {
		s.markMigrationDone(interceptFlag)
		return
	}
	names = append(names, "http_request")
	if s.m.interceptor != nil {
		if err := s.m.interceptor.SetEnabledTools(names); err != nil {
			log.Printf("[intercept] 追加 http_request 失败，保留标记下次重试: %v", err)
			return
		}
	} else if b, err := json.Marshal(names); err == nil {
		if err := s.m.pg.SetSetting("intercept_enabled_tools", string(b)); err != nil {
			log.Printf("[intercept] 写入工具开关失败，下次启动重试: %v", err)
			return
		}
	}
	if s.markMigrationDone(interceptFlag) {
		log.Printf("[intercept] 已把 http_request 追加到存量拦截工具列表(一次性)")
	}
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new tool parameter never reaches an old DB
// otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
const toolSchemaRefreshFlag = "tool_schema_refresh_v25_mutation_lease"

func (s *Server) refreshBuiltinToolSchemas() {
	const flag = toolSchemaRefreshFlag
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	// Failures are accumulated, never swallowed. The version flag is written ONLY
	// when every refresh succeeded: marking the migration done after a transient
	// database error would leave the old schemas on the runtime path forever (the
	// runtime prefers DB-stored schemas), with no later trigger to retry.
	var failed []string
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
			failed = append(failed, t.Name())
		}
	}
	// 同时把部分内置 agent 工具刷成代码默认：
	//   - goal_met：旧库 seed 的描述带“结束本轮规划”的误导，会让 planner 把它当成
	//     “结束空轮”的手段、刚开跑就误判整个任务完成。
	//   - insert_assets：新增 related 入参(标记资产是否与当前任务相关、决定是否入覆盖度)，
	//     SeedTool 首插入only，旧库已 seed 的 schema 否则收不到这个新参数。
	//   - list_facts：改为分页，新增 limit/before/q 入参；旧库已 seed 的空 schema 否则
	//     在工具管理页显示「无参数」，模型也拿不到这几个参数说明。
	// v15 adds finding_node_id to update_finding_report / get_finding_traffic /
	// bind_finding_traffic: the two id spaces are independent, so the tools must be
	// told which numbering the caller holds instead of guessing.
	// v14 adds record_fact's `need_human` flag: a worker parked on a captcha / MFA /
	// approval must be able to hand the intent to a human, and the runtime prefers
	// the DB-stored schema, so an already-migrated DB would otherwise never see the
	// parameter (a v13 DB skipped this refresh entirely).
	// v12 replaces add_intent's numeric `budget` object with the `effort` enum
	// (probe/standard/deep): the model-authored token/call arithmetic was wrong in
	// 43.5% of calls and killed 70% of intents mid-exploration. The legacy budget
	// fields stay readable in stored payloads but are no longer taught or enforced.
	// v10 refreshed information/route arguments (fact_type, evidence refs, route
	// objective/phase, finding evidence refs, record_fact's
	// sensitivity/inheritance_policy).
	refreshBuiltin := map[string]bool{
		"goal_met": true, "insert_assets": true, "list_facts": true,
		"record_fact": true, "add_intent": true, "report_finding": true,
		"http_request": true, "get_worker_output": true,
		"foothold_report": true, "prove_goal": true,
		"credential_verify": true, "db_inspect": true, "ingest_scan": true,
		"business_hypotheses": true,
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
			failed = append(failed, sd.Key)
		}
	}
	if len(failed) > 0 {
		log.Printf("[tools] schema 刷新未完成（%v），保留迁移标记以便下次启动重试", failed)
		return
	}
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[tools] 写入刷新标记失败，下次启动将重试: %v", err)
		return
	}
	log.Printf("[tools] 已刷新 orchestration/platform 工具 schema 到代码默认(一次性)")
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] goal_met 解绑 planner 失败: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// reseedGoalsPrompt 把 goals 目标拆解器的提示词刷成【当前代码默认】——因为默认正文新增了
// 「先抽操作约束(set_constraints)再拆目标」这一步,而 SeedPromptIfEmpty 首插入only,旧库
// 已有的 version 1 收不到这步。这里用版本管理【追加一个新版本】并切过去(ResetPromptToDefault),
// 旧的版本仍保留在历史里,用户若自定义过可从版本记录找回。settings flag 守卫 → 只做一次;
// 以后默认再变就 bump 这个 flag。全新库无需处理(SeedPromptIfEmpty 已 seed 最新默认)。
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil {
		log.Printf("[prompts] 读取 goals agent 失败，下次启动重试: %v", err)
		return
	}
	if a == nil {
		// 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
		s.markMigrationDone(flag)
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		s.markMigrationDone(flag)
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		s.markMigrationDone(flag)
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] goals 提示词重刷为新默认失败，保留标记下次重试: %v", err)
		return
	}
	if !s.markMigrationDone(flag) {
		return
	}
	log.Printf("[prompts] goals 提示词已追加新默认版本(加入抽操作约束步,一次性)")
}

// reseedMainAgentPrompt 把 mainagent 提示词刷成【当前代码默认】——默认正文新增了「目标全部
// 达成后 add_intent 直投意图时,反问人是否登记为正式目标」这段引导,而 SeedPromptIfEmpty 首插入
// only,旧库已有版本收不到。用版本管理【追加一个新版本】并切过去(ResetPromptToDefault),旧版本仍
// 保留在历史里,用户若自定义过可从版本记录找回。settings flag 守卫 → 只做一次。全新库无需处理
// (SeedPromptIfEmpty 已 seed 最新默认)。与 reseedGoalsPrompt 完全同构。
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_goalless_intent_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil {
		log.Printf("[prompts] 读取 mainagent agent 失败，下次启动重试: %v", err)
		return
	}
	if a == nil {
		// 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
		s.markMigrationDone(flag)
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		s.markMigrationDone(flag)
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		s.markMigrationDone(flag)
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] mainagent 提示词重刷为新默认失败，保留标记下次重试: %v", err)
		return
	}
	if !s.markMigrationDone(flag) {
		return
	}
	log.Printf("[prompts] mainagent 提示词已追加新默认版本(加入目标达成后反问建目标,一次性)")
}

// reseedPlannerPrompt 把 planner 提示词刷成【当前代码默认】——默认正文做了精简重构,并把「克制」降级为
// 仅去重、新增「深度优先于覆盖度」「硬底线:目标未达成且无在跑意图必须产出」、给否定结论复核加上界。
// v6:数值预算退场,改 effort 三档 + 广度测绘/单点利用分棒 + 中心互斥 + 两振挂起换线。
// 每次默认有实质变更就 bump 下面的 flag 让存量旧库再刷一次。SeedPromptIfEmpty 首插入only,旧库已有版本收不到,故用版本管理
// 【追加一个新版本】并切过去(ResetPromptToDefault),旧版本仍保留在历史里,用户若自定义过可从版本记录
// 找回。settings flag 守卫 → 只做一次。全新库无需处理(SeedPromptIfEmpty 已 seed 最新默认)。与
// reseedGoalsPrompt 完全同构。
func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_strategic_view_v10"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil {
		log.Printf("[prompts] 读取 planner agent 失败，下次启动重试: %v", err)
		return
	}
	if a == nil {
		// 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
		s.markMigrationDone(flag)
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		s.markMigrationDone(flag)
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		s.markMigrationDone(flag)
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] planner 提示词重刷为新默认失败，保留标记下次重试: %v", err)
		return
	}
	if !s.markMigrationDone(flag) {
		return
	}
	log.Printf("[prompts] planner 提示词已追加新默认版本(effort 三档+分棒+中心互斥+两振挂起,一次性)")
}

// reseedWorkerPrompt 把 worker 提示词刷成【当前代码默认】——默认正文 record_fact 段删掉了「否定类结论
// 写观察+试探性读法」整句、并把 confidence(observed/inferred)与「是否穷尽本意图手段」解耦(这些易误导规划者),
// 同时把 facts 数组分条收紧为「彼此完全独立、无法归并」的极少数例外。
// v8:加入 Fail-Fast 零轮询让路铁律、Need-Human 主动挂起让槽、退场副作用清理与
// 「红线仅保护在跑活跃现场」。bump flag 让存量旧库再刷一次。
// v9:Need-Human 段改为「必须设 need_human=true」——v8 只要求写 detail，标记不落地
// 时意图会被当成正常完成，人工接手入口丢失；已刷到 v8 的库需要再刷一次。
// SeedPromptIfEmpty 首插入only,旧库已有版本收不到,故用版本管理【追加一个新版本】并切过去,旧版本仍保留在历史里可找回。
// settings flag 守卫 → 只做一次。全新库无需处理。与 reseedGoalsPrompt 完全同构。
func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_task_bg_scope_v13"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	// The flag is written ONLY after the reseed actually succeeded (or was provably
	// unnecessary). A deferred write marked the migration done even on an early
	// return or a database error, so a single transient failure could leave the old
	// worker prompt — without the need_human hand-off instruction — on the runtime
	// path forever.
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil {
		log.Printf("[prompts] 读取 worker agent 失败，下次启动重试: %v", err)
		return
	}
	if a == nil {
		// 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
		s.markMigrationDone(flag)
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		s.markMigrationDone(flag)
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		s.markMigrationDone(flag)
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] worker 提示词重刷为新默认失败，保留标记下次重试: %v", err)
		return
	}
	if !s.markMigrationDone(flag) {
		return
	}
	log.Printf("[prompts] worker 提示词已追加新默认版本(Fail-Fast 零轮询+Need-Human 挂起+退场清理,一次性)")
}

// reseedWatchdogPrompt propagates the route/checkpoint/progress vocabulary into
// existing Watchdog Agent rows. Old prompt bodies only know "facts/assets/
// findings"; the judge would ignore route_budget_used, checkpoint and
// finding_candidates without this version.
func (s *Server) reseedWatchdogPrompt() {
	const flag = "watchdog_prompt_polling_gate_v3"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("watchdog")
	if err != nil {
		log.Printf("[prompts] 读取 watchdog agent 失败，下次启动重试: %v", err)
		return
	}
	if a == nil {
		s.markMigrationDone(flag)
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["watchdog"]
	if tmpl == "" {
		s.markMigrationDone(flag)
		return
	}
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		s.markMigrationDone(flag)
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] watchdog 提示词重刷为新默认失败，保留标记下次重试: %v", err)
		return
	}
	if !s.markMigrationDone(flag) {
		return
	}
	log.Printf("[prompts] watchdog 提示词已追加新默认版本(零轮询门禁+满周期零推进判 terminate,一次性)")
}

// reseedReporterPrompt upgrades the built-in reporter prompt that still tells the
// model to pass an exploration node id as finding_id. Only the old built-in wording
// is detected, so an operator-authored prompt is never replaced; the upgrade appends
// a new version and points the agent at it, keeping the old version in history.
func (s *Server) reseedReporterPrompt() {
	const flag = "reporter_prompt_finding_node_id_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		log.Printf("[reporter] 读取 agent 失败，下次启动重试: %v", err)
		return
	}
	if a == nil {
		// A fresh database seeds the current default when the agent is created.
		s.markMigrationDone(flag)
		return
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[reporter] 读取当前提示词失败，下次启动重试: %v", err)
		return
	}
	if !strings.Contains(cur, "update_finding_report(finding_id=<node_id>") {
		s.markMigrationDone(flag)
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] 升级提示词失败，保留标记下次重试: %v", err)
		return
	}
	if !s.markMigrationDone(flag) {
		return
	}
	log.Printf("[reporter] 提示词已升级: update_finding_report 按编号来源选择 finding_id 或 finding_node_id")
}

// reporterToolCallMessage 必须无条件要求先读一次 get_finding_traffic 再写报告。
// 该工具是只读的、「不依赖捕获开关」,自动绑定关不关都能读到人工绑定的证据。若这里
// 写成「启用自动绑定才读」,默认关闭配置下 reporter 就不会传 evidence_version,
// SetFindingReportVersionByNodeID 便按 legacy 语义写 -1,漏洞详情与 Markdown 导出
// 从此常驻「证据已变更，报告待更新」,而 UI 上没有任何入口能把它清掉。
const reporterToolCallMessage = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_id（独立漏洞记录 ID）与 finding_node_id（探索节点 ID），两者分属两个编号空间。" +
	"触发上下文给的是**节点编号**，所以：先用 get_finding_traffic(finding_node_id=<节点编号>) 读取当前证据清单及其 version（空清单是正常情况，照常写报告）；" +
	"若运行指引启用自动绑定，在读取前先核实并关联本次漏洞的流量。节点详情同样使用 finding_node_id。" +
	"最后调用 update_finding_report(finding_node_id=<节点编号>, report, evidence_version=实际读取版本) 保存。" +
	"不要把节点编号填进 finding_id，也不要同时给两个编号；evidence_version 必须传，否则报告会被永久标记为待更新。"

// reporterToolCallMessageV2 is the text shipped before the two id spaces were made
// explicit. It told the model to call update_finding_report(finding_id=finding_node_id),
// which the tool now (correctly) resolves as a RECORD id — so a stored trigger with
// this body keeps steering the reporter into the wrong row. Kept verbatim for the
// one-shot upgrade, which only rewrites messages still byte-identical to it.
const reporterToolCallMessageV2 = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_id（独立漏洞记录 ID）与 finding_node_id（探索节点 ID），" +
	"先用 get_finding_traffic(finding_id) 读取当前证据清单及其 version（空清单是正常情况，照常写报告）；" +
	"若运行指引启用自动绑定，在读取前先核实并关联本次漏洞的流量。节点详情使用 finding_node_id。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report, evidence_version=实际读取版本) 保存，" +
	"evidence_version 必须传，否则报告会被永久标记为待更新。不要混用两种编号。"

// 旧版触发消息(0.3.8 及更早)。只有仍与它逐字相同的记录才会被迁移覆盖，用户改过的保持原样。
const reporterToolCallMessageV1 = "上面刚有一个漏洞被 report_finding 登记。请从触发上下文里取出 finding_id" +
	"（工具返回 \"finding recorded: <id>\" 里的数字）与任务 id，按你的职责撰写该漏洞的详细报告，" +
	"最后调用 update_finding_report(finding_id, report) 保存。"

// upgradeReporterTriggerMessage 把老库里仍是默认文案的 reporter 触发消息刷成新版本。
// seedReporterAgent 受 reporter_agent_seed_v1 守卫且只在新建 agent 时写触发器，所以
// 升级上来的库拿不到新文案 —— 工具 schema 由 seedFindingTrafficTools 补齐了
// evidence_version，但没有任何东西告诉 reporter 去用它。一次性，且只覆盖未被改动的文案。
func (s *Server) upgradeReporterTriggerMessage() {
	// v2: the message body changed again (finding_node_id is now a real argument), so a
	// DB that already ran v1 must upgrade too.
	const flag = "reporter_trigger_finding_node_id_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] 读取触发器失败，下次启动重试: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || (t.ToolCallMessage != reporterToolCallMessageV1 && t.ToolCallMessage != reporterToolCallMessageV2) {
			continue // 用户改过或不是 finding 触发器，不动。
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] 升级触发消息失败，保留标记下次重试: %v", err)
			return
		}
		log.Printf("[reporter] 触发消息已升级为读取并回传 evidence_version")
	}
	// Only now is the migration genuinely finished: the flag used to be written even
	// when a trigger update failed, leaving the old message (which never passes
	// evidence_version) in place for the life of the install.
	s.markMigrationDone(flag)
}

// seedReporterAgent 预置一个「报告撰写」自定义 agent(builtin=false，可在 UI 编辑/删除)：
// 绑定 update_finding_report + 任务查询工具，并挂一个「report_finding 被调用即触发」的
// 触发器 —— 每登记一个漏洞就唤起它写详细报告。一次性(settings flag 守卫)：用户删掉后不再重建。
// 依赖：orchestration 工具已在本函数上方 SeedTool 入库，故绑定得上。
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		// One-shot seeding is complete. An operator may have deleted the agent or
		// disabled its trigger on purpose; recreating it on every start would undo
		// that decision.
		return
	}
	// A pre-existing row does NOT mean the seed finished. An earlier attempt may have
	// created the agent and then failed on the prompt, the trigger policy, the tool
	// bindings or the finding trigger — and the old code marked the migration done on
	// the mere presence of the row, leaving a permanently half-configured reporter.
	// So an existing row is COMPLETED here instead of skipped: every step below is
	// idempotent, and the flag is only written when all of them succeed.
	existing, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		log.Printf("[reporter] 读取 agent 失败，下次启动重试: %v", err)
		return
	}
	a := existing
	if a == nil {
		a, err = s.m.pg.CreateAgent("reporter", "报告撰写",
			"漏洞详细报告撰写：发现漏洞时自动触发，查取证据与执行过程后写 Markdown 报告并回写。")
		if err != nil {
			log.Printf("[reporter] 创建 agent 失败: %v", err)
			return
		}
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] seed prompt 失败，保留标记下次重试: %v", err)
		return
	}
	// 触发运行策略：parallel + none —— 一漏洞一报告、多个 finding 并发各写各的。
	// merge 必须为 none：否则(默认 all)一波 finding 会被合并成一次运行，并行就没意义。
	// maxParallel=5：同时最多 5 个报告会话，避免瞬时太多 LLM 调用。
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] 设置触发运行策略失败，保留标记下次重试: %v", err)
		return
	}
	// 绑定它需要的工具：写报告 + 读证据/执行过程/态势。
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] 绑定工具失败，保留标记下次重试: %v", err)
		return
	}
	// 触发器：report_finding 被调用即触发。Creation is IDEMPOTENT: a previous attempt
	// may have inserted it and then failed before writing the migration flag, and a
	// blind re-insert would give the reporter two triggers (two runs per finding).
	if err := s.ensureReporterTrigger(); err != nil {
		log.Printf("[reporter] 创建触发器失败，保留标记下次重试: %v", err)
		return
	}
	if !s.markMigrationDone(flag) {
		return
	}
	log.Printf("[reporter] 已预置「报告撰写」agent + finding 触发器")
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding 默认绑定失败，下次启动重试: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding 默认绑定失败: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets 默认绑定失败: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner 默认绑定切换
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope 默认绑定失败: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] add_company_scope 解绑失败: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] %s 从 worker 解绑失败: %v", k, err)
			return // 出错则不落 flag，下次启动重试
		}
	}
	s.markMigrationDone(flag)
}

// seedTrafficToolSchemas refreshes traffic_search / traffic_get to their current
// code schemas ONCE (flag-guarded). SeedTool is first-insert-only, so an existing
// database would otherwise keep the old schemas — and the model would never learn
// about traffic_get's offset/length paging or the task_id/intent_id filters, which
// is exactly the blindness this refresh exists to fix.
func (s *Server) seedTrafficToolSchemas() {
	const flag = "traffic_tool_schema_refresh_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, t := range traffic.SeedToolMetas() {
		if t.Name() != "traffic_search" && t.Name() != "traffic_get" {
			continue
		}
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
			return // 出错则不落 flag，下次启动重试
		}
	}
	s.markMigrationDone(flag)
}

// seedPlaywrightSkillVisibility opens skills/playwright-cli to the executing roles
// ONCE (guarded by a settings flag). Fresh DBs get the same binding from
// db.seedBuiltinSkillVisibility; this only backfills existing databases, whose rows
// were seeded before playwright-cli was visible to anyone. Flag-guarded so an
// operator who later turns it off is not overridden on every restart.
func (s *Server) seedPlaywrightSkillVisibility() {
	const flag = "playwright_skill_visibility_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, key := range []string{"worker", "pentest", "auto"} {
		if _, err := s.m.pg.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, 'playwright-cli', true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key); err != nil {
			log.Printf("[skill] playwright-cli → %s 开放失败: %v", key, err)
			return // 出错则不落 flag，下次启动重试
		}
	}
	s.markMigrationDone(flag)
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: 追加 node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] 回看/详情工具补绑失败: %v", err)
		return // 出错则不落 flag，下次启动重试
	}
	s.markMigrationDone(flag)
}

// seedWatchdogToolBindings gives existing DBs the read-only tool set once. Fresh
// DBs already get the binding from SeedTool; the flag keeps a user who later
// unbinds a tool from having it silently re-added on every start.
func (s *Server) seedWatchdogToolBindings() {
	const flag = "watchdog_tool_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("watchdog", watchdogReadToolNames); err != nil {
		log.Printf("[watchdog] 工具绑定失败: %v", err)
		return // 不回填 flag，下次启动重试
	}
	s.markMigrationDone(flag)
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: 替换旧资产工具名，加入 insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// 资产工具：Auto 操作平台常要看/登记资产、管理公司范围。
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] 默认绑定失败: %v", err)
		return
	}
	s.markMigrationDone(flag)
}

// ensureReporterTrigger installs the report_finding trigger for the reporter exactly
// once. An existing trigger is repaired rather than duplicated: its tool binding and
// enabled flag are the parts that make the trigger work, while a user-edited message
// is left alone (the one-shot message upgrade owns that). Only a trigger with an
// empty tool list or one that already watches report_finding is considered: a
// trigger the operator set up for other tools is not the reporter's finding trigger.
func (s *Server) ensureReporterTrigger() error {
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		return err
	}
	for _, t := range triggers {
		if !t.OnToolCall {
			continue
		}
		// Only the reporter's finding trigger (empty tool list, or one that already
		// watches report_finding) is repaired. A trigger the operator built for other
		// tools must keep its tool list untouched.
		if len(t.ToolNames) > 0 && !containsString(t.ToolNames, "report_finding") {
			continue
		}
		changed := false
		if len(t.ToolNames) != 1 || t.ToolNames[0] != "report_finding" {
			t.ToolNames = []string{"report_finding"}
			changed = true
		}
		if !t.Enabled {
			t.Enabled = true
			changed = true
		}
		if t.ToolCallMessage == "" {
			t.ToolCallMessage = reporterToolCallMessage
			changed = true
		}
		if !changed {
			return nil
		}
		return s.m.pg.UpdateTrigger(t)
	}
	_, err = s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	})
	return err
}
