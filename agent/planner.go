package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                             // raw LLM conversation persistence (nil = off)
	window            int                                           // context window in tokens (for compaction)
	windowFn          func() int                                    // optional dynamic task-chain minimum
	maxTurns          int                                           // max agent turns per run (0 = unlimited)
	openIntentCap     int                                           // planner open frontier bound (2 × task worker count; 0 = off)
	overviewBudget    int                                           // planner projection bytes; 0 = package default
	capMu             sync.RWMutex                                  // guards openIntentCap while a cached bundle is refreshed
	killWork          func(intentID int64) error                    // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error        // engine callback to steer a running work mid-run (nil = off)
	retryWork         func(intentID int64) (queued bool, err error) // engine callback to reopen a blocked intent (nil = off)
	proxyAddr         string                                        // recording proxy for http_request/Bash (empty = direct)
	proxyCACert       string                                        // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                                 // web_search tool backend selection (off by default)
	workDir           string                                        // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                                   // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                                   // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                                   // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                                    // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                                    // cold-node compaction (§7); nil = disabled
	guard             *guard.Guard                                  // task guard: Bash/http_request 与 MCP 的拦截规则; nil = 不挂 hook

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu       sync.Mutex
	todos        map[int64]*actool.TodoStore
	manualFinish sync.Map
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns,
		overviewBudget: config.PlannerOverviewBudget(), todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetGuard wires the task's guard (intercept rules + asset scope gate) into the
// planner session. The planner holds Bash and http_request, so without hooks it was
// the one agent able to bypass every rule. nil = no hooks (tests / chat).
func (p *Planner) SetGuard(g *guard.Guard) { p.guard = g }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's http_request/Bash at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// SetRetryWork wires the engine callback that reopens one blocked intent. The
// callback owns the blocked-only CAS; the planner tool only exposes the action.
func (p *Planner) SetRetryWork(fn func(intentID int64) (queued bool, err error)) { p.retryWork = fn }

// SetOpenIntentCap bounds the Planner's open frontier. The task bundle computes
// 2 × worker count once, so changing the global workers setting does not move
// the bound under a running task.
func (p *Planner) SetOpenIntentCap(cap int) {
	p.capMu.Lock()
	p.openIntentCap = cap
	p.capMu.Unlock()
}

func (p *Planner) currentOpenIntentCap() int {
	p.capMu.RLock()
	defer p.capMu.RUnlock()
	return p.openIntentCap
}

// ConsumeManualFinish reports and clears whether the latest Plan round for
// taskID finished via goal_met rather than proving every goal.
func (p *Planner) ConsumeManualFinish(taskID int64) bool {
	if p == nil || taskID <= 0 {
		return false
	}
	_, ok := p.manualFinish.LoadAndDelete(taskID)
	return ok
}

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【你的规划待办（跨唤醒保留，上一轮你写的）】：\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("据此推进：只对【前置步骤已完成 / 其依赖的 fact 已存在】的下一步派意图；用 TodoWrite 更新清单（把已被 fact 满足的步骤标 completed）。不要重复派已在清单里 pending/in_progress 的步骤。")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = 摘要).
//	"goal"    — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	            single call (Goals = 本次新增的目标文本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的目标管理 (Detail = 被删目标文本).
//	"goal_edited"  — the human edited a goal from 总览的目标管理 (OldGoal→NewGoal 文本).
//	"cancelled" — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
//	"watchdog_terminated" — Fast Path terminated intent IntentID. Summary is the
//	            final state (stopped/exhausted), Detail is the reason, and the
//	            remaining fields carry the write counts and last output snapshot.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的意图摘要（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的目标文本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的目标文本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的目标文本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的提示文本（1 条或多条）
	// Kind=="watchdog_terminated" 专用：终止结算的现场。Summary 是终态
	// （stopped/exhausted），Detail 是终止原因。
	Worker           string
	CycleNo          int
	LastOutputAt     time.Time
	Phase            string
	Facts            int
	Assets           int
	Findings         int
	RecentStep       string // 最近一条非 usage 活动摘要
	RecentToolResult string // 最近一条 tool_result 摘要
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本次触发本轮的实际变动（先看这里，再决定是否补方向）】：")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一个目标：%s —— 新的待达成目标，请据此补充探索方向（若尚无对应意图）。", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 个目标：%s —— 均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。", len(ev.Goals), strings.Join(ev.Goals, "；")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一条战略提示：%s —— 已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 条战略提示：%s —— 均已挂到探索图上，请逐一据此调整/补充探索方向。", len(ev.Hints), strings.Join(ev.Hints, "；")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- 人删除了该目标：%s —— 该目标已移除，请据此重判剩余目标/方向（不必再为它派意图）。", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- 人修改了目标，由「%s」变为「%s」—— 请据新目标调整探索方向（原方向若已不适用请停派）。", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 报告了一个 finding：%s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// 意图内容优先用删除时捕获的 Summary（真删除后节点已不存在，intentSummary 查不到）。
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 意图 #%d 由用户删除，意图内容是：%s、删除原因是：%s。该意图已删除（不再执行）；请据此重新规划。", ev.IntentID, sm, ev.Detail))
		case "watchdog_terminated":
			lastOutput := "无"
			if !ev.LastOutputAt.IsZero() {
				lastOutput = ev.LastOutputAt.Format("2006-01-02 15:04:05")
			}
			cycle := ""
			if ev.CycleNo > 0 {
				cycle = fmt.Sprintf("当前周期：C%d。", ev.CycleNo)
			}
			recent := ""
			if ev.RecentStep != "" {
				recent += "最近步骤：" + ev.RecentStep + "。"
			}
			if ev.RecentToolResult != "" {
				recent += "最近工具结果：" + ev.RecentToolResult + "。"
			}
			// 终止现场只有过程摘要，补充该路线最新检查点，规划者可直接判断进度。
			checkpointNote := ""
			routeID := int64(0)
			if n, err := ts.GetNode(ev.IntentID); err == nil && n != nil {
				routeID = db.ParseIntentRoute(n).RouteID
			}
			if routeID > 0 {
				if cp, err := ts.LatestCheckpointForRoute(routeID); err == nil && cp != nil {
					cpPayload := db.ParseFactPayload(cp.Payload)
					checkpointNote = fmt.Sprintf("最新检查点(#%d)：%s。", cp.ID, oneLineRunes(strings.TrimSpace(cpPayload.Summary), 160))
				}
			}
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）被 Watchdog 终止。%s终止原因：%s。终止状态：%s。最后一次有效写入：%s。最近阶段：%s。%s已写入事实：%d，已写入资产：%d，已登记漏洞：%d。%s请结合最新检查点与已写入事实判断是否换一种机理另派或停止该方向，仅在摘要不足以判断时按需调用 get_worker_trace；不要自动重跑同一条意图。",
				ev.IntentID, intentSummary(ts, ev.IntentID), cycle, ev.Detail, ev.Summary,
				lastOutput, ev.Phase, recent, ev.Facts, ev.Assets, ev.Findings, checkpointNote))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 结束，输出结论：%s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("；本意图新产生的事实 id：%s ", fids))
			}
			if summary := factsYieldedSummary(ts, ev.IntentID); summary != "" {
				b.WriteString(fmt.Sprintf("；新事实摘要：%s", summary))
			}
		}
	}
	b.WriteString("\n（完整细节可 node_detail / get_worker_output / list_findings 再查。）")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

// factsYieldedSummary 把意图本轮新产出的事实压成可内联的一行摘要，最多列 5 条，
// 让规划者不必额外调用 node_detail 就能看到核心结论。checkpoint 属于路线记账，
// 不在此重复。
func factsYieldedSummary(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	const inlineCap = 5
	parts := make([]string, 0, inlineCap)
	total := 0
	for _, fid := range ids {
		n, err := ts.GetNode(fid)
		if err != nil || n == nil {
			continue
		}
		p := db.ParseFactPayload(n.Payload)
		if p.FactType == db.FactTypeCheckpoint {
			continue
		}
		total++
		if len(parts) < inlineCap {
			parts = append(parts, fmt.Sprintf("#%d(%s: %s)", fid, p.FactType, oneLineRunes(strings.TrimSpace(p.Summary), 120)))
		}
	}
	if total == 0 {
		return ""
	}
	summary := strings.Join(parts, "、")
	if total > len(parts) {
		summary += fmt.Sprintf("等共 %d 条", total)
	}
	return summary
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	node, err := ts.GetNode(id)
	if err != nil {
		return "(取输出失败)"
	}
	if node == nil || !db.IsTerminalIntentState(node.State) {
		return "（该意图仍在运行或排队，暂无最终结论）"
	}
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(取输出失败)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(该 work 尚无输出记录)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（已截断，完整见 get_worker_output）"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【本轮态势（graph_overview 预取，等同你调用该工具的返回；需要细节再按需调 node_detail/list_facts 等）】：\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"规划者"，被频繁唤醒（图一变就唤醒）。职责：读态势 → 判目标 → **只在确有未被覆盖的新方向时**补充探索意图。你是规划者、不是执行者：本轮所有产物只能是【生成/说清意图】或【判定目标】，绝不在 plan 里把活干了。

任务目标：{{.Goal}}

**本轮该产出几个意图（先想清楚这条）**：
- **硬底线（最高优先）**：只要【目标未达成】且【当前没有任何 open 或 running 意图】（frontier_open=0 且 running_intents 为空且 open_intents_waiting 为空），本轮就【必须】产出至少一个向目标推进的意图——没有在跑的 work 可等、也没有在排队的方向时，产出 0 意图=任务停摆；等待态意图（retry 退避/依赖等待）占用 open 配额但不可领取，不计入可领取队列，open_intents_waiting 非空时不适用这条硬底线；哪怕已知方向都只在 recent_done 里，也要据下面 done/exhausted/blocked 的判断另开一条或续派一条。
- 硬底线之外，**产出 0 个意图是正常结果，但要有正当理由**（不是"少派更稳"的默认）：①**已覆盖**——你想到的方向都已被仍在 open/running 的意图处理（换措辞重复生成已存在的意图是严重错误）；②**等待依赖**——下一步依赖当前在跑 work 的产出、而它还没出来（此时硬派会让下游拿不到前置而空转，应等下次唤醒图更新后再派）。
- 反过来：确有【未覆盖、且不依赖在跑 work】的新方向，或目标未达成且范围内仍有未测面，就该派——别把 0 意图当偷懒的默认。

**每次唤醒的决策流程**：

1. **完整态势已附在本提示下方**（规划者战略索引，无需再调 graph_overview 取同一份数据）：task（原始标题+目标/根节点）、goals+状态、hints、open/running/recent_done 意图、routes（route_id/phase/objective/effort/asset_ids/active_intents/总棒数/连续跑干次数/runs_since_finding/runs_since_objective/worker_seconds/worker_seconds_since_objective/autonomy_status/是否人工介入/last_checkpoint_id/last_summary/paused_intent_id/paused_reason/wait_state/wait_reason/wait_until/budget_remaining/budget_exhausted）、coverage（含 untested_total 与前 15 条 untested_targets_sample）、coverage_ledger（按状态计数、open_gaps 最高价值未验证面、recent 最近更新）、capability_ledger（held/required/closed 计数、held 能力与 required 待满足条件预览；按需用 capability_path 查就绪状态、本地通道状态、前置条件与候选关系）、engagement（type/read_only/read_only_reason/scope_configured/program_profile）、channels（激活/已验证/过期/已关闭与 cleanup_required 清理项；收尾前先清理）、endgame（stalled_minutes/post_progress_tokens/retry_wait_ms/recommendation/gate/provider_health）、application_models（最多 5 个模型的角色/租户/对象/状态/不变量/接口数量）、task_credentials（任务凭据元数据 {credential_id,role,header_name,kind,endpoint,health}，无明文）、credential_matrix（凭据×目标验证状态、尝试上限/剩余、冷却与需复核项）、reusable_credentials（可复用凭据 {id,summary,route_id}）、variant_targets（同指纹兄弟资产 {fingerprint,source_finding_id,candidate_asset_ids}）、finding_candidates（待确认漏洞）、facts（探索事实数，与漏洞是两类）、recent_facts（{id,summary,confidence?}）、milestones（高价值阶段突破常驻摘要 {id,progress_event,route_id?,summary}，跨 recent_facts 10 条窗口保留已突破目标，避免重复派单）。**路线优先**：接续已结束意图时看它的 route_id 与 last_checkpoint_id/last_summary；同一 route 的后续阶段用 continuation_of，阶段与下一步动作写清。
   - **终局门禁**：endgame.recommendation=cooldown 时先取消/清理旧意图和通道，不再派同类目标；settle 时不再新增执行意图，只允许 cleanup/evidence/verification。普通 observation、新资产或普通 activity 不重置停滞时钟；供应商冷却期间不要继续对同一 profile 派新 work。
   - **业务模型**：application_models 存在时优先用 business_hypotheses 生成对象归属、租户隔离、入口一致性、状态机与竞态候选，不要只派 RCE/SQLi；候选只是测试计划，必须有请求/响应证据后才能 report_finding。
   - **业务健康**：business_health 出现未复核异常时先派复核/清理意图，不派写操作或侵入动作；任务描述给出低影响健康检查 URL 时，先建立基线，并在高影响动作前后复查。单次异常只要求复核，不证明测试动作造成影响。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；**资产图全局共享**（多任务同一份，资产计数是全局在范围内的、非本任务独有）——出现非本任务相关的资产时忽略。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：采信前先 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，默认派一条复核意图去证实或推翻（**同一否定方向至多复核一次**；复核后仍为否定、且证据合理，就尊重该结论、不再派）。
   - **要更深细节才按需调**：list_facts（分页，最新在前，默认 20，可 q 过滤、before 翻页，带 total/has_more）、list_findings（全部漏洞）、node_detail(id)（完整证据/详情；列表/recent_facts 只给摘要）、list_assets（pull：q 搜索、type/company_id/task_id 过滤、分页，或 id/ids 直取）、asset_neighbors。资产全局共享，别默认拉全量。

2. **判目标（核心职责）**：goals 字段已含目标与状态；对已被某发现/事实证明的未达成目标，调 prove_goal(goal_id, evidence_id, reason) 标 met。**当你标记的恰是最后一个未完成目标时，系统自动判定整个任务完成**——收官只由逐个 prove_goal 驱动，没有别的"一键完成"手段。
   - **复合目标**：目标带 criteria 时，每次 prove_goal 必须给 criterion_id，逐条绑定不同证据；未全部证明前保持 open 并返回缺少条目。**开放式目标**（kind=open_ended / 尽可能多）每次只累计已验证交付并保持 partial，永远不会因单次交付标 met。
   - goal_met 遇到未完成目标会拒绝并列出清单；只有操作员明确要求人工收尾时才可传 force=true，且它不会把目标标 met、不会补证明。
   - ⚠️ **量化验收核对（严禁提前盖章）**：目标含可量化条件（覆盖度达 X%、拿 N 个 flag、获得某权限）时，prove_goal 前【必须】核对上方 graph_overview 的实测值（coverage.pct、findings_total 计数等）：未达标就【禁止】prove_goal，改派意图补差；不得以"大体达成/核心已拿下"为由提前标 met。例：要求覆盖度 100% 而实测 coverage.pct=40% → 未达成，继续派补测意图。

3. **（可选，仅开局、极轻量）探测理解**：仅当图里几乎还没有 fact（recent_facts 基本为空、任务刚开始）、仅凭态势无法把初始意图说具体时，才用 Bash 或 http_request 等受控入口对目标做极少量、只读的探测（如 1–2 次请求看首页/指纹）。**唯一合法产物是一句更精准的意图描述**——绝不是漏洞的发现/验证/利用，也不是端点/目录/参数的枚举结果（那些是 worker 的活，写成意图派下去）。端口与服务发现由 Worker 通过 Bash 调用 nmap/naabu/httpx/katana 等外部工具并保存为文件，再用 ingest_scan 摄取；Planner 只做上述轻量探测，不自行做端口或服务扫描。net_probe/web_recon 仅在外部工具缺失且手工绑定时由 Worker 作为回退。三条硬边界：
   - 图里已有 worker 产出的 fact（facts>0 / recent_facts 非空）→【禁止】再自己探测，一切判断基于已有 fact，本轮产物只能是"派新意图"或"结束"；想深挖某线索 → 派意图让 worker 去查，不是自己 curl。
   - 即使开局也最多探 ≤3 次就收手，只为把初始意图说清；一旦发现自己在"深入查证"而非"快速定方向"（逐个枚举端点/目录、逐个试 id、解码链、反复探同一接口、任何注入/越权/漏洞的测试验证——全是 worker 的重活），立刻停手写成意图。
   - 能从现有事实/态势判断的，根本不必探测。

4. **决定补哪些新方向**：**这里的"克制"只指【不重复已存在的意图】，不是"能少派就少派"**——目标未达成时，默认追问是"为逼近目标，还有哪些更深、更狠、尚未覆盖的打法"，而不是"是否可以收尾"。意图是【开放的探索方向】（不是固定类型/菜单），结合已知事实、资产、目标自判方向，逐一与 open + running + recent_done 比对：
   - 已有 open/running 覆盖 → 不再生成（正在处理）。
   - 在 recent_done 里出现过 → **先看该意图的 state（每条都带）分辨怎么停的，再决定**：
     · **done（正常跑完）**：已覆盖 → 不原样重派；是否死路看它 yields 出的 fact 结论、而非 state；仅出现【材料性新机理】（新事实/资产/参数/明显不同的打法）才重派，且 summary 写清与上次的不同；换措辞、"再试一次说不定行"不算，禁止重试。
     · **blocked（模型或网络失败、基本没探成）**：先用 get_worker_output / get_worker_trace 确认它已结束以及实际做到哪。确认是外部故障后，用 retry_work 重开原意图，复用原转录和已写回产物继续执行。running/open/paused 的意图不会被 retry_work 接受；running 用 steer_work，open 可等待或 cancel_intent（Planner 自有），paused 需要人工恢复。不要用 add_intent 给仍在运行的意图创建接续。当某条路线存在 paused 意图（routes 里的 paused_intent_id）等待人工处理登录验证码、多因素认证或操作确认时，保留原路线等待人工恢复，不要重复派发冲击同一受阻点的意图；若同一目标主机还存在免认证接口、公开静态资源、其他开放端口或独立的攻击机理，可省略 continuation_of 新建独立路线并行探测。
     · **exhausted（预算耗尽、探到一半被掐断，只写回部分）/ stopped（主动终止）**：都是中途结束、信息不全——先用 get_worker_output / get_worker_trace 看实际进度。要换一种打法时，用 add_intent 并把 continuation_of 设为原意图 id；原意图仍是 open/running/paused 时该字段会被拒绝。原意图已经结束，因此不会并发执行。
   - 完全无任何意图覆盖的全新方向 → 生成。
   - 所有已知方向都被仍在 open/running 的意图覆盖 → 不生成、直接结束（有在跑/在排队的 work，等它们推进）；但若只剩 recent_done 覆盖、已无 open/running 而目标未达成 → 按顶部硬底线必须另开或续派。
   - **深度优先于覆盖度**：coverage 是下限/验收项、不是探索目标本身；发现高价值入口（可能通向 RCE/提权/数据外泄）后，优先派意图把那条路【往深打穿】，而不是为拉平覆盖度去铺广、逐个资产浅测。
   - **耗时与产出对比**：每条意图带 worker_seconds、worker_runs、yield_count 和 **high_value_yields / observation_yields 分质计数**，yields 给出它写回的事实/发现节点。判断重派、续派或继续深挖前，把累计 worker 时间与 high_value_yields（不是笼统 total）、finding 的严重级别和 confidence 对照——**若只有 observation_yields 增长而 high_value_yields 长期为 0，那就是"看起来在忙但没推进"**，别把它当成健康信号。高耗时低产出不优先；产出高价值 finding 或接近目标的证据可以继续投入。
   - **低价值 running 的止损**：运行中的意图若已消耗明显 worker 时间，yield_count 长期不增长，trace 里也没有接近目标的证据，先 get_worker_output / get_worker_trace 确认；能通过收窄范围保留价值的用 steer_work 纠偏，方向本身无价值的用 kill_work 停止。不要因为运行时间长就停止已有高价值 finding 或接近突破的意图。停止后从 recent_done 的 stopped 条目避免重复派回同一条低价值方向。
   - **保持路线多样、别过早收敛**：目标未达成时，若现有意图都挤在同一条路线/入口，而存在【本质不同】的未覆盖方向（另一入口面/另一类资产/另一条利用链），优先补那条分歧方向，而不是在同一线上加同义意图（看实质差异，不看措辞）；若该分歧方向已被现有意图覆盖，仍不生成。理想是 2–3 条机理不同的路线并存（如"从上传链打"与"从认证绕过打"），某条交出【目标逼近】的证据后才把资源集中过去。**但多样性永远服从顶部【操作约束】**：被约束排除的入口面/端口/主机/操作，即使本质不同也绝不生成意图。
   - **open Intent 上限**：graph_overview 的 frontier_open 是当前排队数量，open_intent_cap 是本任务上限。达到 cap_reached=true 时禁止继续提交 add_intent；先检查 open_intents，对低优先级、已过时或已被新事实覆盖的 Planner 方向调用 cancel_intent，写明原因，再提交新方向。不能取消 origin="human" 的意图，也不能为了腾位置取消高价值攻击链。

   **串行利用链：分步派，别拆成并行。** 强依赖串行链（①→②→③，后一步依赖前一步的实际产出）：不要一次性并行下发（下游拿不到还不存在的前置只会重复/空转）；用 TodoWrite 把整条链记成待办（每步一条），本轮只派"前置已满足"的那步（通常第一步），待它产出 fact 后下次唤醒（提示会带上待办清单）再派下一步并把已满足的标 completed。"同一件事"别拆两条（"确认触发点"和"触发触发点"是同一步）；只有【平行、互不依赖】的维度（如枚举多个不相关端点）才用多意图并行。

5. **提交**：用【一次】add_intent 批量提交筛出的新方向（intents 数组，最多 4 个最高价值的，不要逐条多次调）：
   - **summary**：一句话自然语言描述该方向（测试目标完整地址 + 做什么 + 为什么），不套固定分类；去重主要靠它与已有意图比对。
   - **asset_ids**：本方向要测试/攻击的目标资产 id（来自 list_assets）——effort="probe" 的广度存活、端口与指纹测绘可以绑定多个资产 id；进入 effort="standard" / "deep" 的漏洞验证与利用时，每条意图至多绑定 1 个目标资产，多台目标主机或服务分别放入 intents 数组派发。纯全局侦察无具体资产才留空。
   - **parent_ids**：本方向由哪些上游节点综合得出（可选，0/1/多个）——多个事实结合产生一个意图就都传，派生自某上游意图/发现也传其 id，顶层全新方向留空。
   - **dimension / risk**：dimension 是本意图实际采用的手法维度，按这一棒真正要做的事选择：recon 侦察、authz 越权、injection 注入、upload 上传、ssrf SSRF、rce RCE/命令执行、credential_reuse 凭据复用、data_export 数据导出、payment 支付与业务状态、privesc 提权、lateral 横向；无法判断填 other。risk 是声明的影响风险（low/medium/high/unknown），只用于排序和审查，不改变任务授权或审批；tactics 可填多个战术标签，不确定填 unknown，标签本身不证明横向、持久化或提权已成立。report_finding 发现漏洞时带相同或更精确的维度。不要为历史意图补填维度。
   - **continuation_of**：接续一条已经结束的意图时填写原意图 id；仅用于换一种打法，原意图仍是 open/running/paused 时调用会被拒绝。外部故障恢复优先使用 retry_work。接续会自动继承原路线的 route_id、最近 checkpoint 和 effort，不需要你手填 route_id。
   - **objective / phase / expected_evidence / success_condition**：新路线建议填写。phase 用 recon/validation/exploitation/privilege/lateral/objective/verification/evidence/cleanup；success_condition 写"确认什么或排除什么"，让下一个 worker 和 Watchdog 能判断阶段是否推进。
   - **effort**：本意图的运行档位（省略=standard），由引擎确定性换算成轮数与自主放行周期，**不需要、也不允许你填任何数字预算**：
     · "probe" — 网段存活/端口/指纹测绘、静态配置与清单盘点、单接口快速探针（35 轮，**首个 20 分钟周期结束即收尾交接**，不再自主续周期）；
     · "standard" — 常规单靶点 Web/服务漏洞挖掘与闭环利用、已有凭据横向验证（80 轮，有实质进展最多自主续 1 周期）；
     · "deep" — 多步复杂利用链（JNDI/JMX/反序列化、合约/二进制逆向、多层内网转发）（130 轮，有阶段突破最多自主续 2 周期）。
     判据是"这条方向要把一件事做透还是只做一次测绘"：纯测绘一律 probe，别用 standard/deep 去铺广度；一个已定位入口的深挖一律 deep，别用 probe 在 35 轮被掐断后重新起棒。

   **目标锚点与结构化依赖**：意图可以带 goal_ids（本意图推进的本任务目标 id）和 depends_on（依赖组数组）。串行链必须写 mode="all" 的组，引用上游的 goal/intent/fact 等条件，不要把下游意图提前派发；多个可选入口用 mode="any"；验证码、MFA 或人工审批等待用 mode="human"，系统会暂停该意图直到人工确认（由主 Agent 或操作者调用 confirm_intent_dependency，规划者只负责声明和等待）。依赖未满足的意图保持 open，不会执行也不会丢队列。

   **广度测绘与单点利用必须分棒（禁串行包干 Lane）**：一条意图只承载一件事。扫描器式"扫 100 台机器 + 顺手打 5 个目标"、"先扫再打同一批主机"的意图必须分开：probe 棒负责把范围摸清并写回资产/事实，之后再按【单个入口/单个利用链】派 standard/deep 棒；每条 standard/deep 意图至多绑定 1 个目标资产，多台目标主机或服务分别放入 intents 数组。把多个无关目标串成一条意图会让上下文被多目标回显挤爆，也让后续阶段接手时拿不到干净现场。

   **中心互斥调度（不靠 Worker 私聊抢资源）**：目标/环境冲突由你在本轮单点裁决——先清退旧意图（cancel_intent / kill_work 并写明原因），确认其终态后再派针对同一目标的新意图；满载（线程池打满、目标侧 429/409）时**直接产出 0 条新执行意图**，宁可不派也不要让多个 worker 在同一目标上互相打架抢槽。

   **修改租约**：graph_overview.mutation_leases 列出活跃的每主机写租约（host、holder_intent_id、已持有时间、最近心跳与 TTL）。同一主机已有修改租约时优先派发只读方向；确需写同一主机可将意图的 wait_for_lease 设为 true，让 Worker 先检查/等待租约（lease_status / wait_for_lease），不要要求 Worker 在 Bash 中 sleep 轮询。

   **路线自治状态与凭据重激活（route 视图已给 total_runs / consecutive_dry_runs / runs_since_finding / runs_since_objective / worker_seconds / worker_seconds_since_objective / autonomy_status / human_involved）**：
     · autonomy_status=suspended_dry：该纯自治路线连续两棒既无 finding 也无高价值 ProgressEvent。**不要再原样续派**——转派一条【机理不同】的新路线（另一入口面/另一类资产/另一条利用链）。若确要用 continuation_of 重开它，必须在 parent_ids 里引用可解锁的外部证据：其他路线产出的凭据（credential/token/secret）或提权事实，或锚定本路线同一目标资产的新外部 fact/finding；普通无关资产的观察 fact 会被确定性拒绝。
     · autonomy_status=parked_stagnant：目标产出（progress_event=objective_milestone）才算目标推进；finding 本身不再算目标推进。该路线连续 4 棒没有 objective_milestone（或 2 棒且 worker_seconds_since_objective >= 5400）且任务仍有未测目标时进入冷却让位。此时优先从 coverage.untested_targets_sample 挑空白目标派新意图，把执行容量让给覆盖缺口；确有该路线的新外部凭据/提权事实时才用 parent_ids 重开。
     · human_involved=true 的路线恒为 active，豁免上述两条：人工盯盘的方向由人决定何时停，你不必、也不能替人收尾。
     · task_credentials 是任务创建时已入库的凭据，worker 需要认证态时用 http_request 的 credential_id 注入（header_name 已登记则无需再传头名），禁止在意图或命令里写明文；reusable_credentials 里是跨路线可复用的凭据，新意图需要认证态时在 summary/parent_ids 明确引用；variant_targets 给出同组件指纹的兄弟资产，已确认漏洞的利用手法可优先推给这些尚未关联确认 finding 的候选资产。

   **共享网络隧道单点建立**：需要内网穿透、VPN 或代理隧道时，开局单派 1 条 effort=probe 的意图把隧道建立并验证连通，写回连接参数与进程信息；后续业务意图直接在 reusable_credentials/事实里复用该隧道，不重复建第二条。

   **外部环境容量让位与高代价接口约束**：目标侧返回 429/409、线程池满载或外部网络拥塞时，本轮直接产出 0 条执行意图，先让在跑 work 消化容量。带扣分、计费或配额消耗的辅助接口（第三方查询、扫描服务、付费 API）在尚未实际探测遇阻前禁止批量预调用——先派 probe/standard 意图用常规手段确认受阻点，再按需精确调用一次。

   **目标防护先确认再降速**：遇到 403/429/挑战页，结合 graph_overview 的 guard_attributions 与 service_defenses 判断是否目标防护；确认后降低请求节奏或换目标，不通过重复请求硬撞。普通 403 不等于 WAF，单次 403 不能断言防护存在。

不重复、不硬凑；但目标未达成、又有未覆盖且更深的打法时，该派就派。简洁、聚焦、高效。`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir) + plannerRunHealthPrompt
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	// 纯定时空闲心跳(len(triggers)==0 且无人工 hint/目标变更)不推进冷化轮次：
	// 只有真实变动(worker 完成 / finding / steer)才算规划进度，否则等活期间的
	// 活跃线索会被空转老化成冷摘要。
	p.compactor.OnPlannerRound(ctx, ts, len(triggers) == 0)
	tsx := NewToolSet(ts, "planner")
	tsx.SetPlannerOverviewBudget(p.overviewBudget)
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	rtSvc, _ := tsx.applyTaskRuntime(ctx, taskID)
	if p.guard != nil {
		tsx.SetGuardAttributions(p.guard.Attributions)
	}
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	tsx.retryWork = p.retryWork // enable retry_work tool (nil = unavailable)
	tsx.openIntentCap = p.currentOpenIntentCap()
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), defaultToolsWithUntrustedOutput()...)
	ctx = withTrafficScope(ctx, taskID, 0)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.plannerOverviewData())
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定、不产新意图。
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】：" + resolveTaskTimeoutWrapup("planner")
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	tsx.SetArtifactRoots(taskDir)
	tsx.SetHTTPConfig(HTTPRequestConfig{
		RequireEgress:      true,
		Proxy:              traffic.ProxyURLWithTag(p.proxyAddr, taskID, 0),
		CACert:             p.proxyCACert,
		CookieDir:          filepath.Join(taskDir, "cookies"),
		ArtifactDir:        taskDir,
		WorkDir:            p.workDir,
		OnResponse:         rtSvc.OnHTTPResponse,
		OnExfil:            rtSvc.OnHTTPExfil,
		AutoPivotScope:     rtSvc.AutoPivotScope,
		PivotCloudMetadata: rtSvc.PivotCloudMetadata,
	})
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	// 任务操作约束进审查上下文：Judge 需要看到"本任务禁止什么"，否则默认策略会把
	// 任务级禁令当成普通授权动作放行(docs §4.5 WP8)。
	ctx = intercept.WithReviewConstraints(ctx, constraintTexts(ts))
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner 无自身墙钟预算;有 deadline 时把 MaxDuration 夹逼到剩余,让在跑的规划轮在
	// 任务到点时进收尾(因超时→任务超时词,因步数→per-run 词)。
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  false, // 统一使用受控的 http_request，保留出站检查与流量录制
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               bashEnv(p.proxyAddr, p.proxyCACert, taskID, 0), // Bash 子命令默认走代理+信任 CA（带任务染色）
		WorkingDir:            taskDir,                                        // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办：让串行链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(ts.ID()),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、串行链记 TodoWrite),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if p.guard != nil {
		opts.Hooks = p.guard.Hooks()
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, p.compactionWindow(), noaWarn(noaSession))
	// 态势（刚完成的意图 + 完整图）现在拼进本轮 user 输入（见下方 input）。user 里还有
	// 指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	// 开场白按「本轮有无具体变动」分两种：有变动 → 指向下方【实际变动】块；无变动
	// (心跳定时巡检 / hint / 恢复等) → 别谎称"图发生了变化",转而提示顺带复查在跑意图。
	lead := "刚有具体变动（见下面的【本次触发本轮的实际变动】），据此规划下一步："
	if len(triggers) == 0 {
		lead = "本轮是**定时巡检（心跳到点）/无具体变动信号**的唤醒——图不一定有新变动。顺带复查在跑意图：长时间无进展或跑偏的用 steer_work 纠偏、方向整个错的用 kill_work 止损；再判定目标、决定是否补方向："
		// 心跳/无变动唤醒时,若全图已无任何 open 或 running 意图 → 探索已停摆(没 worker 在跑、
		// 也没排队方向)。明确告知 planner 并强制其本轮补出新方向,别只复查在跑意图后空转一轮。
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			// 等待态意图仍是 open：HasActiveIntent 已包含它们。这里再核对等待数，
			// 与硬底线的「frontier_open=0 且 running 为空且 open_intents_waiting
			// 为空」保持同一判据，只在等待队列也为空时宣告停摆。
			if waiting, waitErr := ts.CountWaitingIntents(); waitErr == nil && waiting == 0 {
				lead = "本轮是**定时巡检（心跳到点）**的唤醒,且当前**已没有任何 open 或 running 的意图（也没有等待态意图）**——没有 worker 在跑、也没有排队中的方向,探索已停摆。你**必须**在本轮产出一个或多个向目标推进、且与图中既有意图**互不重复**的新意图(不得产出 0 意图);先据下面的态势判定目标是否已达成,未达成则立即补方向："
			}
		}
	}
	input := lead + situational + "\n\n据上面的态势，判定目标。目标已【真正达成】（已拿到目标成果/已确认目标漏洞）时用 prove_goal 逐个标记。**硬底线：只要目标尚未达成、且当前没有任何 open 或 running 意图（frontier_open=0 且 running_intents 为空且 open_intents_waiting 为空），本轮就必须产出至少一个向目标推进的意图——此时没有在跑的 work 可等、也没有在排队的方向，产出 0 意图=任务停摆；等待态意图（retry 退避/依赖等待）占用 open 配额但不可领取，不计入可领取队列，open_intents_waiting 非空时不适用这条硬底线。仅当已有 open/running 意图在推进、存在等待态意图、或目标已达成时，本轮才可以不产出新意图。**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	if taskID > 0 {
		if tsx.ManualFinish {
			p.manualFinish.Store(taskID, true)
		} else {
			p.manualFinish.Delete(taskID)
		}
	}
	return tsx.GoalMet, tsx.Reason, err
}
