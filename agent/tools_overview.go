package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)规划者的战略索引：路线单行账本、未测目标样本、可复用凭据、同指纹候选资产，以及不超过 2KB 的内网态势快照，按 12KB 确定裁剪。规划时先调它；查看单个节点完整正文用 node_detail，翻页读取全部事实用 list_facts。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.plannerOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		goal := db.ParseGoalState(g.Payload)
		entry := map[string]any{"id": g.ID, "state": g.State, "text": goal.Text}
		if goal.Kind != "" {
			entry["kind"] = goal.Kind
		}
		if goal.IsOpenEnded() {
			entry["open_ended"] = true
		}
		if len(goal.Criteria) > 0 {
			entry["criteria"] = goal.Criteria
			entry["criterion_proofs"] = goal.CriterionProofs
		}
		if goal.VerifiedDeliveries > 0 {
			entry["verified_deliveries"] = goal.VerifiedDeliveries
		}
		if goal.GoalStatus != "" {
			entry["goal_status"] = goal.GoalStatus
		}
		gsum = append(gsum, entry)
	}
	out["goals"] = gsum
	taskMode := "objective"
	for _, g := range goals {
		if db.ParseGoalState(g.Payload).Kind == db.GoalKindOpenEnded {
			taskMode = "coverage"
			break
		}
	}
	out["task_mode"] = taskMode
	if taskMode == "coverage" {
		out["coverage_mode_note"] = "覆盖报告以已知授权范围为分母，已测/未测/阻塞/未知分别计数，不宣称穷尽未知资产。"
	}
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	// Checkpoints are yielded facts too, but they are route bookkeeping. Load the
	// full id set so yield_count and the wake-up triggers only count real
	// exploration output (not just the recent 1000-fact window).
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	checkpointIDs, _ := t.ts.CheckpointFactIDs()
	// 产出分质的判定表：finding 恒为高价值；fact 只有带高价值 progress_event 才算。
	// 由本轮的 fact 窗口 + finding 窗口构建，供 compactIntents 区分
	// high_value_yields / observation_yields。
	yieldKinds := make(map[int64]string, len(factNodes))
	for _, n := range factNodes {
		yieldKinds[n.ID] = yieldClassOf(n)
	}
	findingNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	for _, n := range findingNodes {
		yieldKinds[n.ID] = "high"
	}
	t.yieldClass = func(id int64) string { return yieldKinds[id] }
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			if checkpointIDs[e.To] {
				continue
			}
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf, t.yieldClass)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	// 窗口外的 paused 意图也必须参与路线汇总：ListByKind 只回最新 300 条，
	// 长任务里更早挂起的路线会掉出窗口，路线就会漏掉 paused_intent_id 与活跃计数。
	pausedIntents, _ := t.ts.ListPausedIntents()
	routeIntents := all
	if len(pausedIntents) > 0 {
		seenIntent := make(map[int64]bool, len(all))
		for _, n := range all {
			seenIntent[n.ID] = true
		}
		routeIntents = make([]*db.Node, 0, len(all)+len(pausedIntents))
		routeIntents = append(routeIntents, all...)
		for _, n := range pausedIntents {
			if !seenIntent[n.ID] {
				routeIntents = append(routeIntents, n)
			}
		}
	}
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted", "stopped":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf, t.yieldClass)
	// done_intents_total：已结束意图（done/blocked/exhausted/stopped）总数，与
	// recent_done_intents 平行命名——后者只是它的最新窗口截断视图。stopped 包含
	// Planner 取消和人工终止，后续轮次必须能看到并据此去重。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	frontierOpen := len(fr)
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		frontierOpen = fo
	}
	out["frontier_open"] = frontierOpen
	// open_intents_waiting / waiting_intents：处于 retry 退避或依赖等待的 open
	// 意图。它们占用 open 配额但被 Frontier 的时间闸门挡在可领取视图外；规划者
	// 判定「是否停摆」时必须看到它们，查询失败要标成失败而不是 0。
	if waiting, err := t.ts.CountWaitingIntents(); err == nil {
		out["open_intents_waiting"] = waiting
	} else {
		out["open_intents_waiting"] = ledgerQueryFailure("count_waiting_intents", err)
	}
	if waiting, err := t.ts.ListWaitingIntents(30); err == nil {
		out["waiting_intents"] = compactIntents(waiting, parentsOf, yieldsOf, t.yieldClass)
	} else {
		out["waiting_intents"] = ledgerQueryFailure("list_waiting_intents", err)
	}
	// G5 observer: WAF / 429 hits tell the planner a target is fighting back or
	// rate-limiting, so it can slow down or switch technique instead of hammering.
	// Omitted when the task has no guard wired (tests, chat sessions).
	if t.guardAttributions != nil {
		if attrs := t.guardAttributions(); len(attrs) > 0 {
			out["guard_attributions"] = attrs
		}
	}
	// Host CLI availability is situational context only: it never changes tool
	// binding, gating or authorization. Omitted when no callback is wired.
	if t.hostToolHealth != nil {
		if summary := t.hostToolHealth(); len(summary) > 0 {
			out["host_tools"] = summary
		}
	}
	// Task-level protection profiles: a detected WAF or repeated block tells the
	// planner to slow down or switch targets without expanding authorization.
	if list := t.serviceDefenseSummaries(10); len(list) > 0 {
		out["service_defenses"] = list
	}
	if health := t.businessHealthOverview(10); health != nil {
		out["business_health"] = health
	}
	if t.openIntentCap > 0 {
		remaining := t.openIntentCap - frontierOpen
		if remaining < 0 {
			remaining = 0
		}
		out["open_intent_cap"] = t.openIntentCap
		out["open_intent_remaining"] = remaining
		out["cap_reached"] = frontierOpen >= t.openIntentCap
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	// Checkpoints are route bookkeeping and origin facts are the task root, not
	// exploration facts: keep both out of the planner's fact count and window
	// (the Route block shows checkpoints; origin is implicit).
	infoFacts := make([]*db.Node, 0, len(factNodes))
	for _, n := range factNodes {
		if n.FactType() == db.FactTypeCheckpoint || n.State == db.StateOrigin {
			continue
		}
		infoFacts = append(infoFacts, n)
	}
	findingsTotal := len(vulnNodes)
	if exact, err := t.ts.CountByKind(db.KindFinding); err == nil {
		findingsTotal = exact
	}
	// facts 是精确总数（排除 checkpoint 与 origin 这类路线簿记），facts_in_window
	// 只是最新 1000 条窗口里的探索事实数；两者并列时必须声明窗口口径。
	factsTotal := len(infoFacts)
	if exact, err := t.ts.CountByKind(db.KindFact); err == nil {
		factsTotal = exact - len(checkpointIDs)
		if originID, originErr := t.ts.OriginFactID(); originErr == nil && originID > 0 {
			factsTotal--
		}
		if factsTotal < len(infoFacts) {
			// The task root is normally the only origin fact. If the count went
			// below the observed window, keep the window as the lower bound
			// instead of reporting an impossible negative/undercount.
			factsTotal = len(infoFacts)
		}
	}
	out["findings_total"] = findingsTotal // 确认漏洞总数（目标判定看它）；明细见 finding_list（最新一窗）
	out["facts"] = factsTotal             // 探索事实/结论数（精确 COUNT；不含 checkpoint/origin）
	out["facts_in_window"] = len(infoFacts)
	out["facts_truncated"] = factsTotal > len(infoFacts)
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, triage_state, from_intent?}：from_intent 是产生本漏洞的意图，
	// triage_state 是当前核验状态（过期确认降级为 verifying）。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"], "triage_state": effectiveFindingTriageState(n, fp)}
		if state, reason, _ := db.ReviewState(n); state == db.ObservationReviewNeedsReview {
			m["review_state"] = state
			if reason != "" {
				m["review_reason"] = reason
			}
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，infoFacts 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range infoFacts {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts

	// milestones：高价值阶段突破的常驻摘要。它不受 recent_facts 的 10 条窗口与
	// 冷区折叠影响，确保已经突破的目标始终可见，规划者不会重复派单。
	const milestonesCap = 12
	milestones := make([]map[string]any, 0, milestonesCap)
	for _, n := range infoFacts {
		if len(milestones) >= milestonesCap {
			break
		}
		p := db.ParseFactPayload(n.Payload)
		if !db.IsHighValueProgressEvent(p.ProgressEvent) {
			continue
		}
		m := map[string]any{
			"id":             n.ID,
			"progress_event": p.ProgressEvent,
			"summary":        truncRunesValue(p.Summary, 140),
		}
		if p.RouteID > 0 {
			m["route_id"] = p.RouteID
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		milestones = append(milestones, m)
	}
	out["milestones"] = milestones

	// Route Graph 摘要：当前路线的阶段、目标、预算、最近 checkpoint。这里只放
	// 引用和摘要，完整证据用 node_detail / expand_digest 取。
	type routeAgg struct {
		id         int64
		phase      string
		objective  string
		kind       string
		budget     db.RouteBudget
		used       db.RouteBudgetUsed
		intents    int
		active     int
		assets     []int64
		effort     string
		checkpoint *db.Node
		// pausedIntentID 是该路线里等待人工介入的意图；pausedReason 取自它写下的
		// need_human 事实摘要，规划者据此避开同一受阻点。
		pausedIntentID int64
		pausedReason   string
		// wait 是路线级显式等待状态：人工审批、重试退避、预算边界与可领取状态
		// 分开表达，避免把“暂时没输出”误读成方向失效。
		wait routeWait
	}
	routeMap := map[int64]*routeAgg{}
	routeNow := time.Now()
	for _, n := range routeIntents {
		r := db.ParseIntentRoute(n)
		if r.RouteID <= 0 {
			continue
		}
		agg := routeMap[r.RouteID]
		if agg == nil {
			agg = &routeAgg{
				id: r.RouteID, kind: r.RouteKind, budget: r.Budget,
				wait: routeWait{State: RouteWaitNotAssessed, Priority: routeWaitPriorityUnknown},
			}
			routeMap[r.RouteID] = agg
		}
		agg.intents++
		if n.State == "open" || n.State == "running" || n.State == "paused" {
			agg.active++
		}
		agg.wait = betterWait(agg.wait, intentRouteWait(n, routeNow))
		if n.State == "paused" && agg.pausedIntentID == 0 {
			agg.pausedIntentID = n.ID
			agg.pausedReason = intentPausedReason(n.Payload)
		}
		if agg.phase == "" {
			agg.phase = r.PathPhase
		}
		if agg.objective == "" {
			agg.objective = r.Objective
		}
		if agg.effort == "" && r.Effort != "" {
			agg.effort = db.NormalizeEffort(r.Effort)
		}
		if agg.budget.Empty() && !r.Budget.Empty() {
			agg.budget = r.Budget
		}
		if agg.used == (db.RouteBudgetUsed{}) && r.BudgetUsed != (db.RouteBudgetUsed{}) {
			agg.used = r.BudgetUsed
		}
		var ip struct {
			AssetIDs []int64 `json:"asset_ids"`
		}
		if json.Unmarshal(n.Payload, &ip) == nil {
			agg.assets = appendUniqueInt64(agg.assets, ip.AssetIDs...)
		}
	}
	const checkpointListCap = 10
	checkpoints := make([]map[string]any, 0, checkpointListCap)
	candidates := make([]map[string]any, 0, 10)
	infoCounts := map[string]int{}
	for _, n := range factNodes {
		ft := n.FactType()
		if ft != db.FactTypeCheckpoint && n.State != db.StateOrigin {
			infoCounts[ft]++
		}
		switch ft {
		case db.FactTypeCheckpoint:
			p := db.ParseFactPayload(n.Payload)
			if agg := routeMap[p.RouteID]; agg != nil && agg.checkpoint == nil {
				agg.checkpoint = n
				if p.BudgetUsed != (db.RouteBudgetUsed{}) {
					agg.used = p.BudgetUsed
				}
			}
			if len(checkpoints) < checkpointListCap {
				checkpoints = append(checkpoints, compactCheckpoint(n, p))
			}
		case db.FactTypeFindingCandidate:
			if len(candidates) < 10 {
				p := db.ParseFactPayload(n.Payload)
				candidates = append(candidates, compactCandidate(n, p))
			}
		}
		if ft == db.FactTypeCheckpoint {
			continue
		}
		// need_human 事实记录了人工介入的具体卡点，挂回所属路线，让规划者看到
		// 路线为何暂停以及需要人做什么。
		if p := db.ParseFactPayload(n.Payload); p.NeedHuman && p.RouteID > 0 {
			if agg := routeMap[p.RouteID]; agg != nil && agg.pausedReason == "" {
				agg.pausedReason = fmt.Sprintf("%v", truncRunesValue(p.Summary, 140))
			}
		}
	}
	// need_human 事实同样受 1000 条事实窗口限制；长任务里卡点原因可能已经滚出
	// 窗口，直接查全量 need_human 事实兜底（按 id DESC，首条即最新原因）。
	if needHumanFacts, err := t.ts.ListNeedHumanFacts(); err == nil {
		for _, n := range needHumanFacts {
			p := db.ParseFactPayload(n.Payload)
			if !p.NeedHuman || p.RouteID <= 0 {
				continue
			}
			if agg := routeMap[p.RouteID]; agg != nil && agg.pausedReason == "" {
				agg.pausedReason = fmt.Sprintf("%v", truncRunesValue(p.Summary, 140))
			}
		}
	}
	// 路线自治健康度：连续跑干次数 / 总棒数 / 是否有人工介入。规划者据此决定续派还是换线
	// （而非靠 yield_count 的笼统数字）。budget/budget_used 仍保留为历史统计，不再参与任何
	// 阻断；effort 才是运行档位。
	routeIDs := make([]int64, 0, len(routeMap))
	for id := range routeMap {
		routeIDs = append(routeIDs, id)
	}
	health, _ := t.ts.RouteHealthByID(routeIDs)
	autoContinuation, _ := t.ts.AutoContinuationCounts(routeIDs)
	routes := make([]map[string]any, 0, len(routeMap))
	for _, agg := range routeMap {
		m := map[string]any{
			"route_id": agg.id, "route_kind": agg.kind, "phase": agg.phase,
			"objective": agg.objective, "intents": agg.intents, "active_intents": agg.active,
			"asset_ids": agg.assets,
		}
		h, hasHealth := health[agg.id]
		if hasHealth {
			m["total_runs"] = h.TotalRuns
			m["consecutive_dry_runs"] = h.ConsecutiveDryRuns
			m["runs_since_finding"] = h.RunsSinceLastFinding
			m["runs_since_objective"] = h.RunsSinceObjective
			m["worker_seconds"] = h.WorkerSeconds
			m["worker_seconds_since_objective"] = h.WorkerSecondsSinceObjective
			m["autonomy_status"] = h.AutonomyStatus
			m["human_involved"] = h.HumanInvolved
		}
		if !agg.budget.Empty() {
			m["budget"] = agg.budget // 历史统计，不参与阻断
		}
		if agg.used != (db.RouteBudgetUsed{}) {
			m["budget_used"] = agg.used
		}
		if remaining := routeBudgetRemaining(agg.budget, agg.used); remaining != nil {
			m["budget_remaining"] = remaining
		}
		if dimension, used, limit := routeBudgetExhausted(agg.budget, agg.used); dimension != "" {
			m["budget_exhausted"] = map[string]any{
				"dimension": dimension, "used": used, "limit": limit,
			}
			agg.wait = betterWait(agg.wait, routeWait{
				State: RouteWaitBudget, Reason: "路线预算已用尽，继续执行需要人工调整预算", Priority: routeWaitPriorityBudget,
			})
		}
		if agg.wait.State != "" && agg.wait.State != RouteWaitNotAssessed {
			m["wait_state"] = agg.wait.State
			if agg.wait.Reason != "" {
				m["wait_reason"] = agg.wait.Reason
			}
			if agg.wait.Until != nil {
				m["wait_until"] = agg.wait.Until.Format(time.RFC3339)
			}
		}
		var cpPayload db.FactPayload
		hasCheckpoint := agg.checkpoint != nil
		if hasCheckpoint {
			cpPayload = db.ParseFactPayload(agg.checkpoint.Payload)
			m["checkpoint"] = compactCheckpoint(agg.checkpoint, cpPayload)
		}
		autoCount := autoContinuation[agg.id]
		unproductiveRuns := h.ConsecutiveDryRuns
		if hasCheckpoint {
			unproductiveRuns = cpPayload.ConsecutiveUnproductiveRuns
		}
		if hasCheckpoint || autoCount > 0 || unproductiveRuns > 0 {
			runHealth := map[string]any{
				"unproductive_runs":       unproductiveRuns,
				"last_productive_at":      cpPayload.LastProductiveAt,
				"channel_failure":         cpPayload.LastChannelFailure,
				"auto_continuation_count": autoCount,
				"handoff_note":            cpPayload.HandoffNote,
			}
			if cpPayload.ChannelFailureCount > 0 {
				runHealth["channel_failure_count"] = cpPayload.ChannelFailureCount
			}
			m["run_health"] = runHealth
		}
		if agg.effort != "" {
			m["effort"] = agg.effort
		}
		// 只有确实存在挂起意图时才附带这两个字段，无挂起路线不多占字节。
		if agg.pausedIntentID > 0 {
			m["paused_intent_id"] = agg.pausedIntentID
			if agg.pausedReason != "" {
				m["paused_reason"] = agg.pausedReason
			}
		}
		routes = append(routes, m)
	}
	sort.Slice(routes, func(i, j int) bool {
		ai, _ := routes[i]["active_intents"].(int)
		aj, _ := routes[j]["active_intents"].(int)
		if ai != aj {
			return ai > aj
		}
		return routes[i]["route_id"].(int64) > routes[j]["route_id"].(int64)
	})
	if len(routes) > 20 {
		routes = routes[:20]
	}
	out["routes"] = routes
	out["checkpoints"] = checkpoints
	out["finding_candidates"] = candidates
	out["information_counts"] = infoCounts

	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf, t.yieldClass)
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产。"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "范围未锚定"
					} else {
						m["pct"] = cov.Pct
					}
				}
				if scope := compactTaskScope(t.as, t.taskID); len(scope) > 0 {
					m["scope"] = scope
					m["scope_count"] = len(scope)
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	// 授权范围不是可裁剪细节：graph_overview 与 planner 投影都把 scope 放到顶层，
	// coverage 只保留度量，避免同一份范围在两条路径里重复计费。
	if cov, ok := out["coverage"].(map[string]any); ok {
		if scope, ok := cov["scope"]; ok {
			out["scope"] = scope
			delete(cov, "scope")
		}
	}
	// WP7 只读覆盖矩阵：按资产适用范围与现有意图/漏洞统计维度状态，不改变
	// coverage 块，也不产生派单或执行权限。
	if t.ts != nil && t.taskID > 0 {
		out["dimension_coverage"] = t.dimensionCoverage()
	}
	// WP1 账本：显式覆盖缺口与能力状态。与上面的粗略 coverage/dimension_coverage
	// 并行存在，不改变它们的语义。台账未接线时保持缺省，不影响无任务 ToolSet。
	if t.ledgers != nil && t.taskID > 0 {
		if summary, err := t.ledgers.SummarizeCoverage(t.taskID); err == nil {
			out["coverage_ledger"] = compactCoverageLedger(summary)
		} else {
			out["coverage_ledger"] = ledgerQueryFailure("list_coverage", err)
		}
		if summary, err := t.ledgers.SummarizeCapabilities(t.taskID); err == nil {
			out["capability_ledger"] = compactCapabilityLedger(summary)
		} else {
			out["capability_ledger"] = ledgerQueryFailure("capability_path", err)
		}
	}
	// Engagement metadata stays identical for benchmark and real tasks. Only the
	// read-only flag and reason differ; no per-challenge branching exists here.
	if t.engagement.Type != "" {
		out["engagement"] = map[string]any{
			"type":               t.engagement.Type,
			"read_only":          t.engagement.ReadOnly,
			"read_only_reason":   t.engagement.ReadOnlyReason,
			"scope_configured":   t.engagement.Program.ScopeConfigured(),
			"scope_mode":         t.engagement.Program.ScopeMode,
			"program_profile":    compactEngagementProfile(t.engagement.Program),
			"enforcement_matrix": t.engagement.Program.Enforcement(),
		}
	}
	if t.channels != nil && t.taskID > 0 {
		out["channels"] = t.channelOverviewSummary()
	}
	if t.progress != nil && t.taskID > 0 {
		if endgame, err := t.endgameOverview(); err == nil {
			out["endgame"] = endgame.compact()
		}
	}
	if t.models != nil && t.taskID > 0 {
		out["application_models"] = t.compactApplicationModels()
	}
	if leases := t.activeMutationLeasesForOverview(); len(leases) > 0 {
		out["mutation_leases"] = leases
	}
	return out
}

// activeMutationLeasesForOverview exposes active (non-stale) host mutation
// leases to the planner, capped and sorted by host. Omitted when none exist.
func (t *ToolSet) activeMutationLeasesForOverview() []map[string]any {
	if t == nil || t.mutationLeases == nil || t.taskID <= 0 {
		return nil
	}
	all := t.mutationLeases.Status(t.taskID, "")
	const cap = 20
	out := make([]map[string]any, 0, min(len(all), cap))
	for _, st := range all {
		if st.Stale {
			continue
		}
		if len(out) >= cap {
			break
		}
		out = append(out, map[string]any{
			"host":                       st.Host,
			"holder_intent_id":           st.HolderIntentID,
			"acquired_at":                st.AcquiredAt,
			"age_seconds":                st.AgeSeconds,
			"last_heartbeat":             st.LastHeartbeat,
			"last_heartbeat_age_seconds": st.LastHeartbeatAgeSeconds,
			"ttl_seconds":                st.TTLSeconds,
		})
	}
	return out
}

// compactEngagementProfile keeps the planner-facing program metadata bounded.
// The full profile can contain hundreds of scope entries; the planner only needs
// the pacing fields and a representative sample.
func compactEngagementProfile(profile db.ProgramProfile) db.ProgramProfile {
	profile.Platform = truncRunesValue(profile.Platform, 120).(string)
	profile.Handle = truncRunesValue(profile.Handle, 120).(string)
	profile.Scope = compactScopeSample(profile.Scope, 20)
	profile.Excluded = compactScopeSample(profile.Excluded, 20)
	profile.SensitiveTargets = compactScopeSample(profile.SensitiveTargets, 20)
	profile.Services = compactScopeSample(profile.Services, 30)
	profile.AllowedActions = compactScopeSample(profile.AllowedActions, 20)
	profile.ApprovalRequired = compactScopeSample(profile.ApprovalRequired, 20)
	profile.EmergencyContact = truncRunesValue(profile.EmergencyContact, 200).(string)
	return profile
}

func compactScopeSample(values []string, limit int) []string {
	if limit <= 0 || len(values) == 0 {
		return []string{}
	}
	if len(values) > limit {
		values = values[:limit]
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if truncated, ok := truncRunesValue(value, 160).(string); ok {
			out = append(out, truncated)
		}
	}
	return out
}

// plannerOverviewMaxBytes is the hard size bound for the planner's strategic
// projection. The planner wakes on every graph change; an unbounded snapshot
// would crowd out its reasoning prompt.
const plannerOverviewMaxBytes = 12288

// plannerOverviewData is the planner's macro strategic index. It keeps the whole
// decision surface (goals, hints, frontier, findings, credentials, route health)
// but renders routes as compact one-line ledgers and caps every list, then trims
// deterministically to plannerOverviewMaxBytes.
func (t *ToolSet) plannerOverviewData() map[string]any {
	queryStats := t.takeQueryStats()
	base := t.graphOverviewData()
	out := map[string]any{}
	for _, key := range []string{
		"task", "goals", "task_mode", "coverage_mode_note", "hints", "frontier_open", "open_intent_cap",
		"open_intent_remaining", "cap_reached", "open_intents", "open_intents_waiting", "waiting_intents", "running_intents",
		"done_intents_total", "findings_total", "facts", "facts_in_window", "facts_truncated",
		"guard_attributions", "service_defenses", "last_blocker", "business_health",
		"coverage_ledger", "capability_ledger", "engagement", "channels", "endgame",
		"application_models", "unified", "mutation_leases", "host_tools",
	} {
		if v, ok := base[key]; ok {
			out[key] = v
		}
	}
	out["unified"] = t.unifiedEngagement(30)
	// recent_done_intents: newest 10, each summary capped so one verbose intent
	// cannot dominate the index.
	if done, ok := base["recent_done_intents"].([]map[string]any); ok {
		out["recent_done_intents"] = capOverviewIntentSummaries(done, 10, 160)
	} else {
		out["recent_done_intents"] = []map[string]any{}
	}
	if list, ok := out["running_intents"].([]map[string]any); ok {
		for _, item := range list {
			id, _ := item["id"].(int64)
			if id <= 0 {
				continue
			}
			if timing, err := t.ts.IntentTiming(id); err == nil && timing.Segmentable {
				item["timing"] = timing
			}
		}
	}
	if list, ok := base["finding_list"].([]map[string]any); ok {
		if len(list) > 10 {
			list = list[:10]
		}
		out["finding_list"] = list
	} else {
		out["finding_list"] = []map[string]any{}
	}
	if facts, ok := base["recent_facts"].([]map[string]any); ok {
		capped := make([]map[string]any, 0, 10)
		for _, f := range facts {
			if len(capped) >= 10 {
				break
			}
			m := cloneStringAnyMap(f)
			m["summary"] = truncRunesValue(m["summary"], 160)
			capped = append(capped, m)
		}
		out["recent_facts"] = capped
	} else {
		out["recent_facts"] = []map[string]any{}
	}
	// milestones: 常驻高价值突破摘要，最多 12 条；缺失时给空切片，保持键稳定。
	if milestones, ok := base["milestones"].([]map[string]any); ok {
		if len(milestones) > 12 {
			milestones = milestones[:12]
		}
		out["milestones"] = milestones
	} else {
		out["milestones"] = []map[string]any{}
	}
	if candidates, ok := base["finding_candidates"].([]map[string]any); ok {
		if len(candidates) > 6 {
			candidates = candidates[:6]
		}
		out["finding_candidates"] = candidates
	} else {
		out["finding_candidates"] = []map[string]any{}
	}
	// Routes: compact ledger. Full checkpoints stay out of the top level; only
	// the newest checkpoint id and a 160-rune summary travel with the route.
	if routes, ok := base["routes"].([]map[string]any); ok {
		out["routes"] = compactPlannerRoutes(routes)
	} else {
		out["routes"] = []map[string]any{}
	}
	// Coverage keeps the untested backlog sample so the planner can steer toward
	// blank targets without a separate list_untested_assets call.
	cov := map[string]any{}
	if baseCov, ok := base["coverage"].(map[string]any); ok {
		cov = cloneStringAnyMap(baseCov)
	}
	// Authorization scope is not optional detail. graphOverviewData already
	// lifts it; keep the coverage extraction as the fallback for callers that
	// pass an older shape.
	if scope, ok := base["scope"]; ok {
		out["scope"] = scope
	}
	if scope, ok := cov["scope"]; ok {
		out["scope"] = scope
		delete(cov, "scope")
	}
	if t.ledgers != nil && t.taskID > 0 {
		if summary, err := t.ledgers.SummarizeCoverage(t.taskID); err == nil {
			counts := summary.Counts
			cov["counts"] = map[string]int{
				"tested":   counts[db.CoverageTestedNegative] + counts[db.CoverageVerified] + counts[db.CoverageRuledOut],
				"untested": counts[db.CoverageUntested],
				"blocked":  counts[db.CoverageNeedsHuman],
				"testing":  counts[db.CoverageTesting],
			}
		}
	}
	if !t.coverageDisabled && t.as != nil && t.taskID > 0 {
		if untested, total, err := t.as.ListUntestedAssetsWithSources(t.taskID, "", 15, 0); err == nil {
			cov["untested_total"] = total
			sample := make([]map[string]any, 0, len(untested))
			for _, a := range untested {
				sample = append(sample, map[string]any{"id": a.ID, "type": a.Type, "label": a.Label})
			}
			cov["untested_targets_sample"] = sample
		}
	}
	if len(cov) > 0 {
		out["coverage"] = cov
	}
	if dc, ok := base["dimension_coverage"]; ok {
		out["dimension_coverage"] = dc
	}
	if items, total, err := t.taskCredentialOverview(10); err != nil {
		overviewListQueryFailure(out, "task_credentials", "credential_list", err)
	} else {
		out["task_credentials"] = items
		setOverviewListMeta(out, "task_credentials", total, len(items), "credential_list")
	}
	out["reusable_credentials"] = t.reusableCredentialSummaries(10)
	if items, total, err := t.variantTargets(); err != nil {
		overviewListQueryFailure(out, "variant_targets", "list_assets", err)
	} else {
		out["variant_targets"] = items
		setOverviewListMeta(out, "variant_targets", total, len(items), "list_assets")
	}
	footholds := []map[string]any{}
	if items, total, err := t.footholdOverviewData(10); err != nil {
		overviewListQueryFailure(out, "footholds", "pivot_list", err)
	} else {
		footholds = items
		out["footholds"] = items
		setOverviewListMeta(out, "footholds", total, len(items), "pivot_list")
	}
	out["credential_matches"] = t.credentialMatches()
	pending := t.credentialMatrixPending(6)
	out["credential_matrix_pending"] = pending
	out["credential_matrix"] = t.compactCredentialMatrix(t.credentialMatrix(30), 30)
	targets := t.targetHealthOverview(8)
	out["target_health"] = targets
	blocker := t.lastBlockerWith(targets)
	out["last_blocker"] = blocker
	out["intranet_snapshot"] = compactIntranetSnapshot(footholds, targets, pending, blocker)
	out["stale_open_intents"] = staleOpenIntents(base["open_intents"])
	if health := t.evidenceHealthSummary(); health != nil {
		out["evidence_health"] = health
	}
	if stage := t.budgetStage(); stage != nil {
		out["budget_stage"] = stage
	}
	if digests, ok := base["cold_digests"]; ok {
		out["cold_digests"] = digests
	}
	if more, ok := base["cold_digests_more"]; ok {
		out["cold_digests_more"] = more
	}
	if related, ok := base["related_tasks"]; ok {
		out["related_tasks"] = related
	}
	if counts, ok := base["information_counts"]; ok {
		out["information_counts"] = counts
	}
	if t.ts != nil && t.taskID > 0 {
		if closures, err := t.ts.ListClosedTargets(t.taskID); err == nil {
			items := make([]map[string]any, 0, len(closures))
			for _, closure := range closures {
				if len(items) >= 20 {
					break
				}
				items = append(items, map[string]any{
					"target_key": closure.TargetKey,
					"reason":     truncRunesValue(closure.Reason, 160),
					"created_at": closure.CreatedAt.UTC().Format(time.RFC3339),
				})
			}
			out["closed_targets"] = items
			out["closed_targets_total"] = len(closures)
			out["closed_targets_truncated"] = len(closures) > len(items)
		}
	}
	budget := t.plannerOverviewLimit()
	queryStats["bytes"] = overviewJSONSize(out)
	out["query_stats"] = queryStats
	if overviewJSONSize(out) > budget {
		full := cloneStringAnyMap(out)
		trim := trimPlannerOverviewToBudget(out, budget)
		queryStats["omissions"] = len(full) - len(out)
		queryStats["bytes"] = overviewJSONSize(out)
		out["query_stats"] = queryStats
		if overviewJSONSize(out) > budget {
			return minimalPlannerOverview(full, budget)
		}
		// `,"projection":` plus room for the few names the second pass can add to
		// the marker.
		const markerOverhead = 96
		marker := plannerProjectionMarker(trim, budget)
		if overviewJSONSize(out)+overviewJSONSize(marker)+markerOverhead > budget {
			// The marker itself needs room: trim once more with its bytes reserved.
			more := trimPlannerOverviewToBudget(out, budget-overviewJSONSize(marker)-markerOverhead)
			trim.dropped = append(trim.dropped, more.dropped...)
			trim.degraded = append(trim.degraded, more.degraded...)
			marker = plannerProjectionMarker(trim, budget)
		}
		out["projection"] = marker
		if overviewJSONSize(out) > budget {
			delete(out, "projection")
			return minimalPlannerOverview(full, budget)
		}
	}
	return out
}

// minimalPlannerOverview is the defined-safe fallback when protected fields
// (a huge goal, hint or open intent) cannot fit the budget after ordinary
// trimming. It keeps goal, hint and intent identities, states the truncation
// with per-block totals, and gives the query tool that enumerates each block
// instead of silently exceeding the limit.
func minimalPlannerOverview(full map[string]any, maxBytes int) map[string]any {
	text := func(value any, limit int) string {
		s, _ := value.(string)
		r := []rune(s)
		if len(r) > limit {
			return string(r[:limit]) + "…"
		}
		return s
	}
	build := func(goalLimit, itemLimit, textLimit int) map[string]any {
		task := map[string]any{}
		if original, ok := full["task"].(map[string]any); ok {
			for _, key := range []string{"id", "status"} {
				if v, ok := original[key]; ok {
					task[key] = v
				}
			}
			task["goal"] = text(original["goal"], goalLimit)
		}
		if scope, ok := full["scope"]; ok {
			task["scope"] = scope
		} else if cov, ok := full["coverage"].(map[string]any); ok {
			if scope, ok := cov["scope"]; ok {
				task["scope"] = scope
			}
		}
		rawGoals, _ := full["goals"].([]map[string]any)
		rawHints, _ := full["hints"].([]map[string]any)
		rawOpen, _ := full["open_intents"].([]map[string]any)
		rawWaiting, _ := full["waiting_intents"].([]map[string]any)
		rawRunning, _ := full["running_intents"].([]map[string]any)
		// Every identity survives so the planner can enumerate the rest through
		// node_detail; only the text beyond itemLimit is omitted.
		identities := func(raw []map[string]any, textKey string) []map[string]any {
			out := make([]map[string]any, 0, len(raw))
			for i, item := range raw {
				entry := map[string]any{"id": item["id"], "state": item["state"]}
				if i < itemLimit {
					entry[textKey] = text(item[textKey], textLimit)
				}
				out = append(out, entry)
			}
			return out
		}
		queries := map[string]string{
			"goals": "list_goals", "hints": "node_detail",
			"open_intents": "node_detail", "running_intents": "node_detail",
			"facts": "list_facts", "findings": "list_findings",
		}
		frontierOpen, hasFrontierOpen := full["frontier_open"].(int)
		if !hasFrontierOpen {
			frontierOpen = len(rawOpen)
		}
		out := map[string]any{
			"task":            task,
			"goals":           identities(rawGoals, "text"),
			"hints":           identities(rawHints, "text"),
			"open_intents":    identities(rawOpen, "summary"),
			"running_intents": identities(rawRunning, "summary"),
			"counts": map[string]any{
				"goals_total": len(rawGoals), "hints_total": len(rawHints),
				"goals_truncated":           len(rawGoals) > itemLimit,
				"hints_truncated":           len(rawHints) > itemLimit,
				"open_intents_total":        frontierOpen,
				"open_intents_returned":     len(rawOpen),
				"open_intents_truncated":    frontierOpen > len(rawOpen),
				"open_intents_waiting":      full["open_intents_waiting"],
				"waiting_intents_returned":  len(rawWaiting),
				"running_intents_total":     len(rawRunning),
				"running_intents_truncated": len(rawRunning) > itemLimit,
				"frontier_open":             frontierOpen,
				"facts_total":               full["facts"],
				"facts_in_window":           full["facts_in_window"],
				"facts_truncated":           full["facts_truncated"],
				"findings_total":            full["findings_total"],
			},
			"queries": queries,
			"projection": map[string]any{
				"max_bytes": maxBytes,
				"mode":      "minimal",
				"truncated": true,
				"reason":    "受保护字段超过预算，已返回最小安全投影",
				"query":     "需要明细请按标识查询 node_detail/list_findings/list_facts/list_assets 等工具",
			},
		}
		if stats, ok := full["query_stats"]; ok {
			out["query_stats"] = stats
		}
		// The ledger counts decide whether unknown or untested surfaces remain;
		// they survive the fallback even when every list was dropped.
		for key, query := range map[string]string{
			"coverage_ledger":   "list_coverage",
			"capability_ledger": "capability_path",
		} {
			if block, ok := full[key].(map[string]any); ok {
				out[key] = ledgerCountsSummary(block, query)
				queries[key] = query
			}
		}
		if block, ok := full["evidence_health"].(map[string]any); ok {
			summary := ledgerCountsSummary(block, "list_findings")
			if gap, ok := block["gap"]; ok {
				summary["gap"] = gap
			}
			out["evidence_health"] = summary
			queries["evidence_health"] = "list_findings"
		}
		return out
	}
	for _, attempt := range []struct{ goal, items, text int }{
		{300, 10, 200}, {200, 5, 120}, {100, 3, 80}, {60, 0, 0},
	} {
		candidate := build(attempt.goal, attempt.items, attempt.text)
		if overviewJSONSize(candidate) <= maxBytes {
			return candidate
		}
	}
	// Every identity list above is bounded by the graph's own windows, but their
	// combined size can still exceed the budget. The final safe projection keeps
	// exactly the identifiers the planner needs to enumerate each protected
	// block, drops the free text, and states the per-block totals.
	if safe, ok := compactPlannerIdentityProjection(full, maxBytes); ok {
		return safe
	}
	return plannerOverviewBudgetError(full, maxBytes)
}

// compactPlannerIdentityProjection keeps goals, hints and open/running intents
// as compact id lists. Hints and intents have no other enumeration tool, so
// their identifiers are the recoverable state; list_goals, node_detail and the
// ledger queries carry the rest. It returns false when even this projection
// cannot fit, so the caller can report an explicit error instead of silently
// dropping protected state.
func compactPlannerIdentityProjection(full map[string]any, maxBytes int) (map[string]any, bool) {
	ids := func(key string) []int64 {
		raw, _ := full[key].([]map[string]any)
		out := make([]int64, 0, len(raw))
		for _, item := range raw {
			if id, ok := item["id"].(int64); ok && id > 0 {
				out = append(out, id)
			}
		}
		return out
	}
	task := map[string]any{}
	if original, ok := full["task"].(map[string]any); ok {
		for _, key := range []string{"id", "status"} {
			if v, ok := original[key]; ok {
				task[key] = v
			}
		}
		task["goal"] = truncRunesValue(original["goal"], 120)
	}
	if scope, ok := full["scope"]; ok {
		task["scope"] = scope
	} else if cov, ok := full["coverage"].(map[string]any); ok {
		if scope, ok := cov["scope"]; ok {
			task["scope"] = scope
		}
	}
	rawGoals, _ := full["goals"].([]map[string]any)
	rawHints, _ := full["hints"].([]map[string]any)
	rawOpen, _ := full["open_intents"].([]map[string]any)
	rawWaiting, _ := full["waiting_intents"].([]map[string]any)
	rawRunning, _ := full["running_intents"].([]map[string]any)
	frontierOpen, hasFrontierOpen := full["frontier_open"].(int)
	if !hasFrontierOpen {
		frontierOpen = len(rawOpen)
	}
	queries := map[string]string{
		"goals": "list_goals", "hints": "node_detail",
		"open_intents": "node_detail", "running_intents": "node_detail",
		"facts": "list_facts", "findings": "list_findings",
		"coverage_ledger": "list_coverage", "capability_ledger": "capability_path",
	}
	out := map[string]any{
		"task": task,
		"identities": map[string]any{
			"goals":           ids("goals"),
			"hints":           ids("hints"),
			"open_intents":    ids("open_intents"),
			"running_intents": ids("running_intents"),
		},
		"counts": map[string]any{
			"goals_total": len(rawGoals), "hints_total": len(rawHints),
			"open_intents_total": frontierOpen, "open_intents_returned": len(rawOpen),
			"open_intents_truncated": frontierOpen > len(rawOpen),
			"open_intents_waiting":   full["open_intents_waiting"], "waiting_intents_returned": len(rawWaiting),
			"running_intents_total": len(rawRunning),
			"frontier_open":         frontierOpen, "facts_total": full["facts"],
			"facts_in_window": full["facts_in_window"], "facts_truncated": full["facts_truncated"],
			"findings_total": full["findings_total"],
		},
		"queries": queries,
		"projection": map[string]any{
			"max_bytes": maxBytes,
			"mode":      "minimal",
			"truncated": true,
			"reason":    "受保护字段超过预算，已只保留目标、提示与开放/运行意图的标识；正文按标识查询",
			"query":     "list_goals/list_findings/list_facts/node_detail/list_coverage/capability_path",
		},
	}
	if stats, ok := full["query_stats"]; ok {
		out["query_stats"] = stats
	}
	for key, query := range map[string]string{
		"coverage_ledger": "list_coverage", "capability_ledger": "capability_path",
	} {
		if block, ok := full[key].(map[string]any); ok {
			out[key] = ledgerCountsSummary(block, query)
		}
	}
	if block, ok := full["evidence_health"].(map[string]any); ok {
		summary := ledgerCountsSummary(block, "list_findings")
		if gap, ok := block["gap"]; ok {
			summary["gap"] = gap
		}
		out["evidence_health"] = summary
	}
	if overviewJSONSize(out) > maxBytes {
		return nil, false
	}
	return out, true
}

// plannerOverviewBudgetError is the explicit failure document for a projection
// that cannot keep the protected identities inside the budget. It is distinct
// from an empty task: the planner must not read a missing projection as "no
// goals, hints or open work".
func plannerOverviewBudgetError(full map[string]any, maxBytes int) map[string]any {
	task := map[string]any{}
	if original, ok := full["task"].(map[string]any); ok {
		for _, key := range []string{"id", "status"} {
			if v, ok := original[key]; ok {
				task[key] = v
			}
		}
	}
	return map[string]any{
		"task": task,
		"projection": map[string]any{
			"max_bytes": maxBytes,
			"mode":      "error",
			"truncated": true,
			"error":     "规划投影无法在预算内保留目标、提示与开放/运行意图的标识",
			"reason":    "受保护字段与标识总数超过预算，已停止返回可能丢失身份的投影；请缩小单条文本或提高预算后重试",
			"query":     "list_goals/list_findings/list_facts/node_detail/list_coverage/capability_path",
		},
	}
}

func cloneStringAnyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func truncRunesValue(v any, n int) any {
	s, ok := v.(string)
	if !ok || n <= 0 {
		return v
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func capOverviewIntentSummaries(list []map[string]any, limit, summaryRunes int) []map[string]any {
	out := make([]map[string]any, 0, limit)
	for _, item := range list {
		if len(out) >= limit {
			break
		}
		m := cloneStringAnyMap(item)
		m["summary"] = truncRunesValue(m["summary"], summaryRunes)
		out = append(out, m)
	}
	return out
}

func compactPlannerRoutes(routes []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(routes))
	for _, r := range routes {
		m := map[string]any{
			"route_id":                       r["route_id"],
			"phase":                          r["phase"],
			"objective":                      r["objective"],
			"effort":                         r["effort"],
			"asset_ids":                      r["asset_ids"],
			"active_intents":                 r["active_intents"],
			"total_runs":                     r["total_runs"],
			"consecutive_dry_runs":           r["consecutive_dry_runs"],
			"runs_since_finding":             r["runs_since_finding"],
			"runs_since_objective":           r["runs_since_objective"],
			"worker_seconds":                 r["worker_seconds"],
			"worker_seconds_since_objective": r["worker_seconds_since_objective"],
			"autonomy_status":                r["autonomy_status"],
			"human_involved":                 r["human_involved"],
			"run_health":                     r["run_health"],
			"last_checkpoint_id":             int64(0),
			"last_summary":                   "",
		}
		if m["run_health"] == nil {
			delete(m, "run_health")
		}
		if cp, ok := r["checkpoint"].(map[string]any); ok {
			if id, ok := cp["id"].(int64); ok {
				m["last_checkpoint_id"] = id
			}
			m["last_summary"] = truncRunesValue(cp["summary"], 160)
		}
		if id, ok := r["paused_intent_id"].(int64); ok && id > 0 {
			m["paused_intent_id"] = id
			if reason, ok := r["paused_reason"].(string); ok && reason != "" {
				m["paused_reason"] = reason
			}
		}
		// 等待状态与预算边界是规划判断「还能等」还是「该换方向」的核心字段，
		// 不能被紧凑路由视图丢掉。按存在性复制，保持 JSON 键稳定。
		for _, key := range []string{
			"wait_state", "wait_reason", "wait_until",
			"budget_remaining", "budget_exhausted",
		} {
			if v, ok := r[key]; ok && v != nil {
				m[key] = v
			}
		}
		out = append(out, m)
	}
	return out
}

// reusableCredentialSummaries returns credential/token/secret facts visible to
// this task (own and direct-source inheritable facts), newest first.
func (t *ToolSet) reusableCredentialSummaries(limit int) []map[string]any {
	out := make([]map[string]any, 0, limit)
	if t.ts == nil || limit <= 0 {
		return out
	}
	facts, err := t.ts.ListByKindWithSources(db.KindFact, 1000)
	if err != nil {
		return out
	}
	now := time.Now()
	for _, n := range facts {
		if len(out) >= limit {
			break
		}
		if n.Inherited {
			if ok, _ := db.CanInheritFact(n, now); !ok {
				continue
			}
		}
		p := db.ParseFactPayload(n.Payload)
		sensitive := p.Sensitivity == "credential" || p.Sensitivity == "token" || p.Sensitivity == "secret"
		if !sensitive && p.ProgressEvent != "credential_obtained" {
			continue
		}
		out = append(out, map[string]any{
			"id": n.ID, "summary": truncRunesValue(p.Summary, 160), "route_id": n.RouteID(),
		})
	}
	return out
}

// variantIgnoredTech lists generic protocol servers and reverse proxies. Two
// unrelated businesses behind the same Nginx must never be treated as the same
// component; their differentiating technology or favicon has to match instead.
var variantIgnoredTech = map[string]bool{
	"http": true, "https": true, "nginx": true, "apache": true, "httpd": true,
	"iis": true, "openresty": true, "caddy": true, "tengine": true,
	"cloudflare": true, "lighttpd": true,
}

// variantGenericTitles are default pages shared by hosts that have nothing else
// in common.
var variantGenericTitles = map[string]bool{
	"404 not found": true, "403 forbidden": true, "welcome to nginx!": true,
	"index of /": true, "it works!": true, "test page for the apache http server": true,
}

// variantFingerprint returns the cross-host component fingerprint of a service
// asset, in priority order: favicon hash, distinctive technology set, distinctive
// page title. ServiceName is deliberately not a fallback — "http" would group
// every web site on the internet.
func variantFingerprint(a *db.Asset) string {
	if a == nil {
		return ""
	}
	if v := strings.TrimSpace(a.FaviconMMH3); v != "" {
		return "fav:" + v
	}
	techs := make([]string, 0, len(a.Technologies))
	seen := map[string]bool{}
	for _, t := range a.Technologies {
		n := normalizeVariantTech(t)
		if n == "" || variantIgnoredTech[n] || seen[n] {
			continue
		}
		seen[n] = true
		techs = append(techs, n)
	}
	if len(techs) > 0 {
		sort.Strings(techs)
		return "tech:" + strings.Join(techs, ",")
	}
	title := strings.ToLower(strings.TrimSpace(a.PageTitle))
	if title != "" && !variantGenericTitles[title] && !strings.HasPrefix(title, "index of /") {
		return "title:" + title
	}
	return ""
}

// normalizeVariantTech strips a version suffix and case so "Nginx/1.25" and
// "nginx" are the same family token.
func normalizeVariantTech(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.IndexAny(s, "/ "); i > 0 {
		s = s[:i]
	}
	return s
}

// variantTargets finds sibling assets that share a component fingerprint with an
// asset already anchored by a confirmed finding, excluding assets that already
// have a confirmed finding of their own. The planner uses them to push the same
// fingerprint's exploit to untested siblings. It returns the full group count so
// the projection can state how many siblings were omitted; the read error stays
// distinguishable from an empty result.
func (t *ToolSet) variantTargets() ([]map[string]any, int, error) {
	if t.as == nil || t.taskID <= 0 || t.ts == nil {
		return []map[string]any{}, 0, nil
	}
	findings, err := t.ts.ListByKindWithSources(db.KindFinding, 200)
	if err != nil {
		return nil, 0, err
	}
	if len(findings) == 0 {
		return []map[string]any{}, 0, nil
	}
	findingIDs := make([]int64, 0, len(findings))
	for _, f := range findings {
		findingIDs = append(findingIDs, f.ID)
	}
	anchors, err := t.ts.AssetIDsForNodes(findingIDs)
	if err != nil {
		return nil, 0, err
	}
	findingAssets := map[int64]bool{}
	for _, ids := range anchors {
		for _, id := range ids {
			findingAssets[id] = true
		}
	}
	taskAssets, err := t.as.QueryByTask(t.taskID, "", 500, 0)
	if err != nil {
		return nil, 0, err
	}
	if len(taskAssets) == 0 {
		return []map[string]any{}, 0, nil
	}
	type component struct {
		asset *db.Asset
	}
	componentOf := func(a *db.Asset) component { return component{asset: a} }
	fingerprintOf := func(c component) string { return variantFingerprint(c.asset) }
	sharesFingerprint := func(c component, fp string) bool {
		return fp != "" && variantFingerprint(c.asset) == fp
	}
	sourceByID := map[int64]*db.Asset{}
	for _, r := range taskAssets {
		sourceByID[r.ID] = r
	}
	groups := make([]map[string]any, 0, 8)
	seen := map[string]bool{}
	for _, f := range findings {
		for _, assetID := range anchors[f.ID] {
			if !findingAssets[assetID] {
				continue
			}
			src := sourceByID[assetID]
			if src == nil {
				loaded, e := t.as.GetByIDs([]int64{assetID})
				if e != nil || len(loaded) == 0 {
					continue
				}
				src = loaded[0]
			}
			fp := fingerprintOf(componentOf(src))
			if fp == "" {
				continue
			}
			key := fmt.Sprintf("%d|%s", f.ID, fp)
			if seen[key] {
				continue
			}
			seen[key] = true
			candidates := make([]int64, 0, 8)
			for _, cand := range taskAssets {
				if cand.ID == assetID || findingAssets[cand.ID] {
					continue
				}
				if sharesFingerprint(componentOf(cand), fp) {
					candidates = append(candidates, cand.ID)
					if len(candidates) >= 8 {
						break
					}
				}
			}
			if len(candidates) == 0 {
				continue
			}
			groups = append(groups, map[string]any{
				"fingerprint": fp, "source_finding_id": f.ID, "candidate_asset_ids": candidates,
			})
			break
		}
	}
	total := len(groups)
	if len(groups) > 8 {
		groups = groups[:8]
	}
	return groups, total, nil
}

// evidenceHealthSummary is the planner projection of report-quote matching. An
// empty quote set is not reported as healthy: the block says zero total, which
// is distinguishable from a failed query via status=query_failed.
func (t *ToolSet) evidenceHealthSummary() map[string]any {
	if t == nil || t.evidenceHealth == nil || t.taskID <= 0 {
		return nil
	}
	health, err := t.evidenceHealth(t.taskID)
	if err != nil {
		return ledgerQueryFailure("list_findings", err)
	}
	block := map[string]any{
		"total":     health.Total,
		"truncated": false,
		"query":     "list_findings",
		"counts": map[string]int{
			"matched": health.Matched, "unmatched": health.Unmatched, "not_assessed": health.NotAssessed,
		},
	}
	if health.Unmatched > 0 {
		block["gap"] = "存在未在原文中命中的报告引用；相关漏洞已降为待复核"
	} else if health.Total > 0 && health.Matched == 0 {
		block["gap"] = "报告引用均未评估；需要可回查的原文样本"
	}
	return block
}

// plannerTrim records what the budget pass omitted so the projection marker can
// state the truncation instead of silently dropping decision blocks.
type plannerTrim struct {
	dropped  []string
	degraded []string
}

// trimPlannerOverviewToBudget deterministically shrinks a planner snapshot until
// it marshals within maxBytes. goals, hints, open_intents, running_intents,
// finding_list and reusable_credentials are never trimmed. The coverage and
// capability ledgers are reduced to their decision counts before they are
// dropped, because an omitted count hides an untested or unknown surface.
func trimPlannerOverviewToBudget(out map[string]any, maxBytes int) plannerTrim {
	fits := func() bool { return overviewJSONSize(out) <= maxBytes }
	var trim plannerTrim
	drop := func(keys ...string) {
		for _, key := range keys {
			if _, ok := out[key]; ok {
				delete(out, key)
				trim.dropped = append(trim.dropped, key)
			}
		}
	}
	degrade := func(key, query string, lists ...string) {
		block, ok := out[key].(map[string]any)
		if !ok {
			return
		}
		out[key] = ledgerCountsSummary(block, query, lists...)
		trim.degraded = append(trim.degraded, key)
	}

	if fits() {
		return trim
	}
	// 1) Fold cold-digest bodies to their first 80 runes.
	if digests, ok := out["cold_digests"].([]map[string]any); ok {
		for _, d := range digests {
			d["body"] = truncRunesValue(d["body"], 80)
		}
	}
	if fits() {
		return trim
	}
	if !fits() {
		drop("unified")
	}
	if fits() {
		return trim
	}
	// 2) Keep only digest ids once bodies still do not fit.
	if digests, ok := out["cold_digests"].([]map[string]any); ok {
		ids := make([]any, 0, len(digests))
		for _, d := range digests {
			ids = append(ids, d["id"])
		}
		drop("cold_digests", "cold_digests_more")
		out["cold_digest_ids"] = ids
	}
	if fits() {
		return trim
	}
	// 3) Shrink related_task lists, then drop sources from the tail.
	if related, ok := out["related_tasks"].([]map[string]any); ok {
		for _, item := range related {
			for _, key := range []string{"facts", "findings", "intents", "hints", "goals", "asset_scope", "cold_digests"} {
				if list, ok := item[key].([]map[string]any); ok && len(list) > 4 {
					item[key] = list[:4]
				}
				if list, ok := item[key].([]any); ok && len(list) > 4 {
					item[key] = list[:4]
				}
			}
		}
	}
	if fits() {
		return trim
	}
	if related, ok := out["related_tasks"].([]map[string]any); ok {
		for len(related) > 0 && !fits() {
			related = related[:len(related)-1]
			out["related_tasks"] = related
		}
	}
	if fits() {
		return trim
	}
	// 4) Reduce the fact / candidate / done windows, keeping the stated minima.
	shrinkOverviewList(out, "recent_facts", 3, maxBytes)
	shrinkOverviewList(out, "finding_candidates", 0, maxBytes)
	shrinkOverviewList(out, "recent_done_intents", 4, maxBytes)
	shrinkOverviewList(out, "credential_matches", 2, maxBytes)
	shrinkOverviewList(out, "credential_matrix_pending", 2, maxBytes)
	shrinkOverviewList(out, "target_health", 3, maxBytes)
	shrinkOverviewList(out, "stale_open_intents", 2, maxBytes)
	shrinkOverviewList(out, "waiting_intents", 3, maxBytes)
	shrinkOverviewList(out, "closed_targets", 5, maxBytes)
	shrinkOverviewList(out, "footholds", 2, maxBytes)
	if fits() {
		return trim
	}
	// 5) Keep at most 12 inactive routes; active routes always stay.
	if routes, ok := out["routes"].([]map[string]any); ok {
		kept := make([]map[string]any, 0, len(routes))
		inactive := 0
		for _, r := range routes {
			if active, _ := r["active_intents"].(int); active == 0 {
				inactive++
				if inactive > 12 {
					continue
				}
			}
			kept = append(kept, r)
		}
		out["routes"] = kept
	}
	if cov, ok := out["coverage"].(map[string]any); ok {
		// Keep the authorized scope: trimming text must not erase the boundary
		// the planner needs to judge whether a new direction is allowed.
		delete(cov, "by_type")
		delete(cov, "note")
		if sample, ok := cov["untested_targets_sample"].([]map[string]any); ok && len(sample) > 8 {
			cov["untested_targets_sample"] = sample[:8]
		}
	}
	if fits() {
		return trim
	}
	// 6) Shrink capped windows to one entry and drop optional blocks in a fixed
	// order. Required strategic keys stay present even when empty.
	shrinkOverviewList(out, "recent_facts", 1, maxBytes)
	shrinkOverviewList(out, "recent_done_intents", 1, maxBytes)
	shrinkOverviewList(out, "waiting_intents", 1, maxBytes)
	shrinkOverviewList(out, "finding_candidates", 0, maxBytes)
	shrinkOverviewList(out, "milestones", 1, maxBytes)
	for _, key := range []string{
		"information_counts", "cold_digest_ids", "related_tasks", "guard_attributions", "service_defenses", "coverage",
		"credential_matches", "credential_matrix_pending", "credential_matrix", "target_health", "stale_open_intents",
		"closed_targets", "engagement", "channels", "endgame", "application_models", "evidence_health",
		"host_tools", "business_health",
	} {
		if fits() {
			return trim
		}
		if key == "business_health" {
			// 业务健康是「先复核/先清理，不派写操作」的唯一依据：裁剪时保留
			// 计数与受影响信号，而不是整块丢弃。
			if block, ok := out[key].(map[string]any); ok {
				out[key] = compactBusinessHealthSignals(block)
				trim.degraded = append(trim.degraded, key)
				continue
			}
		}
		drop(key)
	}
	if fits() {
		return trim
	}
	// 7) Ledgers lose their lists last: the status counts, total, truncation flag
	// and query tool stay, so untested/needs_human surfaces remain visible.
	degrade("coverage_ledger", "list_coverage", "open_gaps", "recent")
	degrade("capability_ledger", "capability_path", "held", "required")
	if fits() {
		return trim
	}
	if routes, ok := out["routes"].([]map[string]any); ok {
		for len(routes) > 1 && !fits() {
			routes = routes[:len(routes)-1]
			out["routes"] = routes
		}
	}
	// 最后才动 milestones：全部可选块与 routes 都已压缩后仍超限，才把常驻摘要
	// 也清空，保证序列化体积严格不超预算。
	shrinkOverviewList(out, "milestones", 0, maxBytes)
	return trim
}

// compactBusinessHealthSignals keeps a business-health block's counts and the
// affected signals when the planner projection has to shrink. Body previews
// never travel here; target text is untrusted and capped.
func compactBusinessHealthSignals(block map[string]any) map[string]any {
	if block == nil {
		return nil
	}
	out := map[string]any{"truncated": true, "query": "business_health"}
	if failed, _ := block["query_failed"].(bool); failed {
		out["query_failed"] = true
		if reason, ok := block["reason"]; ok {
			out["reason"] = reason
		}
	}
	if summary, ok := block["summary"]; ok {
		out["summary"] = summary
	}
	affected := make([]map[string]any, 0, 5)
	if recent, ok := block["recent"].([]map[string]any); ok {
		for _, item := range recent {
			status, _ := item["status"].(string)
			switch status {
			case db.BusinessHealthAnomaly, db.BusinessHealthProbeFail, db.BusinessHealthUnassessed:
			default:
				continue
			}
			copy := cloneStringAnyMap(item)
			copy["target"] = truncRunesValue(copy["target"], 160)
			if _, ok := copy["reason"]; ok {
				copy["reason"] = truncRunesValue(copy["reason"], 200)
			}
			affected = append(affected, copy)
			if len(affected) >= 5 {
				break
			}
		}
	}
	out["recent"] = affected
	return out
}

// ledgerCountsSummary keeps a ledger's status counts, total, truncation flag and
// the tool that returns the removed detail. Untested and needs_human counts stay
// in the counts map, so a trimmed projection still states what was not assessed.
func ledgerCountsSummary(block map[string]any, query string, lists ...string) map[string]any {
	counts, _ := block["counts"].(map[string]int)
	out := map[string]any{
		"truncated": true,
		"query":     query,
	}
	// A failed read is not an empty ledger. Preserve the failure marker so the
	// budget pass cannot turn "could not query" into "nothing assessed" with a
	// zero total.
	if block["status"] == "query_failed" {
		out["status"] = "query_failed"
		if reason, ok := block["error"]; ok {
			out["error"] = reason
		}
		return out
	}
	if counts == nil {
		counts = map[string]int{}
	}
	out["counts"] = counts
	out["total"] = block["total"]
	omitted := map[string]int{}
	for _, key := range lists {
		if list, ok := block[key].([]map[string]any); ok && len(list) > 0 {
			omitted[key] = len(list)
		}
		out[key] = []map[string]any{}
	}
	if len(omitted) > 0 {
		out["omitted"] = omitted
	}
	return out
}

// plannerProjectionMarker states that the projection was trimmed, what was
// reduced or dropped, and where the full detail can be queried.
func plannerProjectionMarker(trim plannerTrim, maxBytes int) map[string]any {
	if maxBytes <= 0 {
		maxBytes = plannerOverviewMaxBytes
	}
	marker := map[string]any{
		"max_bytes": maxBytes,
		"mode":      "trimmed",
		"truncated": true,
		"query":     "list_coverage/capability_path/list_findings/list_facts/node_detail/list_assets",
	}
	if len(trim.degraded) > 0 {
		marker["degraded"] = uniqueNames(trim.degraded)
	}
	if len(trim.dropped) > 0 {
		dropped := uniqueNames(trim.dropped)
		const markerKeyCap = 8
		if len(dropped) > markerKeyCap {
			marker["dropped_more"] = len(dropped) - markerKeyCap
			dropped = dropped[:markerKeyCap]
		}
		marker["dropped"] = dropped
	}
	return marker
}

func uniqueNames(names []string) []string {
	out := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func overviewJSONSize(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 1 << 30
	}
	return len(b)
}

func shrinkOverviewList(out map[string]any, key string, min, maxBytes int) {
	for {
		if overviewJSONSize(out) <= maxBytes {
			return
		}
		list, ok := out[key].([]map[string]any)
		if !ok || len(list) <= min {
			return
		}
		list = list[:len(list)-1]
		out[key] = list
		// Blocks that publish their own total/returned/truncated siblings must
		// keep them consistent after the budget pass trims the same list.
		if _, ok := out[key+"_returned"]; ok {
			out[key+"_returned"] = len(list)
			if total, ok := out[key+"_total"].(int); ok {
				out[key+"_truncated"] = len(list) < total
			}
		}
	}
}

// setOverviewListMeta publishes one list block's real total, returned count,
// truncation flag and the tool that returns the omitted detail. The list itself
// stays at out[key]; the sibling keys keep the existing closed_targets_total /
// closed_targets_truncated naming.
func setOverviewListMeta(out map[string]any, key string, total, returned int, query string) {
	out[key+"_total"] = total
	out[key+"_returned"] = returned
	out[key+"_truncated"] = returned < total
	out[key+"_query"] = query
}

// overviewListQueryFailure replaces a list block with the ledgerQueryFailure
// marker instead of an empty list or zero total. A failed read is not an empty
// ledger, so total/returned stay absent while truncated marks the block
// incomplete; only the failure marker states why.
func overviewListQueryFailure(out map[string]any, key, query string, err error) {
	out[key+"_truncated"] = true
	out[key+"_query"] = query
	out[key] = ledgerQueryFailure(query, err)
}

// taskCredentialOverview projects the same safe metadata as
// taskCredentialSummaries while keeping the ledger total and the read error.
// The planner needs the total to distinguish a capped window from the whole
// ledger; a failed read must not look like an empty one.
func (t *ToolSet) taskCredentialOverview(limit int) ([]map[string]any, int, error) {
	if t == nil || t.creds == nil || t.taskID <= 0 || limit <= 0 {
		return []map[string]any{}, 0, nil
	}
	items, err := t.creds.List(t.taskID)
	if err != nil {
		return nil, 0, err
	}
	out := make([]map[string]any, 0, min(limit, len(items)))
	for _, c := range items {
		if len(out) >= limit {
			break
		}
		out = append(out, map[string]any{
			"credential_id": c.ID, "role": c.Role, "header_name": c.HeaderName,
			"kind": c.Kind, "username": c.Username, "secret_hint": c.SecretHint,
			"endpoint": c.Endpoint, "protocol": c.Protocol, "health": c.Health,
		})
	}
	return out, len(items), nil
}

// compactTaskScope renders the task's own scope rows for the coverage block. A
// company reference is expanded into its company_scope rules and keywords so the
// planner sees the authorization boundary without a second tool call; the same
// keyword is also retained in the rule list, matching the company scope view.
func compactTaskScope(as *db.AssetStore, taskID int64) []map[string]any {
	if as == nil || taskID <= 0 {
		return nil
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil || len(rows) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		entry := map[string]any{"kind": row.Kind, "source": row.Source}
		if row.CompanyID != nil {
			entry["company_id"] = *row.CompanyID
		}
		if row.CompanyName != "" {
			entry["company_name"] = row.CompanyName
		}
		switch {
		case row.Domain != "":
			entry["value"] = row.Domain
		case row.Net != "":
			entry["value"] = row.Net
		case row.Value != "":
			entry["value"] = row.Value
		}
		if row.Reason != "" {
			entry["reason"] = row.Reason
		}
		if row.CompanyID != nil && as.Companies() != nil {
			if rules, err := as.Companies().GetScope(*row.CompanyID); err == nil && len(rules) > 0 {
				companyScope := make([]map[string]any, 0, len(rules))
				var keywords []string
				for _, rule := range rules {
					// Show the human-entered ICP/keyword text; domains and networks
					// use their normalized form. A single IP is stored as /32 or
					// /128 CIDR, but the scope view should read as the address.
					value := rule.Raw
					switch rule.Kind {
					case "domain":
						value = rule.Domain
					case "ip":
						value = strings.TrimSuffix(strings.TrimSuffix(rule.Net, "/128"), "/32")
					case "cidr":
						value = rule.Net
					}
					if value == "" {
						value = rule.Value
					}
					if value == "" {
						value = rule.Raw
					}
					companyScope = append(companyScope, map[string]any{"kind": rule.Kind, "value": value})
					if rule.Kind == "keyword" {
						keywords = append(keywords, value)
					}
				}
				entry["company_scope"] = companyScope
				entry["company_keywords"] = keywords
			}
		}
		out = append(out, entry)
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		checkpointIDs, _ := ts.CheckpointFactIDs()
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				if checkpointIDs[edge.To] {
					continue
				}
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			state := db.ParseGoalState(goal.Payload)
			entry := map[string]any{"id": goal.ID, "state": goal.State, "text": budget.take(state.Text, 400)}
			if state.Kind != "" {
				entry["kind"] = state.Kind
			}
			if state.IsOpenEnded() {
				entry["open_ended"] = true
			}
			if len(state.Criteria) > 0 {
				entry["criteria"] = state.Criteria
				entry["criterion_proofs"] = state.CriterionProofs
			}
			if state.VerifiedDeliveries > 0 {
				entry["verified_deliveries"] = state.VerifiedDeliveries
			}
			goalSummary = append(goalSummary, inheritedMap(entry, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListFactsExcludingBookkeeping(relatedOverviewMaxFactsPerSource)
		factTotal := len(facts)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = db.IsTerminalIntentState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			realFacts := stats[db.KindFact] - len(checkpointIDs)
			if realFacts > 0 {
				realFacts-- // task-root origin fact
			}
			if realFacts < 0 {
				realFacts = 0
			}
			factTotal = realFacts
			item["facts"] = factTotal
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				factTotal > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		now := time.Now()
		for _, fact := range facts {
			if ok, _ := db.CanInheritFact(fact, now); !ok {
				continue
			}
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		// Classify with the SOURCE task's own facts/findings: local yieldClass ids
		// never match a source node, which would mark every inherited yield as a
		// plain observation.
		sourceKinds := make(map[int64]string, len(facts)+len(findings))
		for _, fact := range facts {
			sourceKinds[fact.ID] = yieldClassOf(fact)
		}
		for _, finding := range findings {
			sourceKinds[finding.ID] = "high"
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf, func(id int64) string {
			return sourceKinds[id]
		})
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			// The digest body is withheld (it may cover non-inheritable members), so
			// without a hint the planner sees an opaque box and cannot tell whether
			// the folded region is worth expanding. Attach the covered assets' ids so
			// it can match a digest to a host it is already working on.
			digestIDs := make([]int64, 0, len(cds))
			for _, cd := range cds {
				if id, ok := cd["id"].(int64); ok && id > 0 {
					digestIDs = append(digestIDs, id)
				}
			}
			assetLabels := t.digestAssetLabels(ts, digestIDs)
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
				// A digest body may summarize members that are non-inheritable;
				// expose only its id/member_count, never the source prose.
				delete(cd, "body")
				cd["body_withheld"] = "关联任务摘要正文不跨任务展开"
				if id, ok := cd["id"].(int64); ok {
					if labels := assetLabels[id]; len(labels) > 0 {
						cd["asset_labels"] = labels
					}
				}
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

// footholdSummaries is the shared projection for pivot_list and the planner
// overview: state, reachable verified CIDRs, and the owning asset.
func footholdSummaries(fs []db.TaskFoothold) []map[string]any {
	out := make([]map[string]any, 0, len(fs))
	for _, f := range fs {
		m := map[string]any{
			"foothold_id": f.ID, "asset_id": f.AssetID, "pivot_name": f.PivotName,
			"kind": f.Kind, "privilege": f.Privilege, "state": f.State,
			"reachable_cidrs": internalNICCIDRs(f.InternalNICs),
		}
		if len(f.InternalNICs) > 0 {
			reachable := make([]map[string]any, 0, len(f.InternalNICs))
			for _, nic := range f.InternalNICs {
				reachable = append(reachable, map[string]any{
					"cidr": nic.CIDR, "ip": nic.IP, "source": nic.Source,
				})
			}
			m["reachable"] = reachable
		}
		if strings.TrimSpace(f.HealthNote) != "" {
			m["health_note"] = truncateRunesBytes(f.HealthNote, 240)
		}
		if len(f.SelfIPs) > 0 {
			m["self_ips"] = f.SelfIPs
			m["self_ips_note"] = "立足点自身接口，禁止作为外部横向目标"
		}
		if len(f.GatewayIPs) > 0 {
			m["gateway_ips"] = f.GatewayIPs
			m["gateway_ips_note"] = "默认路由网关，已降权；deep 意图需独立凭据或证据"
		}
		out = append(out, m)
	}
	return out
}

// footholdSummariesWithCapabilities adds the live channel's real transport and
// health tags to the ledger projection. A stopped session simply omits them.
func (t *ToolSet) footholdSummariesWithCapabilities(fs []db.TaskFoothold) []map[string]any {
	items := footholdSummaries(fs)
	for _, item := range items {
		name, _ := item["pivot_name"].(string)
		if t.pivots == nil || strings.TrimSpace(name) == "" {
			continue
		}
		sess, ok := t.pivots.Get(strings.TrimSpace(name))
		if !ok || sess == nil {
			continue
		}
		item["transport_mode"] = sess.TransportMode
		item["health_status"] = sess.HealthStatus
		if sess.SupportsStreaming != nil {
			item["supports_streaming"] = *sess.SupportsStreaming
		}
	}
	return items
}

func (t *ToolSet) footholdOverview(limit int) []map[string]any {
	items, _, _ := t.footholdOverviewData(limit)
	if items == nil {
		return []map[string]any{}
	}
	return items
}

// footholdOverviewData also returns the full foothold count and the read error,
// so the planner block can state truncation and distinguish a failed ledger
// read from an empty task.
func (t *ToolSet) footholdOverviewData(limit int) ([]map[string]any, int, error) {
	if t.footholds == nil || t.taskID <= 0 {
		return []map[string]any{}, 0, nil
	}
	fs, err := t.footholds.ListTaskFootholds(t.taskID)
	if err != nil {
		return nil, 0, err
	}
	items := t.footholdSummariesWithCapabilities(fs)
	total := len(items)
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items, total, nil
}

const intranetSnapshotMaxBytes = 2048

// compactIntranetSnapshot is the planner's bounded hand-off block. It keeps the
// live channel capability, verified target health and pending credential cells
// small enough to survive prompt trimming; the detailed lists remain available
// under their original keys for callers that need them.
func compactIntranetSnapshot(footholds, targets, pending []map[string]any, blocker string) map[string]any {
	channels := make([]map[string]any, 0, min(len(footholds), 3))
	for _, f := range footholds {
		if len(channels) >= 3 {
			break
		}
		channel := map[string]any{
			"asset_id":   f["asset_id"],
			"pivot_name": truncRunesValue(f["pivot_name"], 80),
			"state":      f["state"],
			"channel":    truncRunesValue(footholdChannelLabel(f), 120),
		}
		if reachable, ok := f["reachable"].([]map[string]any); ok && len(reachable) > 0 {
			if len(reachable) > 6 {
				reachable = reachable[:6]
			}
			channel["reachable"] = reachable
		} else if cidrs, ok := f["reachable_cidrs"].([]string); ok && len(cidrs) > 0 {
			if len(cidrs) > 6 {
				cidrs = cidrs[:6]
			}
			channel["reachable_cidrs"] = cidrs
		}
		channels = append(channels, channel)
	}
	targetGroups := make([]map[string]any, 0, min(len(targets), 4))
	for _, target := range targets {
		if len(targetGroups) >= 4 {
			break
		}
		targetGroups = append(targetGroups, map[string]any{
			"target":                     truncRunesValue(target["target"], 120),
			"state":                      target["state"],
			"runs_since_last_productive": target["runs_since_last_productive"],
			"worker_seconds":             target["worker_seconds"],
		})
	}
	verified := make([]map[string]any, 0, min(len(pending), 4))
	for _, cell := range pending {
		if len(verified) >= 4 || cell["status"] != db.AttemptOK {
			continue
		}
		verified = append(verified, map[string]any{
			"target":   truncRunesValue(cell["target"], 120),
			"protocol": cell["protocol"],
		})
	}
	cells := make([]map[string]any, 0, min(len(pending), 4))
	for _, cell := range pending {
		if len(cells) >= 4 {
			break
		}
		cells = append(cells, map[string]any{
			"credential_id": cell["credential_id"],
			"target":        truncRunesValue(cell["target"], 120),
			"protocol":      cell["protocol"],
			"status":        cell["status"],
			"attempts":      cell["attempts"],
		})
	}
	out := map[string]any{}
	if len(channels) > 0 {
		out["channels"] = channels
	}
	if len(targetGroups) > 0 {
		out["targets"] = targetGroups
	}
	if len(verified) > 0 {
		out["verified_targets"] = verified
	}
	if len(cells) > 0 {
		out["pending_credentials"] = cells
	}
	if strings.TrimSpace(blocker) != "" {
		out["last_blocker"] = truncRunesValue(blocker, 240)
	}
	for overviewJSONSize(out) > intranetSnapshotMaxBytes {
		switch {
		case len(cells) > 0:
			cells = cells[:len(cells)-1]
			if len(cells) == 0 {
				delete(out, "pending_credentials")
			} else {
				out["pending_credentials"] = cells
			}
		case len(verified) > 0:
			verified = verified[:len(verified)-1]
			if len(verified) == 0 {
				delete(out, "verified_targets")
			} else {
				out["verified_targets"] = verified
			}
		case len(targetGroups) > 0:
			targetGroups = targetGroups[:len(targetGroups)-1]
			if len(targetGroups) == 0 {
				delete(out, "targets")
			} else {
				out["targets"] = targetGroups
			}
		case len(channels) > 0:
			channels = channels[:len(channels)-1]
			if len(channels) == 0 {
				delete(out, "channels")
			} else {
				out["channels"] = channels
			}
		case out["last_blocker"] != nil:
			out["last_blocker"] = truncRunesValue(out["last_blocker"], 80)
			if len(out) == 1 {
				delete(out, "last_blocker")
			}
		default:
			return map[string]any{}
		}
	}
	return out
}

// staleOpenIntents surfaces open intents whose premise may have expired: an open
// intent that has waited more than staleIntentMinutes is shown with its age and
// the original premise so the planner can retire it via cancel_intent.
func staleOpenIntents(raw any) []map[string]any {
	out := []map[string]any{}
	list, ok := raw.([]map[string]any)
	if !ok {
		return out
	}
	for _, item := range list {
		age, _ := item["age_minutes"].(int)
		if age < staleIntentMinutes {
			continue
		}
		out = append(out, map[string]any{
			"id": item["id"], "summary": item["summary"],
			"hanging_minutes": age, "origin": item["origin"],
			"parents": item["parents"], "action": "cancel_intent 退役后可由新前置条件重新开启",
		})
		if len(out) >= 8 {
			break
		}
	}
	return out
}

const staleIntentMinutes = 30

// budgetStage reports early/mid/late from the wired wall-clock budget.
func (t *ToolSet) budgetStage() map[string]any {
	if t.budgetProgress == nil {
		return nil
	}
	spent, total := t.budgetProgress(context.Background())
	if total <= 0 {
		return nil
	}
	ratio := spent / total
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	stage := "late"
	switch {
	case ratio < 0.25:
		stage = "early"
	case ratio < 0.75:
		stage = "mid"
	}
	return map[string]any{
		"stage": stage, "spent_pct": int(ratio * 100),
		"guidance": map[string]string{
			"early": "优先长链与高价值目标",
			"mid":   "按证据收敛，补关键验证",
			"late":  "优先收尾与证据补齐",
		}[stage],
	}
}
