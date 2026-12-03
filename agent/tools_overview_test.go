package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// The planner's strategic projection must stay inside 12,288 bytes while keeping
// the whole decision surface: every goal and hint, the frontier, findings and
// reusable credentials survive the deterministic trimming.
func TestPlannerOverviewRespects12KBBudget(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("planner budget", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	const goalCount = 3
	goalText := strings.Repeat("战略目标描述", 30)
	longText := strings.Repeat("战略目标与事实的长文本描述", 40)
	for i := range goalCount {
		if _, err := store.AddNode(db.KindGoal, map[string]any{"text": goalText, "index": i}, 5, "open", "human", nil); err != nil {
			t.Fatal(err)
		}
	}
	const hintCount = 12
	for range hintCount {
		if _, err := store.AddNode(db.KindHint, map[string]any{"text": strings.Repeat("人工提示", 12)}, 5, "active", "human", nil); err != nil {
			t.Fatal(err)
		}
	}

	var routes []int64
	var intents []int64
	for range 20 {
		id, _, err := store.AddIntentWithEdges(map[string]any{"summary": longText, "effort": "standard"}, 5, nil, "planner", 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		routeID := db.ParseIntentRoute(nodeByID(t, store, id)).RouteID
		routes = append(routes, routeID)
		intents = append(intents, id)
	}
	for i := range 30 {
		id, _, err := store.AddIntentWithEdges(map[string]any{"summary": longText}, 5, nil, "planner", routes[i%len(routes)], nil)
		if err != nil {
			t.Fatal(err)
		}
		intents = append(intents, id)
	}
	for _, id := range intents {
		if err := store.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 100 {
		from := intents[i%len(intents)]
		if _, err := store.AddNodeLinked(db.KindFact, map[string]any{
			"fact_type": db.FactTypeObservation, "summary": longText,
		}, 5, "confirmed", "worker", nil, from, db.RelYields); err != nil {
			t.Fatal(err)
		}
	}
	for i, routeID := range routes {
		from := intents[i]
		if _, err := store.AddNodeLinked(db.KindFact, map[string]any{
			"fact_type": db.FactTypeCheckpoint, "route_id": routeID, "summary": longText,
			"path_phase": "recon", "objective": longText,
		}, 5, "confirmed", "worker", nil, from, db.RelYields); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2 {
		if _, err := store.AddNodeLinked(db.KindFact, map[string]any{
			"fact_type": db.FactTypeClaim, "summary": "reusable credential " + longText,
			"sensitivity": "credential", "progress_event": "credential_obtained",
		}, 5, "confirmed", "worker", nil, intents[i], db.RelYields); err != nil {
			t.Fatal(err)
		}
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	out := ts.plannerOverviewData()
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > plannerOverviewMaxBytes {
		t.Fatalf("planner overview=%d bytes, budget=%d", len(raw), plannerOverviewMaxBytes)
	}
	goals, _ := out["goals"].([]map[string]any)
	if len(goals) != goalCount {
		t.Fatalf("goals=%d want %d (goals must never be trimmed)", len(goals), goalCount)
	}
	hints, _ := out["hints"].([]map[string]any)
	if len(hints) != hintCount {
		t.Fatalf("hints=%d want %d (hints must never be trimmed)", len(hints), hintCount)
	}
	creds, ok := out["reusable_credentials"].([]map[string]any)
	if !ok || len(creds) == 0 {
		t.Fatalf("reusable_credentials missing or empty: %#v", out["reusable_credentials"])
	}
	for _, key := range []string{"open_intents", "running_intents", "finding_list", "routes", "recent_facts", "milestones"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("planner overview lost required key %q", key)
		}
	}
	if _, ok := out["milestones"].([]map[string]any); !ok {
		t.Fatalf("milestones is not a typed list: %#v", out["milestones"])
	}
}

// 高价值里程碑即使滚出 recent_facts 的 10 条窗口，也必须留在 milestones 中。
func TestPlannerOverviewKeepsMilestonesBeyondRecentFactsWindow(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("milestone persistence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	milestone, err := store.AddNode(db.KindFact, map[string]any{
		"fact_type":      db.FactTypeObservation,
		"summary":        "获得目标数据库管理员权限",
		"progress_event": "privilege_change",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 15 {
		if _, err := store.AddNode(db.KindFact, map[string]any{
			"fact_type": db.FactTypeObservation,
			"summary":   fmt.Sprintf("ordinary observation %d", i),
		}, 5, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	out := ts.plannerOverviewData()
	recent, _ := out["recent_facts"].([]map[string]any)
	for _, f := range recent {
		if id, _ := f["id"].(int64); id == milestone {
			t.Fatalf("milestone %d still occupies the recent_facts window", milestone)
		}
	}
	milestones, ok := out["milestones"].([]map[string]any)
	if !ok {
		t.Fatalf("milestones missing: %#v", out["milestones"])
	}
	found := false
	for _, m := range milestones {
		if id, _ := m["id"].(int64); id != milestone {
			continue
		}
		found = true
		if !strings.Contains(fmt.Sprint(m["summary"]), "数据库管理员权限") {
			t.Fatalf("milestone summary lost: %#v", m)
		}
		if m["progress_event"] != "privilege_change" {
			t.Fatalf("milestone progress_event=%v", m["progress_event"])
		}
	}
	if !found {
		t.Fatalf("milestone %d missing from milestones: %#v", milestone, milestones)
	}
	if raw, err := json.Marshal(out); err != nil || len(raw) > plannerOverviewMaxBytes {
		t.Fatalf("overview bytes=%d err=%v limit=%d", len(raw), err, plannerOverviewMaxBytes)
	}
}

// 路线存在 paused 意图与 need_human 事实时，概览与规划者投影都要带出挂起意图
// 和卡点原因，让规划者避开同一受阻点。
func TestPlannerOverviewExposesClosedTargetsAndObjectiveFields(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("closed targets", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	intentID, _, err := store.AddIntentWithEdges(map[string]any{"summary": "route with health", "effort": "standard"}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	routeID := db.ParseIntentRoute(nodeByID(t, store, intentID)).RouteID
	if err := store.CloseTarget(task.ID, "10.0.0.9", "exhausted"); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	out := ts.plannerOverviewData()
	closed, _ := out["closed_targets"].([]map[string]any)
	if len(closed) != 1 || closed[0]["target_key"] != "10.0.0.9" || closed[0]["reason"] != "exhausted" {
		t.Fatalf("closed_targets = %#v", out["closed_targets"])
	}
	routes, _ := out["routes"].([]map[string]any)
	var route map[string]any
	for _, r := range routes {
		if fmt.Sprint(r["route_id"]) == fmt.Sprint(routeID) {
			route = r
		}
	}
	if route == nil {
		t.Fatalf("route %d missing: %#v", routeID, routes)
	}
	for _, key := range []string{"runs_since_objective", "worker_seconds_since_objective"} {
		if _, ok := route[key]; !ok {
			t.Fatalf("route field %s missing: %#v", key, route)
		}
	}
	compact := compactPlannerRoutes(routes)
	for _, r := range compact {
		if fmt.Sprint(r["route_id"]) == fmt.Sprint(routeID) {
			if _, ok := r["runs_since_objective"]; !ok {
				t.Fatalf("compact route lost runs_since_objective: %#v", r)
			}
			return
		}
	}
	t.Fatalf("route %d missing from compact projection", routeID)
}

func TestPlannerOverviewExposesPausedRoute(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("paused route", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	intentID, _, err := store.AddIntentWithEdges(map[string]any{"summary": "human gated login", "effort": "standard"}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	routeID := db.ParseIntentRoute(nodeByID(t, store, intentID)).RouteID
	if routeID <= 0 {
		t.Fatalf("intent %d has no route", intentID)
	}
	if err := store.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddNode(db.KindFact, map[string]any{
		"fact_type":  db.FactTypeObservation,
		"summary":    "登录需要短信验证码，需要人工提供",
		"need_human": true,
		"route_id":   routeID,
	}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	out := ts.plannerOverviewData()
	routes, _ := out["routes"].([]map[string]any)
	var match map[string]any
	for _, r := range routes {
		if fmt.Sprint(r["route_id"]) == fmt.Sprint(routeID) {
			match = r
		}
	}
	if match == nil {
		t.Fatalf("route %d missing from overview: %#v", routeID, routes)
	}
	if fmt.Sprint(match["paused_intent_id"]) != fmt.Sprint(intentID) {
		t.Fatalf("paused_intent_id=%v want %d", match["paused_intent_id"], intentID)
	}
	if reason, _ := match["paused_reason"].(string); !strings.Contains(reason, "短信验证码") {
		t.Fatalf("paused_reason=%q missing need_human summary", reason)
	}

	compact := compactPlannerRoutes(routes)
	var projected map[string]any
	for _, r := range compact {
		if fmt.Sprint(r["route_id"]) == fmt.Sprint(routeID) {
			projected = r
		}
	}
	if projected == nil || fmt.Sprint(projected["paused_intent_id"]) != fmt.Sprint(intentID) {
		t.Fatalf("compactPlannerRoutes lost paused_intent_id: %#v", compact)
	}
	if reason, _ := projected["paused_reason"].(string); !strings.Contains(reason, "短信验证码") {
		t.Fatalf("compactPlannerRoutes lost paused_reason: %#v", compact)
	}

	// 窗口外验证：插入 305 条已结束意图后，paused 意图滑出 ListByKind 的 300 条
	// 窗口，路线聚合仍必须从全量 paused 查询补回该路线。
	for i := range 305 {
		id, err := store.AddIntent(map[string]any{"summary": fmt.Sprintf("noise %d", i), "effort": "standard"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	out = ts.plannerOverviewData()
	routes, _ = out["routes"].([]map[string]any)
	match = nil
	for _, r := range routes {
		if fmt.Sprint(r["route_id"]) == fmt.Sprint(routeID) {
			match = r
		}
	}
	if match == nil {
		t.Fatalf("route %d missing after window roll: %#v", routeID, routes)
	}
	if fmt.Sprint(match["paused_intent_id"]) != fmt.Sprint(intentID) {
		t.Fatalf("paused_intent_id=%v want %d after window roll", match["paused_intent_id"], intentID)
	}
	if reason, _ := match["paused_reason"].(string); !strings.Contains(reason, "短信验证码") {
		t.Fatalf("paused_reason=%q missing need_human summary after window roll", reason)
	}
}

// 触发本轮的事件直接内联本轮新产出的事实摘要与最新检查点，规划者无需先调
// node_detail 就能判断下一步。
func TestRenderTriggersInlinesYieldedFactsAndCheckpoint(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("trigger inline", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	intentID, _, err := store.AddIntentWithEdges(map[string]any{"summary": "test order api", "effort": "standard"}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	routeID := db.ParseIntentRoute(nodeByID(t, store, intentID)).RouteID
	factID, err := store.AddNodeLinked(db.KindFact, map[string]any{
		"fact_type": db.FactTypeObservation,
		"summary":   "未授权接口可直接读取全部订单",
		"evidence":  "GET /api/orders 无会话返回 200 与订单列表",
	}, 5, "confirmed", "worker", nil, intentID, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}
	done := renderTriggers(store, []TriggerEvent{{Kind: "done", IntentID: intentID}})
	if !strings.Contains(done, fmt.Sprintf("#%d(observation:", factID)) || !strings.Contains(done, "未授权接口可直接读取全部订单") {
		t.Fatalf("done trigger did not inline yielded fact summary: %s", done)
	}

	cpID, err := store.AddNodeLinked(db.KindFact, map[string]any{
		"fact_type": db.FactTypeCheckpoint,
		"route_id":  routeID,
		"summary":   "已完成侦察阶段并确认入口清单",
	}, 5, "confirmed", "worker", nil, intentID, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}
	terminated := renderTriggers(store, []TriggerEvent{{
		Kind: "watchdog_terminated", IntentID: intentID, Summary: "stopped", Detail: "长时间无新进展",
	}})
	if !strings.Contains(terminated, fmt.Sprintf("最新检查点(#%d)", cpID)) || !strings.Contains(terminated, "已完成侦察阶段并确认入口清单") {
		t.Fatalf("watchdog trigger did not inline latest checkpoint: %s", terminated)
	}
	if !strings.Contains(terminated, "get_worker_trace") {
		t.Fatalf("watchdog trigger guidance missing: %s", terminated)
	}
}

func TestOverviewTextBudgetIsFairAndUTF8Safe(t *testing.T) {
	if got := relatedOverviewBudgetForSources(1); got != relatedOverviewMaxTextPerSource {
		t.Fatalf("single source budget=%d want=%d", got, relatedOverviewMaxTextPerSource)
	}
	perSource := relatedOverviewBudgetForSources(db.MaxTaskSourceCount)
	if perSource*db.MaxTaskSourceCount > relatedOverviewTotalTextRunes {
		t.Fatalf("aggregate budget exceeded: per_source=%d", perSource)
	}

	budget := overviewTextBudget{remaining: 5}
	got := budget.take(strings.Repeat("中", 10), 20)
	if !utf8.ValidString(got) {
		t.Fatalf("budget truncation produced invalid UTF-8: %q", got)
	}
	if utf8.RuneCountInString(got) != 5 || !budget.truncated || budget.remaining != 0 {
		t.Fatalf("unexpected truncation: got=%q budget=%+v", got, budget)
	}
	if tail := budget.take("more", 20); tail != "" {
		t.Fatalf("exhausted budget returned more text: %q", tail)
	}
}

// finding_list 的 triage_state 必须反映当前核验状态：证据版本过期的确认
// 降级为 verifying，与 prove_goal 门禁一致。
func TestPlannerOverviewFindingListCarriesEffectiveTriageState(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("finding triage state", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	fresh, err := store.AddNode(db.KindFinding, map[string]any{
		"summary":                 "fresh confirmed",
		"triage_state":            TriageConfirmed,
		"triage_evidence_version": 2,
		"evidence_version":        2,
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := store.AddNode(db.KindFinding, map[string]any{
		"summary":                 "stale confirmed",
		"triage_state":            TriageConfirmed,
		"triage_evidence_version": 1,
		"evidence_version":        2,
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	out := ts.plannerOverviewData()
	list, _ := out["finding_list"].([]map[string]any)
	got := map[int64]string{}
	for _, m := range list {
		id, _ := m["id"].(int64)
		state, _ := m["triage_state"].(string)
		got[id] = state
	}
	if got[fresh] != TriageConfirmed {
		t.Fatalf("fresh finding triage_state=%q want %q", got[fresh], TriageConfirmed)
	}
	if got[stale] != TriageVerifying {
		t.Fatalf("stale finding triage_state=%q want %q", got[stale], TriageVerifying)
	}
}

// 同一反向代理 IP 后承载两个不同域名时，两个虚拟主机是独立目标；standard
// 档位的意图不能把它们合并绑定。
func TestAddIntentCountsVirtualHostsOnSharedIP(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("shared proxy vhosts", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	as := d.Assets()
	const proxyIP = "10.77.88.10"
	oa, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://oa.corp.internal/", IP: proxyIP, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	erp, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://erp.corp.internal/", IP: proxyIP, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE ip = '` + proxyIP + `' OR domain LIKE '%corp.internal'`)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())
	res := callWrite(t, ts.addIntent(), fmt.Sprintf(
		`{"summary":"test two vhosts behind one proxy","asset_ids":[%d,%d],"effort":"standard"}`, oa, erp))
	if !res.IsError || !strings.Contains(res.Flatten(), `effort="probe"`) {
		t.Fatalf("虚拟主机被误判为单目标而放行：%s", res.Flatten())
	}
}

// 同族指纹忽略通用协议与反向代理；只有可区分的组件、favicon 或标题才跨主机匹配。
func TestVariantFingerprintIgnoresGenericServers(t *testing.T) {
	nginxOnly := &db.Asset{ServiceName: "http", Technologies: []string{"nginx/1.25", "OpenResty"}, PageTitle: "Welcome to nginx!"}
	if fp := variantFingerprint(nginxOnly); fp != "" {
		t.Fatalf("generic server stack produced fingerprint %q", fp)
	}

	faviconA := &db.Asset{FaviconMMH3: "123456", Technologies: []string{"nginx"}}
	faviconB := &db.Asset{FaviconMMH3: "123456", Technologies: []string{"Apache"}}
	if a, b := variantFingerprint(faviconA), variantFingerprint(faviconB); a == "" || a != b {
		t.Fatalf("favicon fingerprint mismatch: %q vs %q", a, b)
	}

	app := &db.Asset{Technologies: []string{"nginx", "Vue"}, PageTitle: "OA 系统"}
	other := &db.Asset{Technologies: []string{"Vue", "nginx/1.18"}}
	if a, b := variantFingerprint(app), variantFingerprint(other); a != b || !strings.Contains(a, "vue") {
		t.Fatalf("distinctive technology fingerprint mismatch: %q vs %q", a, b)
	}

	genericTitle := &db.Asset{PageTitle: "404 Not Found"}
	if fp := variantFingerprint(genericTitle); fp != "" {
		t.Fatalf("generic title produced fingerprint %q", fp)
	}
	serviceOnly := &db.Asset{ServiceName: "https"}
	if fp := variantFingerprint(serviceOnly); fp != "" {
		t.Fatalf("service name fallback produced fingerprint %q", fp)
	}
}
