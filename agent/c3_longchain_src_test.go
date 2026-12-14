package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func c3EndgameTool(t *testing.T, store *db.ExplorationStore, taskID int64, worker string, summary db.TaskProgressSummary) *ToolSet {
	t.Helper()
	ts := NewToolSet(store, worker)
	ts.SetTaskID(taskID)
	ts.SetProgressStore(&fakeProgressStore{summary: summary})
	return ts
}

func c3Task(t *testing.T, name string) (*db.DB, *db.Task) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask(name, "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, task
}

// A human operator may send one more verification intent after the task reached
// the settle gate; planner/worker/triage stay gated.
func TestC3EndgameHumanExemptFromSettleGate(t *testing.T) {
	d, task := c3Task(t, "c3 human gate")
	store := d.Exploration(task.ExplorationID)
	settle := progressSummary(61, 2_000_000)

	human := c3EndgameTool(t, store, task.ID, "human", settle)
	if _, err := human.addOneIntent(intentItem{Summary: "人工一次性查证", Phase: "recon"}); err != nil {
		t.Fatalf("human intent under settle gate was rejected: %v", err)
	}
	for _, worker := range []string{"planner", "worker", "triage"} {
		ts := c3EndgameTool(t, store, task.ID, worker, settle)
		if _, err := ts.addOneIntent(intentItem{Summary: "自动意图 " + worker, Phase: "recon"}); err == nil ||
			!strings.Contains(err.Error(), "终局门禁") {
			t.Fatalf("%s was not gated under settle: %v", worker, err)
		}
	}
}

// waiting (retry/dependency) and paused (need_human) intents are legitimate
// waiting, not a stall: no cooldown. A plain idle frontier still cools down.
func TestC3EndgameWaitingAndPausedIntentsDoNotCooldown(t *testing.T) {
	d, task := c3Task(t, "c3 waiting intents")
	store := d.Exploration(task.ExplorationID)
	stalled := progressSummary(31, 0)

	idle := c3EndgameTool(t, store, task.ID, "planner", stalled)
	before, err := idle.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if before.Recommendation != "cooldown" || before.Gate != "cleanup" {
		t.Fatalf("empty frontier must still cooldown: %+v", before)
	}
	if _, err := store.AddNode(db.KindIntent, map[string]any{"summary": "普通排队方向"}, 5, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	// An open intent with no wait metadata is claimable work; running==0 alone is
	// still a stall (the count is active intents, not running intents).
	baseline, err := idle.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if baseline.Recommendation != "cooldown" {
		t.Fatalf("claimable open intent must keep cooldown: %+v", baseline)
	}
	// Remove the claimable intent by turning it into a retry backoff.
	intents, err := store.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("intents=%+v err=%v", intents, err)
	}
	if err := store.UpdateIntentPayloadFields(intents[0].ID, map[string]any{
		"retry_unix": time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	waiting, err := idle.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if waiting.Recommendation != "continue" || waiting.Gate != "" ||
		!strings.Contains(waiting.Reason, "等待") {
		t.Fatalf("waiting intents must not cooldown: %+v", waiting)
	}

	pausedTask, err := d.CreateTask("c3 paused intent", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(pausedTask.ID)
	pausedStore := d.Exploration(pausedTask.ExplorationID)
	pausedID, err := pausedStore.AddNode(db.KindIntent, map[string]any{
		"summary": "等待人工登录", "paused_reason": "等待验证码",
	}, 5, "paused", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if pausedID <= 0 {
		t.Fatal("paused intent not created")
	}
	paused, err := c3EndgameTool(t, pausedStore, pausedTask.ID, "planner", stalled).endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if paused.Recommendation != "continue" || paused.Gate != "" {
		t.Fatalf("paused intents must not cooldown: %+v", paused)
	}
}

// set_goals and a confirmed human dependency reset the stall clock: the new goal
// or approval is a fresh progress start, not the old task creation time.
func TestC3EndgameStallClockResetsOnNewGoalAndConfirmedDependency(t *testing.T) {
	d, goalTask := c3Task(t, "c3 stall goal reset")
	goalStore := d.Exploration(goalTask.ExplorationID)
	goalTool := c3EndgameTool(t, goalStore, goalTask.ID, "human", progressSummary(31, 0))
	beforeGoal, err := goalTool.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if beforeGoal.Recommendation != "cooldown" {
		t.Fatalf("fixture did not start stalled: %+v", beforeGoal)
	}
	res, err := goalTool.setGoals().Call(context.Background(), json.RawMessage(`{"text":"新增一个可验证目标"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("set_goals failed: %v %s", err, res.Flatten())
	}
	afterGoal, err := goalTool.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if afterGoal.Recommendation == "cooldown" || afterGoal.StalledMinutes > 1 {
		t.Fatalf("new goal did not reset the stall clock: %+v", afterGoal)
	}

	depTask, err := d.CreateTask("c3 stall dependency reset", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(depTask.ID)
	depStore := d.Exploration(depTask.ExplorationID)
	depID, _, err := depStore.AddIntentWithEdges(map[string]any{
		"summary": "等待人工确认的验证码步骤",
		"depends_on": []map[string]any{{
			"id": "human", "mode": db.IntentDependencyHuman, "refs": []string{"manual"},
		}},
	}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	depTool := c3EndgameTool(t, depStore, depTask.ID, "planner", progressSummary(31, 0))
	beforeDep, err := depTool.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if beforeDep.Recommendation != "cooldown" {
		t.Fatalf("dependency fixture did not start stalled: %+v", beforeDep)
	}
	if _, err := ConfirmIntentDependency(depStore, depTask.ID, depID, "human", "operator", "已人工确认"); err != nil {
		t.Fatalf("confirm dependency: %v", err)
	}
	afterDep, err := depTool.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if afterDep.Recommendation == "cooldown" || afterDep.StalledMinutes > 1 {
		t.Fatalf("confirmed dependency did not reset the stall clock: %+v", afterDep)
	}
}

// A continuation that omits phase must be judged by the inherited route phase.
func TestC3ContinuationGateUsesInheritedPhase(t *testing.T) {
	d, task := c3Task(t, "c3 continuation phase")
	store := d.Exploration(task.ExplorationID)
	ts := c3EndgameTool(t, store, task.ID, "planner", progressSummary(61, 2_000_000))

	cleanupID, _, err := store.AddIntentWithEdges(map[string]any{
		"summary": "收尾清理", "phase": "cleanup",
	}, 5, nil, "worker", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(cleanupID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.addOneIntent(intentItem{
		Summary:        "继续清理残留通道",
		ContinuationOf: json.RawMessage(strconv.FormatInt(cleanupID, 10)),
	}); err != nil {
		t.Fatalf("cleanup continuation without phase was rejected: %v", err)
	}

	reconID, _, err := store.AddIntentWithEdges(map[string]any{
		"summary": "侦察", "phase": "recon",
	}, 5, nil, "worker", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(reconID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.addOneIntent(intentItem{
		Summary:        "继续侦察",
		ContinuationOf: json.RawMessage(strconv.FormatInt(reconID, 10)),
	}); err == nil || !strings.Contains(err.Error(), "终局门禁") {
		t.Fatalf("recon continuation was not gated after inheritance: %v", err)
	}
}

// The planner projection must carry business_health and the route wait state.
func TestC3PlannerProjectionKeepsBusinessHealthAndRouteWait(t *testing.T) {
	d, task := c3Task(t, "c3 projection blocks")
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetProgressStore(&fakeProgressStore{summary: progressSummary(0, 0)})
	ts.SetBusinessHealthStore(d)

	target := "https://health.example.test/"
	if _, err := d.RecordBusinessHealthBaseline(task.ID, target, "default", map[string]any{"status": 200}, 10, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, target, "default", nil,
		map[string]any{"status": 500, "error": "upstream500"}, db.BusinessHealthAnomaly, "响应异常，需要复核", 12, nil); err != nil {
		t.Fatal(err)
	}
	retryID, _, err := store.AddIntentWithEdges(map[string]any{
		"summary": "退避中的方向", "retry_unix": time.Now().Add(time.Hour).Unix(),
	}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if retryID <= 0 {
		t.Fatal("retry intent not created")
	}

	out := ts.plannerOverviewData()
	health, ok := out["business_health"].(map[string]any)
	if !ok {
		t.Fatalf("business_health missing from planner projection: %#v", out["business_health"])
	}
	summary, ok := health["summary"].(db.BusinessHealthSummary)
	if !ok || summary.Anomaly != 1 || summary.UnreviewedAnomalies < 1 {
		t.Fatalf("business_health summary lost: %#v", health["summary"])
	}
	recent, _ := health["recent"].([]map[string]any)
	if len(recent) == 0 || recent[0]["status"] != db.BusinessHealthAnomaly {
		t.Fatalf("business_health affected signal missing: %#v", health["recent"])
	}

	routes, _ := out["routes"].([]map[string]any)
	var waitState string
	var waitUntil any
	for _, route := range routes {
		if route["route_id"] == nil {
			continue
		}
		if state, _ := route["wait_state"].(string); state != "" {
			waitState = state
			waitUntil = route["wait_until"]
		}
	}
	if waitState != RouteWaitRetry {
		t.Fatalf("route wait_state missing from compact planner routes: %#v", routes)
	}
	if waitUntil == nil {
		t.Fatalf("route wait_until missing: %#v", routes)
	}
}

func TestC3CompactPlannerRoutesKeepsWaitAndBudget(t *testing.T) {
	until := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	routes := []map[string]any{{
		"route_id": int64(7), "phase": "validation", "objective": "obj",
		"wait_state": RouteWaitHumanReview, "wait_reason": "等待审批", "wait_until": until,
		"budget_remaining": map[string]any{"tool_calls": map[string]int64{"remaining": 3}},
		"budget_exhausted": map[string]any{"dimension": "tool_calls", "used": 8, "limit": 8},
	}}
	compact := compactPlannerRoutes(routes)
	if len(compact) != 1 {
		t.Fatalf("compact routes = %#v", compact)
	}
	for _, key := range []string{"wait_state", "wait_reason", "wait_until", "budget_remaining", "budget_exhausted"} {
		if _, ok := compact[0][key]; !ok {
			t.Fatalf("compactPlannerRoutes lost %s: %#v", key, compact[0])
		}
	}
}

func TestC3CompactBusinessHealthSignalsKeepsCounts(t *testing.T) {
	summary := db.BusinessHealthSummary{Total: 9, Anomaly: 2, UnreviewedAnomalies: 2}
	block := map[string]any{
		"summary": summary,
		"recent": []map[string]any{
			{"target": strings.Repeat("t", 400), "check_name": "default", "status": db.BusinessHealthNormal},
			{"target": "https://shop.example.test/", "check_name": "default", "status": db.BusinessHealthAnomaly, "reason": strings.Repeat("r", 400)},
			{"target": "https://api.example.test/", "check_name": "default", "status": db.BusinessHealthProbeFail},
		},
	}
	compact := compactBusinessHealthSignals(block)
	gotSummary, ok := compact["summary"].(db.BusinessHealthSummary)
	if !ok || gotSummary.Anomaly != 2 || gotSummary.UnreviewedAnomalies != 2 {
		t.Fatalf("counts lost: %#v", compact["summary"])
	}
	recent, _ := compact["recent"].([]map[string]any)
	if len(recent) != 2 {
		t.Fatalf("affected signals = %#v", recent)
	}
	for _, item := range recent {
		if item["status"] == db.BusinessHealthNormal {
			t.Fatalf("normal signal must not survive trimming: %#v", recent)
		}
		if text, _ := item["target"].(string); len([]rune(text)) > 161 {
			t.Fatalf("target not capped: %d runes", len([]rune(text)))
		}
	}
}

// The planner tool set exposes the business-model tools and they carry the task
// context (a task-less instance would refuse with "需要任务上下文").
func TestC3PlannerToolsExposeBusinessHypotheses(t *testing.T) {
	d, task := c3Task(t, "c3 planner business tools")
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetApplicationModelStore(d)

	tools := map[string]bool{}
	for _, tool := range ts.PlannerTools() {
		tools[tool.Name()] = true
	}
	for _, name := range []string{"application_model_list", "business_hypotheses"} {
		if !tools[name] {
			t.Fatalf("PlannerTools missing %s: %#v", name, tools)
		}
	}
	for _, key := range []string{"application_model_list", "business_hypotheses"} {
		found := false
		for _, seed := range BuiltinToolSeeds() {
			if seed.Key != key {
				continue
			}
			found = true
			bound := false
			for _, agentKey := range seed.Agents {
				if agentKey == "planner" {
					bound = true
				}
			}
			if !bound {
				t.Fatalf("%s seed not bound to planner: %#v", key, seed.Agents)
			}
		}
		if !found {
			t.Fatalf("%s missing from BuiltinToolSeeds", key)
		}
	}

	if _, err := d.UpsertApplicationModel(db.ApplicationModelInput{
		TaskID: task.ID, Name: "shop",
		Objects: []db.ApplicationObject{{Name: "order", IDField: "id", OwnerField: "user_id"}},
		Endpoints: []db.ApplicationEndpoint{
			{Method: "GET", Path: "/orders/{id}", Object: "order"},
			{Method: "GET", Path: "/export/orders/{id}", Object: "order"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	var callTool = func(name string, body string) string {
		for _, tool := range ts.PlannerTools() {
			if tool.Name() != name {
				continue
			}
			res, err := tool.Call(context.Background(), json.RawMessage(body), nil)
			if err != nil || res.IsError {
				t.Fatalf("%s call failed: %v %s", name, err, res.Flatten())
			}
			return res.Flatten()
		}
		t.Fatalf("tool %s not found", name)
		return ""
	}
	listOut := callTool("application_model_list", `{}`)
	if !strings.Contains(listOut, `"name":"shop"`) {
		t.Fatalf("application_model_list output = %s", listOut)
	}
	hypOut := callTool("business_hypotheses", `{"application_model":"shop","kind":"all"}`)
	if !strings.Contains(hypOut, "candidates") || !strings.Contains(hypOut, "身份") {
		t.Fatalf("business_hypotheses output = %s", hypOut)
	}
}

// Local ledger / ingest tool results can never stand in for a target-observed
// result, while target-touching tools stay eligible.
func TestC3ActivityProofRejectsLocalLedgerTools(t *testing.T) {
	local := []string{
		"record_capability", "record_coverage", "channel_register", "channel_state",
		"application_model_set", "application_model_list", "business_hypotheses",
		"ingest_scan", "record_fact", "list_coverage", "capability_path", "duplicate_audit",
	}
	for _, tool := range local {
		activity := db.ProofActivity{Tool: tool, Input: "{}", Result: "HTTP/1.1200 OK\nall good"}
		if activitySupportsProof(activity) {
			t.Fatalf("local ledger tool %s supported a goal proof", tool)
		}
	}
	for _, tool := range []string{
		"http_request", "ssh_exec", "db_inspect", "net_probe", "tcp_send", "business_probe", "business_health",
	} {
		activity := db.ProofActivity{Tool: tool, Input: "{}", Result: "HTTP/1.1200 OK\nreal target data"}
		if !activitySupportsProof(activity) {
			t.Fatalf("target tool %s was rejected as proof", tool)
		}
	}
}

// A dimension attempted and blocked is its own state, not "untested"; exhausted
// and stopped attempts count as zero yield.
func TestC3DimensionCoverageReportsBlockedIntent(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	for _, add := range []struct {
		dimension string
		state     string
	}{
		{DimensionAuthz, "blocked"},
		{DimensionInjection, "exhausted"},
		{DimensionRCE, "stopped"},
	} {
		if _, err := f.store.AddNode(db.KindIntent, map[string]any{
			"summary": add.dimension + " " + add.state, "dimension": add.dimension,
		}, 5, add.state, "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	matrix := dimensionMatrix(t, f.ts)
	row := matrixRow(t, matrix, DimensionAuthz)
	if row == nil || row["status"] != "blocked" {
		t.Fatalf("authz row = %#v", row)
	}
	if blocked := matrixStrings(t, matrix, "blocked"); !matrixContains(blocked, DimensionAuthz) {
		t.Fatalf("blocked dimensions = %#v", blocked)
	}
	if untested := matrixStrings(t, matrix, "untested"); matrixContains(untested, DimensionAuthz) {
		t.Fatalf("blocked dimension still reported untested: %#v", untested)
	}
	zero := matrixStrings(t, matrix, "zero_yield")
	for _, d := range []string{DimensionInjection, DimensionRCE} {
		if !matrixContains(zero, d) {
			t.Fatalf("%s not in zero_yield: %#v", d, zero)
		}
		if row := matrixRow(t, matrix, d); row == nil || row["status"] != "zero_yield" {
			t.Fatalf("%s row = %#v", d, row)
		}
	}
}
