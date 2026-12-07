package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRenderPriorCheckpointRunHealth(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("run health handoff", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, _, err := store.AddIntentWithEdges(map[string]any{
		"summary": "long chain", "objective": "verify long chain", "path_phase": "validation",
	}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := db.CheckpointPayload(
		"previous run had no high-value output", "path_stage", "verify long chain", "validation",
		"run-1", "completed", intent, intent, nil, nil, nil, nil, nil, nil,
		db.RouteBudgetUsed{ToolCalls: 4},
		db.CheckpointRunHealth{
			ConsecutiveUnproductiveRuns: 2,
			LastProductiveAt:            "2026-12-06T01:02:03Z",
			ChannelFailureCount:         1,
			LastChannelFailure:          "通道故障：proxy reset",
			AutoContinuationCount:       3,
			HandoffNote:                 "优先换机制或引用新证据",
		},
	)
	cpID, err := store.AddNodeLinked(db.KindFact, payload, 0, "confirmed", "system", nil, intent, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentRouteProgress(intent, cpID, db.RouteBudgetUsed{ToolCalls: 4}, "2026-12-06T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(intent)
	if err != nil || node == nil {
		t.Fatalf("intent node: %+v err=%v", node, err)
	}
	block := renderPriorCheckpoint(store, node)
	for _, want := range []string{
		"运行状态", "最近有效产出 2026-12-06T01:02:03Z",
		"连续无产出 2 次", "通道故障 1 次", "自动续跳 3 次", "优先换机制或引用新证据",
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("checkpoint block missing %q:\n%s", want, block)
		}
	}
}

func TestRenderPriorCheckpointLegacyHealthMissing(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("legacy checkpoint handoff", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, _, err := store.AddIntentWithEdges(map[string]any{
		"summary": "legacy chain", "path_phase": "validation",
	}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	cpID, err := store.AddNodeLinked(db.KindFact, map[string]any{
		"fact_type": db.FactTypeCheckpoint, "summary": "legacy checkpoint",
		"route_id": intent, "intent_id": intent, "created_by_run": "run-legacy",
	}, 0, "confirmed", "system", nil, intent, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentRouteProgress(intent, cpID, db.RouteBudgetUsed{}, ""); err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(intent)
	if err != nil || node == nil {
		t.Fatalf("intent node: %+v err=%v", node, err)
	}
	block := renderPriorCheckpoint(store, node)
	if strings.Contains(block, "运行状态") || strings.Contains(block, "交接提示") {
		t.Fatalf("legacy checkpoint should not render run health:\n%s", block)
	}
	p := db.ParseFactPayload(node.Payload)
	if p.ConsecutiveUnproductiveRuns != 0 || p.LastProductiveAt != "" || p.AutoContinuationCount != 0 {
		t.Fatalf("legacy intent read non-zero health: %+v", p)
	}
}

func TestPlannerOverviewRunHealthAndPrompt(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("planner run health", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, _, err := store.AddIntentWithEdges(map[string]any{
		"summary": "route with handoff", "objective": "verify run health", "path_phase": "validation",
	}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := db.CheckpointPayload(
		"no high-value output", "path_stage", "verify run health", "validation",
		"run-1", "completed", intent, intent, nil, nil, nil, nil, nil, []string{"try another mechanism"},
		db.RouteBudgetUsed{},
		db.CheckpointRunHealth{
			ConsecutiveUnproductiveRuns: 2,
			LastProductiveAt:            "2026-12-05T10:00:00Z",
			ChannelFailureCount:         1,
			LastChannelFailure:          "通道故障：proxy reset",
			AutoContinuationCount:       9, // the live followup table must win
			HandoffNote:                 "下一棒换机制",
		},
	)
	if _, err := store.AddNodeLinked(db.KindFact, payload, 0, "confirmed", "system", nil, intent, db.RelYields); err != nil {
		t.Fatal(err)
	}
	findingNode, err := store.AddNodeLinked(db.KindFinding, map[string]any{
		"summary": "confirmed SSRF", "severity": "high",
	}, 0, "confirmed", "worker", nil, intent, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, findingNode, "ssrf", "SSRF", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		kind  string
		state string
	}{
		{"impact-proof", db.FindingFollowupQueued},
		{"lateral", db.FindingFollowupDone},
	} {
		if _, inserted, err := store.CreateFindingFollowup(db.FindingFollowup{
			TaskID: task.ID, FindingID: findingID, RouteID: intent,
			Kind: f.kind, State: f.state,
		}); err != nil || !inserted {
			t.Fatalf("create followup %s: inserted=%v err=%v", f.kind, inserted, err)
		}
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	data := ts.plannerOverviewData()
	routes, ok := data["routes"].([]map[string]any)
	if !ok || len(routes) != 1 {
		t.Fatalf("planner routes=%v", data["routes"])
	}
	runHealth, ok := routes[0]["run_health"].(map[string]any)
	if !ok {
		t.Fatalf("route missing run_health: %v", routes[0])
	}
	if got := runHealth["unproductive_runs"]; got != 2 {
		t.Fatalf("unproductive_runs=%v want 2", got)
	}
	if got := runHealth["last_productive_at"]; got != "2026-12-05T10:00:00Z" {
		t.Fatalf("last_productive_at=%v", got)
	}
	if got := runHealth["channel_failure"]; got != "通道故障：proxy reset" {
		t.Fatalf("channel_failure=%v", got)
	}
	if got := runHealth["auto_continuation_count"]; got != 2 {
		t.Fatalf("auto_continuation_count=%v want 2", got)
	}
	if got := runHealth["handoff_note"]; got != "下一棒换机制" {
		t.Fatalf("handoff_note=%v", got)
	}

	system := plannerSystem("goal", "", "")
	if !strings.Contains(system, "连续无产出时优先换机制或引用新证据") {
		t.Fatalf("planner fixed fragment missing run-health guidance")
	}
}
