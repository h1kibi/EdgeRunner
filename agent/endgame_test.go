package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type fakeProgressStore struct {
	summary db.TaskProgressSummary
	err     error
}

func (f *fakeProgressStore) TaskProgressSummary(int64) (db.TaskProgressSummary, error) {
	return f.summary, f.err
}

func progressSummary(stalled int, tokens int64) db.TaskProgressSummary {
	return db.TaskProgressSummary{
		StalledMinutes: stalled, PostProgressTokens: tokens,
		RecentProgressEvents: []db.TaskProgressEvent{}, ProviderHealth: []db.ProviderHealth{},
	}
}

func TestEndgameRecommendationThresholds(t *testing.T) {
	cases := []struct {
		name      string
		progress  db.TaskProgressSummary
		recommend string
		gate      string
	}{
		{"continue", progressSummary(10, 2_000_000), "continue", ""},
		{"settle hard spend", progressSummary(16, 5_000_000), "settle", "settle"},
		{"settle spend", progressSummary(61, 1_000_000), "settle", "settle"},
		{"cooldown spend", progressSummary(31, 250_000), "cooldown", "cleanup"},
		{"cooldown idle", progressSummary(31, 0), "cooldown", "cleanup"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := NewToolSet(nil, "planner")
			ts.SetTaskID(1)
			ts.SetProgressStore(&fakeProgressStore{summary: tc.progress})
			got, err := ts.endgameOverview()
			if err != nil {
				t.Fatal(err)
			}
			if got.Recommendation != tc.recommend || got.Gate != tc.gate {
				t.Fatalf("endgame = %+v, want %s/%s", got, tc.recommend, tc.gate)
			}
		})
	}
}

func TestEndgameSettlesOnPostProgressTokenWaste(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("endgame waste", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`INSERT INTO findings(task_id, severity, status, summary, created_at)
VALUES ($1, 'high', 'confirmed', 'last trusted progress', now() - interval '90 minutes')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO activity(exploration_id, kind, input_tokens, output_tokens, created_at)
VALUES ($1, 'result', 3000000, 3000000, now())`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetProgressStore(d)

	endgame, err := ts.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if endgame.Recommendation != "settle" || endgame.Gate != "settle" {
		t.Fatalf("endgame = %+v", endgame)
	}
	if endgame.PostProgressTokens < 5_000_000 || endgame.StalledMinutes < 15 {
		t.Fatalf("post-progress accounting = %+v", endgame)
	}
	if err := ts.endgameGate("recon"); err == nil {
		t.Fatal("settle gate allowed reconnaissance")
	}
	if err := ts.endgameGate("cleanup"); err != nil {
		t.Fatalf("settle gate rejected cleanup: %v", err)
	}
}

func TestEndgameLateBudgetAndProviderReason(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("endgame late", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	if _, err := store.AddIntent(map[string]any{"summary": "active"}, 0, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	ids, err := store.ListByKind(db.KindIntent, 10)
	if err != nil || len(ids) != 1 {
		t.Fatalf("intents = %+v err=%v", ids, err)
	}
	if err := store.SetIntentState(ids[0].ID, "running"); err != nil {
		t.Fatal(err)
	}
	openUntil := time.Now().UTC().Add(30 * time.Minute)
	summary := progressSummary(31, 100_000)
	summary.ProviderHealth = []db.ProviderHealth{{
		ProfileID: 4, Name: "provider-a", Model: "model-a", Fails: 2, Trips: 1,
		OpenUntil: &openUntil, LastError: strings.Repeat("429 ", 100),
	}}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetProgressStore(&fakeProgressStore{summary: summary})
	ts.SetBudgetProgress(func(context.Context) (float64, float64) { return 95, 100 })
	endgame, err := ts.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if endgame.Recommendation != "settle" || endgame.Gate != "settle" {
		t.Fatalf("late budget endgame = %+v", endgame)
	}
	if !strings.Contains(endgame.Reason, "供应商冷却") || !strings.Contains(endgame.Reason, "provider-a") {
		t.Fatalf("provider reason = %q", endgame.Reason)
	}
	compact := endgame.compact()
	providers, _ := compact["provider_health"].([]map[string]any)
	if len(providers) != 1 {
		t.Fatalf("compact providers = %#v", compact["provider_health"])
	}
	if text, _ := providers[0]["last_error"].(string); len([]rune(text)) > 161 {
		t.Fatalf("provider last_error not truncated: %d runes", len([]rune(text)))
	}
}

func TestEndgameGateAllowsOnlyCleanupPhases(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("endgame gate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetProgressStore(&fakeProgressStore{summary: progressSummary(61, 2_000_000)})

	for _, phase := range []string{"exploitation", "lateral", "objective", "recon", ""} {
		if _, err := ts.addOneIntent(intentItem{Summary: "blocked " + phase, Phase: phase}); err == nil ||
			!strings.Contains(err.Error(), "终局门禁") {
			t.Fatalf("phase %q was not gated: %v", phase, err)
		}
	}
	for _, phase := range []string{"cleanup", "evidence", "verification"} {
		if err := ts.endgameGate(phase); err != nil {
			t.Fatalf("settle gate rejected %q: %v", phase, err)
		}
	}
	if _, err := ts.addOneIntent(intentItem{Summary: "cleanup intent", Phase: "cleanup"}); err != nil {
		t.Fatalf("cleanup intent rejected: %v", err)
	}

	cooling := NewToolSet(store, "planner")
	cooling.SetTaskID(task.ID)
	cooling.SetProgressStore(&fakeProgressStore{summary: progressSummary(31, 0)})
	for _, phase := range []string{"exploitation", "lateral", "objective"} {
		if err := cooling.endgameGate(phase); err == nil {
			t.Fatalf("cooldown gate accepted %q", phase)
		}
	}
	if err := cooling.endgameGate("recon"); err != nil {
		t.Fatalf("cooldown gate rejected recon: %v", err)
	}
}

func TestEndgameNoProgressStoreKeepsBehavior(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(1)
	if err := ts.endgameGate("exploitation"); err != nil {
		t.Fatalf("no progress store gated intent: %v", err)
	}
	got, err := ts.endgameOverview()
	if err != nil || got.Recommendation != "continue" {
		t.Fatalf("no progress store endgame = %+v err=%v", got, err)
	}
}

func TestEndgameAllGoalsCompleteSettles(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("endgame goals", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "done"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetProgressStore(&fakeProgressStore{summary: progressSummary(0, 0)})
	endgame, err := ts.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if endgame.Recommendation != "settle" || endgame.Gate != "settle" ||
		!strings.Contains(endgame.Reason, "所有目标已完成") {
		t.Fatalf("all goals endgame = %+v", endgame)
	}
}

func TestEndgamePlatformTerminationSettles(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("endgame platform", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,summary) VALUES($1,'result',$2)`,
		task.ExplorationID, "平台返回 409 invalid_state"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetProgressStore(&fakeProgressStore{summary: progressSummary(0, 0)})
	endgame, err := ts.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if endgame.Recommendation != "settle" || endgame.Gate != "settle" ||
		!strings.Contains(endgame.Reason, "平台结束信号") {
		t.Fatalf("platform endgame = %+v", endgame)
	}

	targetTask, err := d.CreateTask("endgame target 409", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(targetTask.ID)
	targetStore := d.Exploration(targetTask.ExplorationID)
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,summary) VALUES($1,'tool_result',$2)`,
		targetTask.ExplorationID, "HTTP/1.1 409 invalid_state: target state conflict"); err != nil {
		t.Fatal(err)
	}
	targetTS := NewToolSet(targetStore, "planner")
	targetTS.SetTaskID(targetTask.ID)
	targetTS.SetProgressStore(&fakeProgressStore{summary: progressSummary(0, 0)})
	targetEndgame, err := targetTS.endgameOverview()
	if err != nil {
		t.Fatal(err)
	}
	if targetEndgame.Recommendation == "settle" {
		t.Fatalf("target 409 settled the task: %+v", targetEndgame)
	}
}

func TestPlannerOverviewIncludesEndgame(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("endgame overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetProgressStore(&fakeProgressStore{summary: progressSummary(31, 300_000)})
	out := ts.plannerOverviewData()
	block, ok := out["endgame"].(map[string]any)
	if !ok {
		t.Fatalf("endgame missing: %#v", out["endgame"])
	}
	if block["recommendation"] != "cooldown" || block["gate"] != "cleanup" {
		t.Fatalf("endgame block = %#v", block)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > plannerOverviewMaxBytes {
		t.Fatalf("planner overview = %d bytes, budget = %d", len(raw), plannerOverviewMaxBytes)
	}
}
