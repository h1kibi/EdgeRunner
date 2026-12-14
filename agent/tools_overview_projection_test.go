package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestGraphOverviewFactsTotalIsExactBeyondWindow(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("facts total", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	before, err := store.CountByKind(db.KindFact)
	if err != nil {
		t.Fatal(err)
	}
	const addedFacts = 1005
	for range addedFacts {
		if _, err := store.AddNode(db.KindFact, map[string]any{
			"fact_type": db.FactTypeObservation, "summary": "observation",
		}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	out := ts.graphOverviewData()
	if got := out["facts"]; got != before-1+addedFacts {
		t.Fatalf("facts = %v, want exact %d", got, before-1+addedFacts)
	}
	if got := out["facts_in_window"]; got != 1000 {
		t.Fatalf("facts_in_window = %v, want 1000", got)
	}
	if got := out["facts_truncated"]; got != true {
		t.Fatalf("facts_truncated = %v, want true", got)
	}
}

func TestMinimalPlannerOverviewUsesFrontierTotalForOpenIntents(t *testing.T) {
	full := map[string]any{
		"task":  map[string]any{"id": int64(7), "status": "running", "goal": "fixture"},
		"goals": []map[string]any{},
		"hints": []map[string]any{},
		"open_intents": []map[string]any{
			{"id": int64(1), "state": "open", "summary": "a"},
			{"id": int64(2), "state": "open", "summary": "b"},
			{"id": int64(3), "state": "open", "summary": "c"},
		},
		"running_intents": []map[string]any{},
		"frontier_open":   7,
	}
	out := minimalPlannerOverview(full, plannerOverviewMaxBytes)
	counts, ok := out["counts"].(map[string]any)
	if !ok {
		t.Fatalf("minimal projection has no counts: %#v", out)
	}
	if counts["open_intents_total"] != 7 {
		t.Fatalf("open_intents_total = %v, want frontier_open 7", counts["open_intents_total"])
	}
	if counts["open_intents_returned"] != 3 {
		t.Fatalf("open_intents_returned = %v, want 3", counts["open_intents_returned"])
	}
}

func TestGraphOverviewKeepsScopeOnlyAtTopLevel(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scope projection", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "subdomain", "scope.example", "test fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())

	out := ts.graphOverviewData()
	scope, ok := out["scope"].([]map[string]any)
	if !ok || len(scope) != 1 {
		t.Fatalf("top-level scope = %#v", out["scope"])
	}
	cov, _ := out["coverage"].(map[string]any)
	if _, duplicated := cov["scope"]; duplicated {
		t.Fatalf("coverage still carries scope: %#v", cov)
	}
}
