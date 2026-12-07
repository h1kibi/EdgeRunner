package db

import (
	"encoding/json"
	"testing"
)

func TestNormalizeGoalCriteriaAssignsStableIDs(t *testing.T) {
	criteria, err := NormalizeGoalCriteria([]GoalCriterion{
		{Text: "第一条"},
		{Text: "第二条"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(criteria) != 2 || criteria[0].ID != "c1" || criteria[1].ID != "c2" {
		t.Fatalf("criteria = %+v", criteria)
	}
	if _, err := NormalizeGoalCriteria([]GoalCriterion{{ID: "c1", Text: "a"}, {ID: "c1", Text: "b"}}); err == nil {
		t.Fatal("duplicate criterion id accepted")
	}
	var parsed []GoalCriterion
	if err := json.Unmarshal([]byte(`["第一条",{"id":"c2","text":"第二条"}]`), &parsed); err != nil {
		t.Fatal(err)
	}
	normalized, err := NormalizeGoalCriteria(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if normalized[0].ID != "c1" || normalized[1].ID != "c2" {
		t.Fatalf("normalized string criteria = %+v", normalized)
	}
}

func TestUpdateGoalPayloadPreservesAcceptanceStructure(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("goal edit", "preserve criteria", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{
		"text": "旧目标", "kind": GoalKindBounded,
		"criteria":         []GoalCriterion{{ID: "c1", Text: "验收条目"}},
		"criterion_proofs": map[string]int64{"c1": 42},
	}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateGoalPayload(goalID, "新目标", ""); err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(goalID)
	if err != nil || node == nil {
		t.Fatalf("read goal: %v", err)
	}
	state := ParseGoalState(node.Payload)
	if state.Text != "新目标" || state.Kind != GoalKindBounded || len(state.Criteria) != 1 || state.CriterionProofs["c1"] != 42 {
		t.Fatalf("edit lost acceptance structure: %+v", state)
	}
	if state.VulnClass != "" {
		t.Fatalf("empty vulnclass was not cleared: %q", state.VulnClass)
	}
}
