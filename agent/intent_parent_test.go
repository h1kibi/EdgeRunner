package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAddIntentResolvesCheckpointParentToSourceIntent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("checkpoint parent", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	source, err := store.AddIntent(map[string]any{"summary": "source route"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(source, "done"); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := store.AddNodeLinked(db.KindFact, db.CheckpointPayload(
		"source checkpoint", "path_stage", "objective", "validation", "run-1", "completed",
		source, source, nil, nil, nil, nil, nil, nil, db.RouteBudgetUsed{ToolCalls: 1},
	), 0, "confirmed", "system", nil, source, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	id, err := ts.addOneIntent(intentItem{
		ParentIDs: []json.RawMessage{json.RawMessage(itoa(checkpoint))},
		Effort:    db.EffortStandard,
	})
	if err != nil {
		t.Fatalf("checkpoint parent rejected: %v", err)
	}
	node, err := store.GetNodeWithSources(id)
	if err != nil || node == nil {
		t.Fatal(err)
	}
	if got := db.ParseIntentRoute(node).RouteID; got != source {
		t.Fatalf("resolved route = %d want %d", got, source)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if v, _ := payload["continuation_of"].(float64); int64(v) != source {
		t.Fatalf("continuation_of = %v want %d", payload["continuation_of"], source)
	}
	if summary, _ := payload["summary"].(string); summary == "" {
		t.Fatal("summary was not synthesized for the resolved continuation")
	}
}
