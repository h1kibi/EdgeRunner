package agent

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestGraphOverviewExposesRunningIntentTiming(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("timing overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	id, err := store.AddIntent(map[string]any{"summary": "timing fixture"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := store.ClaimIntent(id, "worker"); err != nil || !claimed {
		t.Fatalf("claim = %v err=%v", claimed, err)
	}
	time.Sleep(30 * time.Millisecond)

	ts := NewToolSet(store, "planner")
	data := ts.plannerOverviewData()
	running, _ := data["running_intents"].([]map[string]any)
	found := false
	for _, item := range running {
		if item["id"] != id {
			continue
		}
		found = true
		timing, ok := item["timing"].(db.IntentPhaseTiming)
		if !ok || !timing.Segmentable || timing.CurrentPhase != db.IntentPhaseActive || timing.ActiveMS <= 0 {
			t.Fatalf("running timing = %+v ok=%v", item["timing"], ok)
		}
	}
	if !found {
		t.Fatalf("running_intents missing %d: %+v", id, running)
	}
}
