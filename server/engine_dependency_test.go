package server

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestClaimNextSkipsIntentWithUnsatisfiedDependencies(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("dependency claim", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "upstream goal"}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary": "downstream work",
		"depends_on": []db.IntentDependencyGroup{{
			ID: "upstream", Mode: db.IntentDependencyAll,
			Refs: []string{"goal:" + strconv.FormatInt(goalID, 10)},
		}},
	}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{m: &Manager{pg: d}, now: time.Now}
	taskView := &Task{ID: strconv.FormatInt(task.ID, 10), Store: store}
	if claimed := e.claimNext(taskView, "worker-test"); claimed != nil {
		t.Fatalf("claimed intent with unmet dependency: %+v", claimed)
	}
	node, err := store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if node.State != "open" {
		t.Fatalf("intent state = %q", node.State)
	}
	var payload struct {
		DependencyStatus    db.IntentDependencyStatus `json:"dependency_status"`
		DependencyWaitUntil int64                     `json:"dependency_wait_until_unix"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.DependencyStatus.State != db.IntentDependencyUnmet {
		t.Fatalf("stored dependency state = %+v", payload.DependencyStatus)
	}
	if payload.DependencyWaitUntil <= time.Now().Unix() {
		t.Fatalf("dependency wait not scheduled: %d", payload.DependencyWaitUntil)
	}

	if err := store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateIntentPayloadFields(intentID, map[string]any{"dependency_wait_until_unix": 0}); err != nil {
		t.Fatal(err)
	}
	claimed := e.claimNext(taskView, "worker-test")
	if claimed == nil || claimed.ID != intentID {
		t.Fatalf("claimed = %+v, want intent %d", claimed, intentID)
	}
}
