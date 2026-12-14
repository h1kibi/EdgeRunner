package db

import (
	"encoding/json"
	"testing"
	"time"
)

func TestScheduledIntentRetryLeavesFrontierUntilDue(t *testing.T) {
	d := notifyTestDB(t)
	task, err := d.CreateTask("intent retry", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(KindIntent, map[string]any{"summary": "retry me"}, 5, "open", "seed", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ClaimIntent(intentID, "worker"); err != nil || !ok {
		t.Fatalf("claim = %v err=%v", ok, err)
	}
	if ok, err := store.ScheduleIntentRetry(intentID, time.Now().Add(time.Hour), 1); err != nil || !ok {
		t.Fatalf("schedule = %v err=%v", ok, err)
	}
	frontier, err := store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range frontier {
		if node.ID == intentID {
			t.Fatalf("future retry appeared in frontier: %+v", node)
		}
	}
	if _, err := d.Exec(`UPDATE exploration_nodes
SET payload=jsonb_set(payload, '{retry_unix}', to_jsonb(0::bigint), true) WHERE id=$1`, intentID); err != nil {
		t.Fatal(err)
	}
	frontier, err = store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, node := range frontier {
		if node.ID == intentID {
			found = true
			if intentRetryCount(node) != 1 {
				t.Fatalf("retry attempts = %d", intentRetryCount(node))
			}
		}
	}
	if !found {
		t.Fatal("due retry did not return to frontier")
	}
}

func intentRetryCount(node *Node) int {
	var payload struct {
		RetryAttempts int `json:"retry_attempts"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		return -1
	}
	return payload.RetryAttempts
}
