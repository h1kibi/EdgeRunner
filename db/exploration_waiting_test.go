package db

import (
	"testing"
	"time"
)

func waitingTestStore(t *testing.T) *ExplorationStore {
	t.Helper()
	d := notifyTestDB(t)
	task, err := d.CreateTask("waiting intents", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d.Exploration(task.ExplorationID)
}

func TestWaitingIntentsRespectRetryAndDependencyGates(t *testing.T) {
	store := waitingTestStore(t)
	normalID, err := store.AddNode(KindIntent, map[string]any{"summary": "claimable"}, 7, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if waiting, err := store.CountWaitingIntents(); err != nil || waiting != 0 {
		t.Fatalf("waiting without waits = %d err=%v", waiting, err)
	}

	retryID, err := store.AddNode(KindIntent, map[string]any{
		"summary": "retry backoff", "retry_unix": time.Now().Add(time.Hour).Unix(),
	}, 8, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	dependencyID, err := store.AddNode(KindIntent, map[string]any{
		"summary": "dependency wait", "dependency_wait_until_unix": time.Now().Add(time.Hour).Unix(),
	}, 9, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	expiredID, err := store.AddNode(KindIntent, map[string]any{
		"summary": "expired retry", "retry_unix": time.Now().Add(-time.Hour).Unix(),
	}, 10, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddNode(KindIntent, map[string]any{
		"summary": "running with retry", "retry_unix": time.Now().Add(time.Hour).Unix(),
	}, 10, "running", "fixture", nil); err != nil {
		t.Fatal(err)
	}

	total, err := store.CountOpenIntents()
	if err != nil || total != 4 {
		t.Fatalf("open count = %d err=%v", total, err)
	}
	waiting, err := store.CountWaitingIntents()
	if err != nil || waiting != 2 {
		t.Fatalf("waiting count = %d err=%v", waiting, err)
	}
	list, err := store.ListWaitingIntents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ID != dependencyID || list[1].ID != retryID {
		t.Fatalf("waiting order = %+v", list)
	}

	frontier, err := store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, node := range frontier {
		seen[node.ID] = true
	}
	if seen[retryID] || seen[dependencyID] {
		t.Fatalf("waiting intents leaked into claimable frontier: %+v", frontier)
	}
	if !seen[normalID] || !seen[expiredID] {
		t.Fatalf("claimable intents missing from frontier: %+v", frontier)
	}

	if err := store.UpdateIntentPayloadFields(retryID, map[string]any{"retry_unix": 0}); err != nil {
		t.Fatal(err)
	}
	waiting, err = store.CountWaitingIntents()
	if err != nil || waiting != 1 {
		t.Fatalf("waiting after retry expiry = %d err=%v", waiting, err)
	}
	list, err = store.ListWaitingIntents(10)
	if err != nil || len(list) != 1 || list[0].ID != dependencyID {
		t.Fatalf("waiting after retry expiry = %+v err=%v", list, err)
	}
}

func TestListWaitingIntentsLimitAndOrder(t *testing.T) {
	store := waitingTestStore(t)
	want := make([]int64, 0, 4)
	for _, priority := range []int{1, 5, 9, 3} {
		id, err := store.AddNode(KindIntent, map[string]any{
			"summary": "waiting", "retry_unix": time.Now().Add(time.Hour).Unix(),
		}, priority, "open", "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, id)
	}
	// 优先级顺序：9(id=want[2])、5(want[1])、3(want[3])、1(want[0])。
	limited, err := store.ListWaitingIntents(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 || limited[0].ID != want[2] || limited[1].ID != want[1] {
		t.Fatalf("limited waiting list = %+v", limited)
	}
	all, err := store.ListWaitingIntents(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 {
		t.Fatalf("default limit returned %d intents", len(all))
	}
	for i, id := range []int64{want[2], want[1], want[3], want[0]} {
		if all[i].ID != id {
			t.Fatalf("waiting order[%d] = %d, want %d", i, all[i].ID, id)
		}
	}
	count, err := store.CountWaitingIntents()
	if err != nil || count != 4 {
		t.Fatalf("waiting count = %d err=%v", count, err)
	}
}
