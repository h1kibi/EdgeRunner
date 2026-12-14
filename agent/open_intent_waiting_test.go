package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestOpenIntentCapErrorNamesWaitingIntents(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("waiting cap", "test waiting intents", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	store := d.Exploration(task.ExplorationID)
	retryID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary": "retry direction", "retry_unix": time.Now().Add(time.Hour).Unix(),
	}, 5, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	dependencyID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary": "dependency direction", "dependency_wait_until_unix": time.Now().Add(time.Hour).Unix(),
	}, 9, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(store, "planner")
	tools.openIntentCap = 1
	msg, err := tools.openIntentCapError(1)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"上限", fmt.Sprintf("#%d", dependencyID), fmt.Sprintf("#%d", retryID), "等待中"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("cap error %q missing %q", msg, want)
		}
	}
	if strings.Contains(msg, "队列由其他来源占用") {
		t.Fatalf("waiting Planner intents misreported as other origins: %s", msg)
	}
	if dependencyAt, retryAt := strings.Index(msg, fmt.Sprintf("#%d", dependencyID)), strings.Index(msg, fmt.Sprintf("#%d", retryID)); dependencyAt > retryAt {
		t.Fatalf("cap error not ordered by priority: %s", msg)
	}
}
