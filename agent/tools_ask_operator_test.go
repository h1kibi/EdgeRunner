package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAskOperatorRecordsNeedHumanHandoff(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("ask operator", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "login flow"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetOwnerNode(intentID)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, IntentID: intentID})

	if res, err := ts.askOperator().Call(ctx, json.RawMessage(`{}`), nil); err != nil || !res.IsError {
		t.Fatalf("empty question result err=%v res=%s", err, res.Flatten())
	}
	res, err := ts.askOperator().Call(ctx, json.RawMessage(`{"question":"需要短信验证码","detail":"/login 提交后要求 OTP","target_host":"app.example.test"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ask_operator err=%v res=%s", err, res.Flatten())
	}
	if !ts.Writes().HumanNeeded {
		t.Fatal("ask_operator did not raise HumanNeeded")
	}
	text := res.Flatten()
	if !strings.Contains(text, `"need_human":true`) || !strings.Contains(text, `"asked":true`) {
		t.Fatalf("ask_operator result=%s", text)
	}
	facts, err := store.ListByKind("fact", 10)
	if err != nil {
		t.Fatal(err)
	}
	var asked *db.Node
	for _, fact := range facts {
		var payload map[string]any
		if json.Unmarshal(fact.Payload, &payload) == nil && payload["need_human"] == true {
			asked = fact
			break
		}
	}
	if asked == nil {
		t.Fatalf("need_human fact missing among %d facts", len(facts))
	}
	var payload map[string]any
	if err := json.Unmarshal(asked.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["summary"] != "需要短信验证码" || payload["target_host"] != "app.example.test" {
		t.Fatalf("fact payload=%v", payload)
	}
	if !strings.Contains(string(asked.Payload), "/login 提交后要求 OTP") {
		t.Fatalf("detail missing: %s", asked.Payload)
	}
}

func TestAskOperatorNeedsTaskContext(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	res, err := ts.askOperator().Call(context.Background(), json.RawMessage(`{"question":"need help"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("taskless ask_operator err=%v res=%s", err, res.Flatten())
	}
}
