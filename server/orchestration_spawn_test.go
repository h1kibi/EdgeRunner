package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// spawn_task stays registered so callers receive the disabled reason instead of
// an unknown-tool error, but every shape of input is refused without creating a
// task. A valid caller identity and matching parent must not reopen the path.
func TestSpawnTaskDisabledDoesNotCreateTask(t *testing.T) {
	parent := &Task{ID: "7"}
	m := &Manager{tasks: map[string]*Task{"7": parent}}
	s := &Server{m: m}

	var tool = s.toolSpawnTask()
	for _, registered := range s.orchestrationTools() {
		if registered.Name() == "spawn_task" {
			tool = registered
			break
		}
	}
	if tool.Name() != "spawn_task" {
		t.Fatal("spawn_task is not registered in the orchestration tool set")
	}

	cases := []struct {
		name  string
		ctx   context.Context
		input map[string]any
	}{
		{
			name: "valid caller and parent",
			ctx:  agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7}),
			input: map[string]any{
				"description": "child", "goal": "must not be created", "parent_ref": "7",
				"source_task_ids": []string{"7"}, "timeout_seconds": 60,
				"seed_first_intent": true,
			},
		},
		{
			name:  "missing identity and parent",
			ctx:   context.Background(),
			input: map[string]any{"description": "child", "goal": "must not be created"},
		},
		{name: "empty input", ctx: context.Background(), input: map[string]any{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tool.Call(tc.ctx, raw, nil)
			if err != nil {
				t.Fatalf("spawn_task call: %v", err)
			}
			if !res.IsError {
				t.Fatalf("spawn_task accepted input: %s", res.Flatten())
			}
			if !strings.Contains(res.Flatten(), "授权继承不可用") {
				t.Fatalf("error does not explain disabled inheritance: %s", res.Flatten())
			}
			if len(m.tasks) != 1 {
				t.Fatalf("spawn_task changed the task set: %d tasks", len(m.tasks))
			}
			if got, ok := m.tasks["7"]; !ok || got != parent {
				t.Fatalf("spawn_task replaced the parent task: %+v", got)
			}
		})
	}
}
