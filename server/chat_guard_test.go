package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestChatGuardForContextUsesTaskGuard(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("chat guard context", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	s := &Server{m: m}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	if got := s.chatGuardForContext(ctx); got != task.Guard {
		t.Fatal("task-scoped chat did not use the task guard")
	}

	missing := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID + 1_000_000})
	g := s.chatGuardForContext(missing)
	if blocked, message, _ := g.Hooks().PreToolUse(missing, "Bash", []byte(`{"command":"id"}`)); !blocked {
		t.Fatalf("missing task guard did not fail closed: %s", message)
	}
}
