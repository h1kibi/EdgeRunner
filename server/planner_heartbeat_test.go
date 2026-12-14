package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 心跳规划只有在所有槽位满载、前沿仍有排队意图、Watchdog 开启且没有待处理
// 事件时才是空转。任一条件不满足都必须保留这一轮唤醒。
func TestShouldSkipIdleHeartbeat(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("heartbeat skip", "keep probing", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if _, err := task.Store.AddGoal(map[string]any{"text": "完成探测目标"}, "human"); err != nil {
		t.Fatal(err)
	}
	runningID, err := task.Store.AddIntent(map[string]any{"summary": "running probe"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	openID, err := task.Store.AddIntent(map[string]any{"summary": "queued probe"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(runningID, "running"); err != nil {
		t.Fatal(err)
	}

	prev, had, err := m.pg.GetSetting(settingWatchdogEnabled)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = m.pg.SetSetting(settingWatchdogEnabled, prev)
			return
		}
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWatchdogEnabled)
	})
	if err := m.pg.SetSetting(settingWatchdogEnabled, "true"); err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	e.registerTaskRoutines(context.Background(), task.ID, 0)
	e.setTaskWorkerCount(task.ID, 1)

	if !e.shouldSkipIdleHeartbeat(task) {
		t.Fatal("full frontier with no pending trigger was not skipped")
	}

	if err := m.pg.SetSetting(settingWatchdogEnabled, "false"); err != nil {
		t.Fatal(err)
	}
	if e.shouldSkipIdleHeartbeat(task) {
		t.Fatal("heartbeat skipped while Watchdog was disabled")
	}
	if err := m.pg.SetSetting(settingWatchdogEnabled, "true"); err != nil {
		t.Fatal(err)
	}

	e.setTaskWorkerCount(task.ID, 2)
	if e.shouldSkipIdleHeartbeat(task) {
		t.Fatal("heartbeat skipped while a worker slot was free")
	}
	e.setTaskWorkerCount(task.ID, 1)

	if err := task.Store.SetIntentState(openID, "done"); err != nil {
		t.Fatal(err)
	}
	if e.shouldSkipIdleHeartbeat(task) {
		t.Fatal("heartbeat skipped while the frontier had no queued intent")
	}
	if err := task.Store.SetIntentState(openID, "open"); err != nil {
		t.Fatal(err)
	}

	task.NotifyFinding(runningID, "模拟待消费的发现事件")
	if e.shouldSkipIdleHeartbeat(task) {
		t.Fatal("heartbeat skipped while a trigger was waiting")
	}
	task.drainTriggers()
}

// max_concurrency from a running task's ProgramProfile is read on every count,
// so a policy edit changes both worker claims and the planner's derived caps
// without restarting the task.
func TestTaskWorkerCountAppliesLiveProgramPolicy(t *testing.T) {
	m := &Manager{tasks: map[string]*Task{}}
	task := &Task{ID: "7", ProgramProfile: db.ProgramProfile{MaxConcurrency: 1}}
	m.tasks["7"] = task
	e := NewEngine(m)
	e.registerTaskRoutines(context.Background(), "7", 0)
	e.setTaskWorkerCount("7", 3)

	if got := e.TaskWorkerCount("7"); got != 1 {
		t.Fatalf("worker count = %d, want live limit 1", got)
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.ProgramProfile = db.ProgramProfile{MaxConcurrency: 2}
	})
	if got := e.TaskWorkerCount("7"); got != 2 {
		t.Fatalf("worker count = %d, want raised limit 2", got)
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.ProgramProfile = db.ProgramProfile{}
	})
	if got := e.TaskWorkerCount("7"); got != 3 {
		t.Fatalf("worker count = %d, want goroutine count 3 after limit removed", got)
	}
}
