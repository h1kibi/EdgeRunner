package db

import "testing"

func TestTargetClosureLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("target closure", "closure lifecycle", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	if err := store.CloseTarget(task.ID, "10.0.0.5", "exhausted"); err != nil {
		t.Fatal(err)
	}
	closed, reason, err := store.TargetClosed(task.ID, "10.0.0.5")
	if err != nil || !closed || reason != "exhausted" {
		t.Fatalf("closed=%v reason=%q err=%v", closed, reason, err)
	}
	if err := store.CloseTarget(task.ID, "10.0.0.5", "no viable credentials"); err != nil {
		t.Fatal(err)
	}
	closed, reason, err = store.TargetClosed(task.ID, "10.0.0.5")
	if err != nil || !closed || reason != "no viable credentials" {
		t.Fatalf("duplicate close did not update reason: closed=%v reason=%q err=%v", closed, reason, err)
	}
	list, err := store.ListClosedTargets(task.ID)
	if err != nil || len(list) != 1 || list[0].TargetKey != "10.0.0.5" {
		t.Fatalf("list=%+v err=%v", list, err)
	}

	if err := store.ReopenTarget(task.ID, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	closed, reason, err = store.TargetClosed(task.ID, "10.0.0.5")
	if err != nil || closed || reason != "" {
		t.Fatalf("reopen left a closure: closed=%v reason=%q err=%v", closed, reason, err)
	}
	if err := store.ReopenTarget(task.ID, "10.0.0.5"); err != nil {
		t.Fatalf("reopening an open target failed: %v", err)
	}
}

func TestTargetClosureCascadesWithTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("target closure cascade", "closure cascade", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if err := store.CloseTarget(task.ID, "10.0.0.6", "done"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM target_closures WHERE task_id=$1`, task.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("task deletion left %d closure rows", count)
	}
}
