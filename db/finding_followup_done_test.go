package db

import "testing"

func TestIntentDoneMarksFollowupDone(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("followup done", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	finding, err := store.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID,
		VulnClass: "IDOR", Severity: "high", Summary: "order read",
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, _, err := store.AddIntentWithEdges(map[string]any{"summary": "followup target"}, 5, nil, "fixture", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, inserted, err := store.CreateFindingFollowup(FindingFollowup{
		TaskID: task.ID, FindingID: finding.FindingID, Kind: "data-export",
		State: FindingFollowupQueued, IntentID: intentID,
	}); err != nil || !inserted {
		t.Fatalf("create followup inserted=%v err=%v", inserted, err)
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.FindingFollowups(finding.FindingID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if rows[0].State != FindingFollowupDone {
		t.Fatalf("followup state = %q, want done", rows[0].State)
	}
}
