package db

import (
	"context"
	"testing"
)

func TestBackfillFindingCasesGroupsHistoricalRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	task, err := d.CreateTask("case backfill", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM finding_cases WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		d.Close()
	})
	store := d.Exploration(task.ExplorationID)
	rep := &Reproduction{EntryPoint: "GET /api/orders?user_id=2", Steps: []ReproductionStep{{Request: "GET /api/orders?user_id=2", Expected: "other order"}}}
	a, err := store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "IDOR", Name: "order A", Severity: "high", Summary: "order A",
		Evidence: "observed", Reproduction: rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "IDOR", Name: "order B", Severity: "high", Summary: "order B",
		Evidence: "observed", Reproduction: rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.CaseID == 0 || a.CaseID != b.CaseID {
		t.Fatalf("new findings not grouped: a=%d b=%d", a.CaseID, b.CaseID)
	}
	// Simulate rows written before finding_cases existed.
	if _, err := d.Exec(`UPDATE findings SET case_id=NULL WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	n, err := d.BackfillFindingCases(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("backfilled=%d, want 2", n)
	}
	var c1, c2 int64
	if err := d.QueryRow(`SELECT case_id FROM findings WHERE id=$1`, a.FindingID).Scan(&c1); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT case_id FROM findings WHERE id=$1`, b.FindingID).Scan(&c2); err != nil {
		t.Fatal(err)
	}
	if c1 == 0 || c1 != c2 {
		t.Fatalf("backfill case ids = %d/%d", c1, c2)
	}
}
