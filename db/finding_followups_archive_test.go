package db

import (
	"path/filepath"
	"testing"
)

func TestFindingFollowupsArchiveRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, dropTable := range []bool{false, true} {
		name := "present"
		if dropTable {
			name = "legacy_missing"
		}
		t.Run(name, func(t *testing.T) {
			task, err := d.CreateTask("followup archive", "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
				_ = d.DeleteTask(task.ID)
			}()
			store := d.Exploration(task.ExplorationID)
			finding, err := store.RecordFinding(t.Context(), RecordFindingInput{
				TaskID: task.ID, ExplorationID: task.ExplorationID,
				VulnClass: "SQL Injection", Severity: "high", Summary: "rows disclosed",
			})
			if err != nil {
				t.Fatal(err)
			}
			intentID, _, err := store.AddIntentWithEdges(map[string]any{"summary": "followup target"}, 5, nil, "fixture", 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, inserted, err := store.CreateFindingFollowup(FindingFollowup{
				TaskID: task.ID, FindingID: finding.FindingID, RouteID: intentID,
				Kind: "data-export", State: FindingFollowupQueued, IntentID: intentID,
				Reason: "archive fixture",
			}); err != nil || !inserted {
				t.Fatalf("create followup inserted=%v err=%v", inserted, err)
			}
			if err := d.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
			archive, err := d.QueueTaskArchive(task.ID, testArchiveLabels)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			snapshot, err := d.SnapshotTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantCount := int64(1)
			if rawRowCount(snapshot.Tables["finding_followups"]) != wantCount {
				t.Fatalf("snapshot rows = %d", rawRowCount(snapshot.Tables["finding_followups"]))
			}
			if dropTable {
				delete(snapshot.Tables, "finding_followups")
				wantCount = 0
			}
			if err := d.CompleteTaskArchive(archive.ID, snapshot, filepath.Join(t.TempDir(), "followup-test.tar.zst"), "fixture", 1, 1); err != nil {
				t.Fatal(err)
			}
			if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
				t.Fatal(err)
			}
			rows, err := d.FindingFollowups(finding.FindingID)
			if err != nil {
				t.Fatal(err)
			}
			if int64(len(rows)) != wantCount {
				t.Fatalf("restored rows = %d, want %d", len(rows), wantCount)
			}
			if wantCount == 1 {
				row := rows[0]
				if row.Kind != "data-export" || row.State != FindingFollowupQueued || row.IntentID != intentID || row.Reason != "archive fixture" {
					t.Fatalf("restored followup = %+v", row)
				}
			}
		})
	}
}
