package db

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPromoteOverdueCredentialReviews(t *testing.T) {
	d := notifyTestDB(t)
	task, err := d.CreateTask("credential review sweep", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	old, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "old",
		SecretCipher: []byte{1}, SecretHash: "old-review-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials SET created_at=now()-interval '2 hours' WHERE id=$1`, old.ID); err != nil {
		t.Fatal(err)
	}
	recent, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "recent",
		SecretCipher: []byte{1}, SecretHash: "recent-review-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SeedCredentialUntested(task.ID, old.ID, "10.10.0.1", 22, "ssh"); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedCredentialUntested(task.ID, recent.ID, "10.10.0.2", 22, "ssh"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PromoteOverdueCredentialReviews(time.Now()); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	byCredential := map[int64]string{}
	for _, row := range rows {
		byCredential[row.CredentialID] = row.Status
	}
	if byCredential[old.ID] != AttemptNeedsReview {
		t.Fatalf("old credential status = %q", byCredential[old.ID])
	}
	if byCredential[recent.ID] != AttemptUntested {
		t.Fatalf("recent credential status = %q", byCredential[recent.ID])
	}
}

func TestNormalizeReproductionDropsEmptyStepsAndValidatesRefs(t *testing.T) {
	rep, err := NormalizeReproduction(&Reproduction{
		EntryPoint:    "GET /api/orders?user_id=2",
		Prerequisites: []string{" 已登录 ", ""},
		Steps: []ReproductionStep{
			{},
			{Request: "GET /api/orders?user_id=2 HTTP/1.1", Response: "HTTP/1.1 200 OK", Expected: "返回他人订单", Proves: "越权读取", EvidenceRefs: []string{"traffic:abc", "traffic:abc"}, TrafficID: "abc"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Steps) != 1 || len(rep.Prerequisites) != 1 || rep.Prerequisites[0] != "已登录" {
		t.Fatalf("normalized reproduction = %+v", rep)
	}
	if len(rep.Steps[0].EvidenceRefs) != 1 || rep.Steps[0].EvidenceRefs[0] != "traffic:abc" {
		t.Fatalf("evidence refs = %v", rep.Steps[0].EvidenceRefs)
	}
	if rep.Steps[0].EvidenceStatus != ReproductionEvidenceUnverified {
		t.Fatalf("status = %q", rep.Steps[0].EvidenceStatus)
	}
	if rep.Status() != ReproductionComplete {
		t.Fatalf("status = %q", rep.Status())
	}
	rep.Provenance = "auto_from_activity；历史活动摘要"
	if rep.Status() != ReproductionIncomplete {
		t.Fatalf("historical activity summary marked complete: %+v", rep)
	}

	missingEntry := &Reproduction{Steps: []ReproductionStep{{Request: "GET /"}}}
	if _, err := NormalizeReproduction(missingEntry); err == nil || !strings.Contains(err.Error(), "entry_point") {
		t.Fatalf("missing entry_point accepted: %v", err)
	}
	badRef := &Reproduction{EntryPoint: "GET /", Steps: []ReproductionStep{{Request: "GET /", EvidenceRefs: []string{"bogus"}}}}
	if _, err := NormalizeReproduction(badRef); err == nil || !strings.Contains(err.Error(), "evidence_refs") {
		t.Fatalf("invalid evidence ref accepted: %v", err)
	}
	tooMany := &Reproduction{EntryPoint: "GET /"}
	for range reproductionStepLimit + 1 {
		tooMany.Steps = append(tooMany.Steps, ReproductionStep{Request: "GET /"})
	}
	if _, err := NormalizeReproduction(tooMany); err == nil || !strings.Contains(err.Error(), "最多") {
		t.Fatalf("too many steps accepted: %v", err)
	}
}

func TestFindingReproductionArchiveRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("reproduction archive round trip", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		d.DeleteTask(task.ID)
	}()
	want := &Reproduction{
		EntryPoint:    "GET /api/orders?user_id=2",
		Prerequisites: []string{"已登录普通用户身份 A"},
		Steps: []ReproductionStep{{
			Request:      "GET /api/orders?user_id=2 HTTP/1.1",
			Response:     "HTTP/1.1 200 OK\n\n[{\"id\":2}]",
			Expected:     "返回另一用户的订单",
			Proves:       "L3 越权读取",
			EvidenceRefs: []string{"activity:3"},
			TrafficID:    "abc123",
		}},
		Provenance: "由 report_finding 上报者提供",
	}
	recorded, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "IDOR", Severity: "high",
		Summary: "订单越权", Evidence: "fixture output", Reproduction: want,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID, testArchiveLabels)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.CompleteTaskArchive(archive.ID, snapshot, filepath.Join(t.TempDir(), "reproduction-test.tar.zst"), "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetFinding(recorded.FindingID)
	if err != nil || got == nil {
		t.Fatalf("finding %d: %+v err=%v", recorded.FindingID, got, err)
	}
	if got.Reproduction.EntryPoint != want.EntryPoint || len(got.Reproduction.Steps) != 1 {
		t.Fatalf("reproduction lost: %+v", got.Reproduction)
	}
	if got.Reproduction.Steps[0].Response != want.Steps[0].Response || got.Reproduction.Steps[0].TrafficID != "abc123" {
		t.Fatalf("reproduction step changed: %+v", got.Reproduction.Steps[0])
	}
}
