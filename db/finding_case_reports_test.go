package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func createFindingCaseTestTask(t *testing.T, d *DB, label string) *Task {
	t.Helper()
	task, err := d.CreateTask(label, "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_case_reports WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM finding_cases WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	return task
}

func recordCaseTestFinding(t *testing.T, d *DB, task *Task, vulnClass, entryPoint, summary, evidence string) *RecordedFinding {
	t.Helper()
	rep := &Reproduction{
		EntryPoint: entryPoint,
		Steps:      []ReproductionStep{{Request: entryPoint, Expected: "other"}},
	}
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test",
		VulnClass: vulnClass, Name: summary, Severity: SeverityHigh, Summary: summary,
		Evidence: evidence, Reproduction: rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestFindingCaseRemovalBlocksAutoMergeAndPreservesEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task := createFindingCaseTestTask(t, d, "case removal block")
	a := recordCaseTestFinding(t, d, task, "IDOR", "GET /api/orders?user_id=2", "order A", "SECRET_EVIDENCE_TOKEN")
	b := recordCaseTestFinding(t, d, task, "IDOR", "GET /api/orders?user_id=2", "order B", "SECRET_EVIDENCE_TOKEN")
	if a.CaseID == 0 || a.CaseID != b.CaseID {
		t.Fatalf("same root findings not grouped: a=%d b=%d", a.CaseID, b.CaseID)
	}
	if err := d.RemoveFindingFromCase(b.FindingID, "tester", "人工确认独立漏洞"); err != nil {
		t.Fatal(err)
	}
	afterRemove, err := d.GetFinding(b.FindingID)
	if err != nil || afterRemove == nil {
		t.Fatalf("finding after remove: %+v err=%v", afterRemove, err)
	}
	if afterRemove.CaseID != nil || !afterRemove.CaseMergeBlocked {
		t.Fatalf("remove did not clear case and set blocked: %+v", afterRemove)
	}
	if afterRemove.Evidence != "SECRET_EVIDENCE_TOKEN" || afterRemove.Summary != "order B" {
		t.Fatalf("remove changed evidence/summary: %+v", afterRemove)
	}
	var summary, meta string
	if err := d.QueryRow(`SELECT summary, metadata::text FROM activity
WHERE exploration_id=$1 AND kind='finding_case' ORDER BY id DESC LIMIT 1`, task.ExplorationID).Scan(&summary, &meta); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, fmt.Sprintf("发现 #%d", b.FindingID)) ||
		!strings.Contains(summary, fmt.Sprintf("根因组 #%d", a.CaseID)) ||
		!strings.Contains(summary, "移出") || !strings.Contains(summary, "人工确认独立漏洞") ||
		strings.Contains(summary, "SECRET_EVIDENCE_TOKEN") {
		t.Fatalf("remove audit summary missing fields: %q", summary)
	}
	if !strings.Contains(meta, `"action": "remove"`) || !strings.Contains(meta, `"operator": "tester"`) ||
		!strings.Contains(meta, `"reason": "人工确认独立漏洞"`) {
		t.Fatalf("remove audit metadata = %s", meta)
	}
	if _, err := d.BackfillFindingCases(context.Background(), 20000); err != nil {
		t.Fatal(err)
	}
	afterBackfill, err := d.GetFinding(b.FindingID)
	if err != nil || afterBackfill == nil || afterBackfill.CaseID != nil || !afterBackfill.CaseMergeBlocked {
		t.Fatalf("backfill reattached blocked finding: %+v err=%v", afterBackfill, err)
	}
	if err := d.AddFindingToCase(a.CaseID, b.FindingID, "human", "人工确认同根因"); err != nil {
		t.Fatal(err)
	}
	afterAdd, err := d.GetFinding(b.FindingID)
	if err != nil || afterAdd == nil || afterAdd.CaseID == nil || *afterAdd.CaseID != a.CaseID || afterAdd.CaseMergeBlocked {
		t.Fatalf("manual add did not restore membership/clear block: %+v err=%v", afterAdd, err)
	}
	if err := d.QueryRow(`SELECT summary, metadata::text FROM activity
WHERE exploration_id=$1 AND kind='finding_case' ORDER BY id DESC LIMIT 1`, task.ExplorationID).Scan(&summary, &meta); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "加入根因组") || !strings.Contains(summary, "人工确认同根因") ||
		!strings.Contains(meta, `"action": "add"`) || !strings.Contains(meta, `"operator": "human"`) {
		t.Fatalf("add audit = %q / %s", summary, meta)
	}
}

func TestFindingCaseReportVersionConflictAndReview(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task := createFindingCaseTestTask(t, d, "case report versions")
	finding := recordCaseTestFinding(t, d, task, "IDOR", "GET /api/orders?user_id=2", "order A", "evidence A")
	if finding.CaseID == 0 {
		t.Fatal("finding not assigned to a case")
	}
	if _, err := d.Exec(`UPDATE findings SET report='original finding report', status='confirmed' WHERE id=$1`, finding.FindingID); err != nil {
		t.Fatal(err)
	}
	existing, err := d.GetFindingCaseReport(finding.CaseID)
	if err != nil || existing != nil {
		t.Fatalf("fresh case report = %+v, err=%v", existing, err)
	}
	v1, err := d.UpdateFindingCaseReport(finding.CaseID, FindingCaseReportUpdate{
		ExpectedVersion: 0, Report: new("## 统一报告 v1"), Status: FindingCaseReportDraft,
		Operator: "alice", Reason: "初稿",
	})
	if err != nil {
		t.Fatal(err)
	}
	if v1.Version != 1 || v1.Status != FindingCaseReportDraft || v1.Report != "## 统一报告 v1" ||
		v1.Operator != "alice" || v1.Reason != "初稿" || v1.TaskID != task.ID {
		t.Fatalf("v1 report = %+v", v1)
	}
	if _, err := d.UpdateFindingCaseReport(finding.CaseID, FindingCaseReportUpdate{
		ExpectedVersion: 0, Report: new("stale overwrite"), Operator: "mallory",
	}); !errors.Is(err, ErrFindingCaseReportConflict) {
		t.Fatalf("stale version error = %v, want conflict", err)
	}
	still, err := d.GetFindingCaseReport(finding.CaseID)
	if err != nil || still == nil || still.Version != 1 || still.Report != "## 统一报告 v1" {
		t.Fatalf("conflict overwrote report: %+v, err=%v", still, err)
	}
	v2, err := d.UpdateFindingCaseReport(finding.CaseID, FindingCaseReportUpdate{
		ExpectedVersion: 1, Report: new("## 统一报告 v2"), Status: FindingCaseReportInReview,
		Operator: "bob", Reason: "补充复核",
	})
	if err != nil || v2.Version != 2 || v2.Status != FindingCaseReportInReview || v2.Report != "## 统一报告 v2" {
		t.Fatalf("v2 report = %+v, err=%v", v2, err)
	}
	v3, err := d.UpdateFindingCaseReview(finding.CaseID, FindingCaseReviewUpdate{
		Status: FindingCaseReportCompleted, Conclusion: "确认同一根因", Operator: "carol", Reason: "复核通过",
	})
	if err != nil || v3.Version != 3 || v3.Status != FindingCaseReportCompleted ||
		v3.Conclusion != "确认同一根因" || v3.Report != "## 统一报告 v2" {
		t.Fatalf("review report = %+v, err=%v", v3, err)
	}
	if _, err := d.UpdateFindingCaseReview(finding.CaseID, FindingCaseReviewUpdate{
		Status: "accepted", Conclusion: "invalid",
	}); err == nil {
		t.Fatal("invalid review status was accepted")
	}
	after, err := d.GetFinding(finding.FindingID)
	if err != nil || after == nil || after.Report != "original finding report" || after.Status != "confirmed" {
		t.Fatalf("case report/review changed finding: %+v err=%v", after, err)
	}
	gotCase, err := d.GetFindingCase(finding.CaseID)
	if err != nil || gotCase == nil || gotCase.Report == nil || gotCase.Report.Version != 3 ||
		len(gotCase.Findings) != 1 {
		t.Fatalf("case detail = %+v, err=%v", gotCase, err)
	}
}

func TestMergeFindingsIntoCaseValidatesEvidenceAndTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task := createFindingCaseTestTask(t, d, "case merge rules")
	otherTask := createFindingCaseTestTask(t, d, "case merge other task")
	a := recordCaseTestFinding(t, d, task, "IDOR", "GET /api/orders?user_id=2", "order A", "evidence A")
	b := recordCaseTestFinding(t, d, task, "IDOR", "GET /api/orders?user_id=2", "order B", "evidence B")
	c := recordCaseTestFinding(t, d, task, "IDOR", "GET /api/orders?user_id=2", "order C", "evidence C")
	unrelated := recordCaseTestFinding(t, d, task, "XSS", "GET /login", "reflected xss", "evidence X")
	foreign := recordCaseTestFinding(t, d, otherTask, "IDOR", "GET /api/orders?user_id=2", "foreign", "evidence F")
	if _, err := d.Exec(`UPDATE findings SET report='B original' WHERE id=$1`, b.FindingID); err != nil {
		t.Fatal(err)
	}
	// Simulate an ungrouped historical duplicate and a manually blocked member.
	if _, err := d.Exec(`UPDATE findings SET case_id=NULL, case_merge_blocked=false WHERE id=$1`, c.FindingID); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveFindingFromCase(b.FindingID, "tester", "临时移出"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.MergeFindingsIntoCase(context.Background(), FindingCaseMergeInput{
		TaskID: task.ID, CaseID: a.CaseID, FindingIDs: []int64{b.FindingID},
	}); !errors.Is(err, ErrFindingCaseMergeBlocked) {
		t.Fatalf("blocked merge error = %v, want blocked", err)
	}
	if _, err := d.MergeFindingsIntoCase(context.Background(), FindingCaseMergeInput{
		TaskID: task.ID, CaseID: a.CaseID, FindingIDs: []int64{unrelated.FindingID},
	}); !errors.Is(err, ErrFindingCaseNoSharedRootCause) {
		t.Fatalf("unrelated merge error = %v, want no shared root cause", err)
	}
	if _, err := d.MergeFindingsIntoCase(context.Background(), FindingCaseMergeInput{
		TaskID: task.ID, CaseID: a.CaseID, FindingIDs: []int64{foreign.FindingID},
	}); !errors.Is(err, ErrFindingCaseCrossTask) {
		t.Fatalf("cross-task merge error = %v, want cross-task", err)
	}
	result, err := d.MergeFindingsIntoCase(context.Background(), FindingCaseMergeInput{
		TaskID: task.ID, CaseID: a.CaseID, FindingIDs: []int64{c.FindingID},
		Operator: "agent", Reason: "同一根因证据",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.CaseID != a.CaseID || result.Moved != 1 || result.AuditActivityID <= 0 {
		t.Fatalf("merge result = %+v", result)
	}
	afterC, err := d.GetFinding(c.FindingID)
	if err != nil || afterC == nil || afterC.CaseID == nil || *afterC.CaseID != a.CaseID ||
		afterC.Evidence != "evidence C" {
		t.Fatalf("merged finding = %+v err=%v", afterC, err)
	}
	afterB, err := d.GetFinding(b.FindingID)
	if err != nil || afterB == nil || afterB.Report != "B original" {
		t.Fatalf("blocked finding changed: %+v err=%v", afterB, err)
	}
	var summary string
	if err := d.QueryRow(`SELECT summary FROM activity WHERE id=$1`, result.AuditActivityID).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "合并") || !strings.Contains(summary, "同一根因证据") {
		t.Fatalf("merge audit summary = %q", summary)
	}
	// Root-cause-key target lookup reuses the matching case.
	keyRes, err := d.MergeFindingsIntoCase(context.Background(), FindingCaseMergeInput{
		TaskID: task.ID, RootCauseKey: result.RootCauseKey, FindingIDs: []int64{c.FindingID},
	})
	if err != nil || keyRes.CaseID != a.CaseID {
		t.Fatalf("root-cause-key merge = %+v, err=%v", keyRes, err)
	}
}
