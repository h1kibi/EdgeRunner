package db

import (
	"strings"
	"testing"
)

func TestBusinessHealthLedgerPersistsBaselineChecksAndReviewState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})

	baseline, err := d.RecordBusinessHealthBaseline(task.ID, "https://shop.example/health", "catalog",
		map[string]any{"status": 200, "body_bytes": 1200}, 42, []string{"evidence/1"})
	if err != nil {
		t.Fatal(err)
	}
	if baseline.Status != BusinessHealthBaseline || baseline.Kind != BusinessHealthBaseline {
		t.Fatalf("baseline row = %+v", baseline)
	}
	latest, err := d.LatestBusinessHealthBaseline(task.ID, "  https://shop.example/health ", "catalog")
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || latest.ID != baseline.ID {
		t.Fatalf("latest baseline = %+v", latest)
	}

	if _, err := d.RecordBusinessHealthCheck(task.ID, "https://shop.example/health", "catalog",
		map[string]any{"status": 200}, map[string]any{"status": 200, "body_bytes": 1210},
		BusinessHealthNormal, "", 40, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, "https://shop.example/health", "login",
		map[string]any{"status": 200}, map[string]any{"status": 503},
		BusinessHealthAnomaly, "登录页返回 503，需要复核；不证明由测试动作造成", 500, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, "https://shop.example/health", "export",
		nil, map[string]any{"error": "dial timeout"},
		BusinessHealthProbeFail, "检查请求失败", 0, nil); err != nil {
		t.Fatal(err)
	}

	summary, err := d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := BusinessHealthSummary{
		Total: 4, Baselines: 1, Normal: 1, Anomaly: 1, ProbeFailed: 1,
		UnreviewedAnomalies: 1, LatestProbeFailed: 1,
	}
	if summary != want {
		t.Fatalf("summary = %+v, want %+v", summary, want)
	}

	// A newer normal row resolves the anomaly without deleting its history.
	if _, err := d.RecordBusinessHealthCheck(task.ID, "https://shop.example/health", "login",
		map[string]any{"status": 200}, map[string]any{"status": 200},
		BusinessHealthNormal, "复查恢复正常", 60, nil); err != nil {
		t.Fatal(err)
	}
	summary, err = d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.UnreviewedAnomalies != 0 || summary.Anomaly != 1 || summary.Total != 5 {
		t.Fatalf("summary after resolution = %+v", summary)
	}

	rows, err := d.ListBusinessHealth(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("rows = %d", len(rows))
	}
	SortBusinessHealthForOverview(rows)
	if rows[0].Status != BusinessHealthAnomaly {
		t.Fatalf("overview order starts with %q, want anomaly first", rows[0].Status)
	}

	other := newEngagementTestTask(t, d, TaskCreateOptions{})
	otherSummary, err := d.SummarizeBusinessHealth(other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if otherSummary.Total != 0 {
		t.Fatalf("task isolation broken: %+v", otherSummary)
	}

	if _, err := d.RecordBusinessHealthBaseline(task.ID, "https://shop.example/health", "x",
		nil, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, "https://shop.example/health", "catalog",
		nil, nil, BusinessHealthBaseline, "", 0, nil); err == nil {
		t.Fatal("check row accepted baseline status")
	}
	if _, err := d.RecordBusinessHealthBaseline(task.ID, strings.Repeat("a", businessHealthTargetRunes+1), "",
		nil, 0, nil); err == nil {
		t.Fatal("oversized target accepted")
	}
}

func TestBusinessHealthProbeFailureDoesNotResolveAnomaly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})
	const target = "https://shop.example/health"
	const check = "catalog"
	if _, err := d.RecordBusinessHealthBaseline(task.ID, target, check,
		map[string]any{"status": 200}, 40, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, target, check,
		map[string]any{"status": 200}, map[string]any{"status": 503},
		BusinessHealthAnomaly, "需要复核", 500, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, target, check,
		nil, map[string]any{"error": "dial timeout"},
		BusinessHealthProbeFail, "检查请求失败", 0, nil); err != nil {
		t.Fatal(err)
	}
	summary, err := d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.UnreviewedAnomalies != 1 || summary.LatestProbeFailed != 1 {
		t.Fatalf("probe failure cleared the anomaly or lost the latest status: %+v", summary)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, target, check,
		map[string]any{"status": 200}, map[string]any{"status": 200},
		BusinessHealthNormal, "复查恢复正常", 60, nil); err != nil {
		t.Fatal(err)
	}
	summary, err = d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.UnreviewedAnomalies != 0 || summary.LatestProbeFailed != 0 {
		t.Fatalf("normal check did not resolve the anomaly or latest status: %+v", summary)
	}
}
