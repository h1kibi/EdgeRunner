package db

import (
	"testing"
)

func newLedgerTestTask(t *testing.T, d *DB, description string) *Task {
	t.Helper()
	task, err := d.CreateTask(description, "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

func TestCoverageLedgerUpsertSummaryAndOrdering(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "coverage ledger")

	mustUpsert := func(in CoverageEntryInput) CoverageEntry {
		t.Helper()
		entry, err := d.UpsertCoverageEntry(in)
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	low := mustUpsert(CoverageEntryInput{
		TaskID: task.ID, Surface: "https://app.example/api/users", Hypothesis: "IDOR",
		Status: CoverageUntested, ExpectedValue: 4, Cost: 2,
	})
	highCost := mustUpsert(CoverageEntryInput{
		TaskID: task.ID, Surface: "https://app.example/graphql", Hypothesis: "introspection",
		Status: CoverageUntested, ExpectedValue: 5, Cost: 4,
	})
	highValue := mustUpsert(CoverageEntryInput{
		TaskID: task.ID, Surface: "https://app.example/login", Hypothesis: "",
		Status: CoverageUntested, ExpectedValue: 5, Cost: 1,
	})

	updated := mustUpsert(CoverageEntryInput{
		TaskID: task.ID, Surface: low.Surface, Hypothesis: low.Hypothesis,
		Status: CoverageTestedNegative, ExpectedValue: 4, Cost: 2, Risk: 1,
		EvidenceRefs:      []string{"activity:11", "traffic:7"},
		DiscoveryArtifact: map[string]any{"command": "ffuf", "exit_code": 0, "scope": []any{"/api/users"}},
		Reason:            "统一 403，与匿名响应一致",
	})
	if updated.ID != low.ID {
		t.Fatalf("upsert created a new row: first=%d second=%d", low.ID, updated.ID)
	}
	if updated.Status != CoverageTestedNegative || updated.Risk != 1 || len(updated.EvidenceRefs) != 2 {
		t.Fatalf("updated entry = %+v", updated)
	}
	if updated.DiscoveryArtifact["command"] != "ffuf" {
		t.Fatalf("discovery artifact = %+v", updated.DiscoveryArtifact)
	}
	if updated.LastAttemptAt == nil {
		t.Fatal("tested_negative entry has no last_attempt_at")
	}

	entries, err := d.ListCoverageEntries(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	if entries[0].ID != updated.ID {
		t.Fatalf("list order = %+v, want newest first", entries)
	}
	limited, err := d.ListCoverageEntries(task.ID, 1)
	if err != nil || len(limited) != 1 || limited[0].ID != updated.ID {
		t.Fatalf("limited list = %+v err=%v", limited, err)
	}

	summary, err := d.SummarizeCoverage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 3 || summary.Counts[CoverageUntested] != 2 || summary.Counts[CoverageTestedNegative] != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(summary.Gaps) != 2 || summary.Gaps[0].ID != highValue.ID || summary.Gaps[1].ID != highCost.ID {
		t.Fatalf("gap order = %+v", summary.Gaps)
	}
	if len(summary.Recent) == 0 || summary.Recent[0].ID != updated.ID {
		t.Fatalf("recent = %+v", summary.Recent)
	}
}

func TestCoverageLedgerRejectsInvalidInputAndDoesNotHalfWrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "coverage invalid")

	cases := []CoverageEntryInput{
		{TaskID: 0, Surface: "a", Status: CoverageUntested},
		{TaskID: task.ID, Surface: " ", Status: CoverageUntested},
		{TaskID: task.ID, Surface: "a", Status: "unknown"},
		{TaskID: task.ID, Surface: "a", Status: CoverageUntested, ExpectedValue: 6},
		{TaskID: task.ID, Surface: "verified-no-evidence", Status: CoverageVerified},
		{TaskID: task.ID, Surface: "negative-no-reason", Status: CoverageTestedNegative},
		{TaskID: task.ID, Surface: "ruled-out-no-reason", Status: CoverageRuledOut},
		{TaskID: task.ID, Surface: "human-no-reason", Status: CoverageNeedsHuman},
		{TaskID: task.ID, Surface: "blank-evidence", Status: CoverageVerified, EvidenceRefs: []string{" "}},
	}
	for _, in := range cases {
		if _, err := d.UpsertCoverageEntry(in); err == nil {
			t.Fatalf("invalid input accepted: %+v", in)
		}
	}

	bad := CoverageEntryInput{
		TaskID: task.ID, Surface: "https://bad.example", Status: CoverageUntested,
		DiscoveryArtifact: map[string]any{"unsupported": make(chan int)},
	}
	if _, err := d.UpsertCoverageEntry(bad); err == nil {
		t.Fatal("unmarshalable discovery artifact was accepted")
	}
	entries, err := d.ListCoverageEntries(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed upsert left rows: %+v", entries)
	}

	summary, err := d.SummarizeCoverage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 0 || len(summary.Gaps) != 0 || len(summary.Recent) != 0 {
		t.Fatalf("empty summary = %+v", summary)
	}
	for _, status := range []string{CoverageUntested, CoverageTesting, CoverageTestedNegative, CoverageVerified, CoverageRuledOut, CoverageNeedsHuman} {
		if _, ok := summary.Counts[status]; !ok {
			t.Fatalf("summary counts missing status %q: %+v", status, summary.Counts)
		}
	}
}
