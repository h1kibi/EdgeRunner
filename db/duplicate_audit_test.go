package db

import (
	"fmt"
	"testing"
)

func duplicateSample(id int64, nodeID int64, detail, result string) DuplicateActionSample {
	return DuplicateActionSample{
		ID: id, NodeID: nodeID, Worker: "work#1", Tool: "http_request",
		ToolUseID: "call-" + string(rune('a'+id)), Detail: detail,
		Result: result, HasResult: result != "",
	}
}

func TestAnalyzeDuplicateActionsSeparatesParameterAndResultRepeats(t *testing.T) {
	report := AnalyzeDuplicateActions([]DuplicateActionSample{
		duplicateSample(1, 7, `{"url":"http://target/a","method":"GET"}`, "HTTP 200 ok"),
		duplicateSample(2, 7, `{"method":"GET","url":"http://target/a"}`, "HTTP 200 ok"),
		duplicateSample(3, 7, `{"url":"http://target/a","method":"GET"}`, "HTTP 404 missing"),
	})
	if report.SampleActions != 3 || report.EvaluatedActions != 3 {
		t.Fatalf("sample/evaluated = %d/%d", report.SampleActions, report.EvaluatedActions)
	}
	if report.CandidateRepeats != 2 || report.WouldBlock != 1 || report.Annotated != 1 {
		t.Fatalf("repeat classification = %+v", report)
	}
	if report.FalseBlocks != 1 || report.Unassessed != 0 {
		t.Fatalf("result difference must be a shadow false block: %+v", report)
	}
	if len(report.Items) != 1 || report.Items[0].Occurrences != 3 {
		t.Fatalf("items = %+v", report.Items)
	}
}

func TestAnalyzeDuplicateActionsDoesNotCrossIntentsOrParameters(t *testing.T) {
	report := AnalyzeDuplicateActions([]DuplicateActionSample{
		duplicateSample(1, 7, `{"url":"http://target/a"}`, "HTTP 200 ok"),
		duplicateSample(2, 8, `{"url":"http://target/a"}`, "HTTP 200 ok"),
		duplicateSample(3, 7, `{"url":"http://target/b"}`, "HTTP 200 ok"),
	})
	if report.CandidateRepeats != 0 || report.WouldBlock != 0 || report.FalseBlocks != 0 {
		t.Fatalf("different intents or params were grouped: %+v", report)
	}
	if report.Runs != 2 {
		t.Fatalf("runs=%d want 2 scopes", report.Runs)
	}
}

func TestAnalyzeDuplicateActionsReportsMissingResultsAsUnassessed(t *testing.T) {
	samples := []DuplicateActionSample{
		duplicateSample(1, 7, `{"url":"http://target/a"}`, ""),
		duplicateSample(2, 7, `{"url":"http://target/a"}`, ""),
		{ID: 3, NodeID: 7, Worker: "work#1", Tool: "http_request", Detail: "   "},
	}
	report := AnalyzeDuplicateActions(samples)
	if report.CandidateRepeats != 0 || report.WouldBlock != 0 {
		t.Fatalf("unpaired calls became deterministic repeats: %+v", report)
	}
	if report.Unassessed != 3 {
		t.Fatalf("unassessed=%d want 3 (two unpaired calls and the empty input)", report.Unassessed)
	}
}

func TestDuplicateActionAuditReportsTruncatedItems(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})

	groups := duplicateAuditMaxItems + 1
	for i := range groups {
		params := fmt.Sprintf(`{"url":"http://target/%d","method":"GET"}`, i)
		for call := range 2 {
			toolUseID := fmt.Sprintf("group-%d-call-%d", i, call)
			for _, row := range []struct{ kind, detail string }{
				{"tool_use", params},
				{"tool_result", "HTTP 200 ok"},
			} {
				if _, err := d.Exec(`INSERT INTO activity(
 exploration_id, worker, kind, tool, tool_use_id, detail
) VALUES($1,'work#1',$2,'http_request',$3,$4)`,
					task.ExplorationID, row.kind, toolUseID, row.detail); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	report, err := d.DuplicateActionAudit(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.ItemsTotal != groups || len(report.Items) != duplicateAuditMaxItems || !report.Truncated {
		t.Fatalf("items_total=%d items=%d truncated=%v, want %d/%d/true",
			report.ItemsTotal, len(report.Items), report.Truncated, groups, duplicateAuditMaxItems)
	}
}

func TestDuplicateActionAuditLoadsPersistedActivity(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})

	params := `{"url":"http://target/a","method":"GET"}`
	rows := []struct {
		kind, toolUseID, detail string
	}{
		{"tool_use", "call-1", params},
		{"tool_result", "call-1", "HTTP 200 ok"},
		{"tool_use", "call-2", params},
		{"tool_result", "call-2", "HTTP 200 ok"},
		{"tool_use", "call-3", params},
		{"tool_result", "call-3", "HTTP 404 missing"},
	}
	for _, row := range rows {
		if _, err := d.Exec(`INSERT INTO activity(
 exploration_id, worker, kind, tool, tool_use_id, detail
) VALUES($1,'work#1',$2,'http_request',$3,$4)`,
			task.ExplorationID, row.kind, row.toolUseID, row.detail); err != nil {
			t.Fatal(err)
		}
	}

	report, err := d.DuplicateActionAudit(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.SampleActions != 3 || report.EvaluatedActions != 3 {
		t.Fatalf("sample/evaluated = %d/%d", report.SampleActions, report.EvaluatedActions)
	}
	if report.CandidateRepeats != 2 || report.WouldBlock != 1 || report.FalseBlocks != 1 {
		t.Fatalf("shadow classification = %+v", report)
	}
	if len(report.Items) != 1 || report.Items[0].Occurrences != 3 {
		t.Fatalf("items = %+v", report.Items)
	}
	if report.ItemsTotal != 1 || report.Truncated {
		t.Fatalf("items_total/truncated = %d/%v, want 1/false", report.ItemsTotal, report.Truncated)
	}

	other := newEngagementTestTask(t, d, TaskCreateOptions{})
	otherReport, err := d.DuplicateActionAudit(other.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if otherReport.SampleActions != 0 || otherReport.EvaluatedActions != 0 {
		t.Fatalf("task isolation broken: %+v", otherReport)
	}
}
