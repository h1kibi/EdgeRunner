package eval

import (
	"strings"
	"testing"
)

func repeatReport(auth1, auth2 int) Report {
	return newReport([]Metrics{
		{TaskID: 1, CredentialAttempts: 2, CredentialAuthOK: auth1,
			HighCriticalFindings: 1, HighCriticalReproduction: 1},
		{TaskID: 2, CredentialAttempts: 2, CredentialAuthOK: auth2,
			HighCriticalFindings: 1, HighCriticalReproduction: 1},
	}, "m1", "s1")
}

func withConditions(report Report, conditions RunConditions) Report {
	report.Conditions = conditions
	return report
}

func TestSummarizeRepeatsReportsVolatilityAndDedup(t *testing.T) {
	conditions := completeTestConditions()
	reports := []Report{
		withConditions(repeatReport(1, 1), conditions),
		withConditions(repeatReport(2, 1), conditions),
		withConditions(repeatReport(1, 2), conditions),
	}
	reports[1].Conditions.Change = "candidate-a"
	reports[2].Conditions.Change = "candidate-b"

	summary, err := SummarizeRepeats(reports)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Runs != 3 || summary.ModelLabel != "m1" || summary.SuiteLabel != "s1" {
		t.Fatalf("summary labels = %+v", summary)
	}
	if summary.Aggregate.CredentialAttempts != 12 || summary.Aggregate.CredentialAuthOK != 8 {
		t.Fatalf("aggregate = %+v", summary.Aggregate)
	}
	if summary.Rates.Assessments["auth_ok_rate"].Value != 8.0/12.0 {
		t.Fatalf("aggregate auth rate = %+v", summary.Rates.Assessments["auth_ok_rate"])
	}
	volatility := summary.Volatility
	if got, ok := volatility["auth_ok_rate"]; !ok || got != 0.25 {
		t.Fatalf("auth volatility = %v (present=%v), want 0.25", got, ok)
	}
	if got, ok := volatility["reproduction_rate"]; !ok || got != 0 {
		t.Fatalf("reproduction volatility = %v (present=%v), want a stable 0", got, ok)
	}
	if _, ok := volatility["business_anomaly_rate"]; ok {
		t.Fatalf("unassessed rate entered volatility: %v", volatility)
	}
	if summary.CumulativeUniqueTasks != 2 {
		t.Fatalf("cumulative unique tasks = %d", summary.CumulativeUniqueTasks)
	}
	if summary.CumulativeDedup.CredentialAttempts != 4 || summary.CumulativeDedup.CredentialAuthOK != 2 {
		t.Fatalf("cumulative dedup = %+v", summary.CumulativeDedup)
	}
	if !strings.Contains(summary.Note, "cumulative_dedup") {
		t.Fatalf("note = %q", summary.Note)
	}
}

func TestSummarizeRepeatsRejectsConditionMismatch(t *testing.T) {
	base := withConditions(repeatReport(1, 1), completeTestConditions())
	candidate := base
	candidate.Conditions.PromptVersion = "p2"
	if _, err := SummarizeRepeats([]Report{base, candidate}); err == nil ||
		!strings.Contains(err.Error(), "prompt_version") {
		t.Fatalf("condition mismatch accepted: %v", err)
	}
	if _, err := SummarizeRepeats([]Report{base}); err == nil || !strings.Contains(err.Error(), "at least two") {
		t.Fatalf("single run accepted: %v", err)
	}
	otherSuite := withConditions(repeatReport(1, 1), base.Conditions)
	otherSuite.SuiteLabel = "s2"
	if _, err := SummarizeRepeats([]Report{base, otherSuite}); err == nil ||
		!strings.Contains(err.Error(), "suite label mismatch") {
		t.Fatalf("suite mismatch accepted: %v", err)
	}
	otherTasks := withConditions(newReport([]Metrics{{TaskID: 9}}, "m1", "s1"), base.Conditions)
	if _, err := SummarizeRepeats([]Report{base, otherTasks}); err == nil ||
		!strings.Contains(err.Error(), "task set mismatch") {
		t.Fatalf("task set mismatch accepted: %v", err)
	}
	emptyConditions := repeatReport(1, 1)
	if _, err := SummarizeRepeats([]Report{emptyConditions, emptyConditions}); err == nil ||
		!strings.Contains(err.Error(), "controlled conditions incomplete") {
		t.Fatalf("empty conditions accepted: %v", err)
	}
	emptyLabel := withConditions(repeatReport(1, 1), completeTestConditions())
	emptyLabel.ModelLabel = ""
	if _, err := SummarizeRepeats([]Report{emptyLabel, emptyLabel}); err == nil ||
		!strings.Contains(err.Error(), "model label is required") {
		t.Fatalf("empty model label accepted: %v", err)
	}
}

func TestSummarizeRepeatsDeduplicatesFindingKeys(t *testing.T) {
	conditions := completeTestConditions()
	run1 := newReport([]Metrics{{TaskID: 1, FindingKeys: []string{"f-a", "f-b"}}}, "m1", "s1")
	run2 := newReport([]Metrics{{TaskID: 1, FindingKeys: []string{"f-b", "f-c"}}}, "m1", "s1")
	run1.Conditions, run2.Conditions = conditions, conditions
	summary, err := SummarizeRepeats([]Report{run1, run2})
	if err != nil {
		t.Fatal(err)
	}
	if summary.CumulativeUniqueFindings != 3 {
		t.Fatalf("cumulative unique findings = %d, want 3", summary.CumulativeUniqueFindings)
	}
	if summary.CumulativeFindingsTruncated {
		t.Fatal("unexpected finding-key truncation")
	}
}
