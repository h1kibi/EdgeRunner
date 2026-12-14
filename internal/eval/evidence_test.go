package eval

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluateTaskCountsEvidenceQuotesAndKeepsNotAssessedSeparate(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("evidence quote metrics", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id, severity, status, summary)
VALUES ($1, 'high', 'confirmed', 'quote metrics') RETURNING id`, task.ID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		ref, status string
	}{
		{"activity:1", db.EvidenceQuoteMatched},
		{"activity:2", db.EvidenceQuoteUnmatched},
		{"activity:3", db.EvidenceQuoteNotAssessed},
	} {
		if _, err := d.Exec(`INSERT INTO finding_evidence_quotes(finding_id, ref, excerpt, match_status)
VALUES ($1, $2, 'excerpt', $3)`, findingID, row.ref, row.status); err != nil {
			t.Fatal(err)
		}
	}

	metrics, err := EvaluateTask(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if metrics.EvidenceQuotesTotal != 3 || metrics.EvidenceQuotesMatched != 1 ||
		metrics.EvidenceQuotesUnmatched != 1 || metrics.EvidenceQuotesNotAssessed != 1 {
		t.Fatalf("quote counters = %+v", metrics)
	}
	rate := ComputeRates(metrics).Assessments["evidence_quote_rate"]
	if rate.Status != RateAssessed || rate.Numerator != 1 || rate.Denominator != 2 || rate.Value != 0.5 {
		t.Fatalf("evidence quote rate = %+v", rate)
	}

	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var quoteCheck *WorkPackageCheck
	for i := range report.Checks {
		if report.Checks[i].Name == "报告引用命中" {
			quoteCheck = &report.Checks[i]
		}
	}
	if quoteCheck == nil || quoteCheck.Status != CheckFail || quoteCheck.Value != 1 {
		t.Fatalf("quote work package check = %+v", quoteCheck)
	}
}

func TestEvidenceQuoteRateIsNotAssessedWithoutAssessedSamples(t *testing.T) {
	rate := ComputeRates(Metrics{EvidenceQuotesTotal: 2, EvidenceQuotesNotAssessed: 2}).Assessments["evidence_quote_rate"]
	if rate.Status != RateNotAssessed || rate.Numerator != 0 || rate.Denominator != 0 {
		t.Fatalf("rate = %+v", rate)
	}
}
