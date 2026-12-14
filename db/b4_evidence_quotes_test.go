package db

import (
	"context"
	"encoding/json"
	"testing"
)

func TestEvidenceQuoteDemotionReasonsSeparateUnmatchedFromNotAssessed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "quote demotion reasons")
	ctx := context.Background()

	record := func() *RecordedFinding {
		t.Helper()
		rec, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
			TaskID: task.ID, Worker: "test", VulnClass: "TEST", Name: "quote reason",
			Severity: "high", Summary: "quote reason", Evidence: "fixture", TriageState: "confirmed",
		})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	triageReason := func(rec *RecordedFinding) (string, string) {
		t.Helper()
		var state, reason string
		if err := d.QueryRow(`SELECT triage_state,triage_reason FROM findings WHERE id=$1`, rec.FindingID).Scan(&state, &reason); err != nil {
			t.Fatal(err)
		}
		node, err := d.Exploration(task.ExplorationID).GetNode(rec.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(node.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		payloadReason, _ := payload["triage_reason"].(string)
		return reason, payloadReason
	}

	unmatched := record()
	if _, err := d.SetFindingReportAndEvidenceQuotes(ctx, unmatched.FindingID, "report", nil, []FindingEvidenceQuote{{
		Ref: "activity:1", Excerpt: "absent", MatchStatus: EvidenceQuoteUnmatched,
	}}); err != nil {
		t.Fatal(err)
	}
	findingReason, nodeReason := triageReason(unmatched)
	if findingReason != evidenceQuoteUnmatchedReason || nodeReason != evidenceQuoteUnmatchedReason {
		t.Fatalf("unmatched reasons = %q / %q", findingReason, nodeReason)
	}

	notAssessed := record()
	if _, err := d.SetFindingReportAndEvidenceQuotes(ctx, notAssessed.FindingID, "report", nil, []FindingEvidenceQuote{{
		Ref: "activity:2", Excerpt: "unreadable", MatchStatus: EvidenceQuoteNotAssessed,
	}}); err != nil {
		t.Fatal(err)
	}
	findingReason, nodeReason = triageReason(notAssessed)
	if findingReason != evidenceQuoteNotAssessedReason || nodeReason != evidenceQuoteNotAssessedReason {
		t.Fatalf("not_assessed reasons = %q / %q", findingReason, nodeReason)
	}
	if evidenceQuoteNotAssessedReason == evidenceQuoteUnmatchedReason {
		t.Fatal("the two demotion reasons are identical")
	}
}

func TestFindingReportOverwriteClearsQuoteRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "report overwrite clears quotes")
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, Worker: "test", VulnClass: "TEST", Name: "quote rows",
		Severity: "low", Summary: "quote rows", TriageState: "confirmed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingReportAndEvidenceQuotes(context.Background(), rec.FindingID, "first", nil, []FindingEvidenceQuote{{
		Ref: "activity:1", Excerpt: "present", MatchStatus: EvidenceQuoteMatched,
	}}); err != nil {
		t.Fatal(err)
	}
	before, err := d.FindingEvidenceQuotes(rec.FindingID)
	if err != nil || len(before) != 1 {
		t.Fatalf("initial quotes = %+v err=%v", before, err)
	}
	if _, err := d.SetFindingReportVersionByID(context.Background(), rec.FindingID, "second", nil); err != nil {
		t.Fatal(err)
	}
	after, err := d.FindingEvidenceQuotes(rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("overwritten report kept %d quote rows: %+v", len(after), after)
	}
}
