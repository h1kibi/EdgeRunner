package db

import "testing"

func TestFindingEvidenceHealthCountsQuoteStates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "evidence health")
	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id, severity, status, summary)
VALUES ($1, 'high', 'confirmed', 'quote health') RETURNING id`, task.ID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{EvidenceQuoteMatched, EvidenceQuoteUnmatched, EvidenceQuoteNotAssessed} {
		if _, err := d.Exec(`INSERT INTO finding_evidence_quotes(finding_id, ref, excerpt, match_status)
VALUES ($1, 'activity:1', 'excerpt', $2)`, findingID, status); err != nil {
			t.Fatal(err)
		}
	}
	health, err := d.FindingEvidenceHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if health.Total != 3 || health.Matched != 1 || health.Unmatched != 1 || health.NotAssessed != 1 {
		t.Fatalf("health = %+v", health)
	}
}
