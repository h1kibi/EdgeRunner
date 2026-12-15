package db

import (
	"context"
	"encoding/json"
	"testing"
)

func TestTaskCyberspaceQuerySourceLinkAndArchiveRoundTrip(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("cyberspace source", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ctx := context.Background()

	queryID, err := d.RecordTaskCyberspaceQueryReturningID(ctx, TaskCyberspaceQuery{
		TaskID: task.ID, Provider: "fofa", Query: `domain="example.test"`, Page: 1, PageSize: 20,
		Status: "success", ResultCount: 1, ProviderJobID: "job-1", ProviderRequestID: "req-1",
	})
	if err != nil || queryID <= 0 {
		t.Fatalf("query id=%d err=%v", queryID, err)
	}
	queries, err := d.ListTaskCyberspaceQueries(task.ID, 10)
	if err != nil || len(queries) != 1 {
		t.Fatalf("queries=%+v err=%v", queries, err)
	}
	if queries[0].ID != queryID || queries[0].ProviderJobID != "job-1" || queries[0].ProviderRequestID != "req-1" {
		t.Fatalf("query source = %+v", queries[0])
	}

	port := 443
	candidate, err := d.UpsertTaskCyberspaceCandidate(TaskCyberspaceCandidateInput{
		TaskID: task.ID, Source: "fofa", Target: "app.example.test", Kind: "service",
		RootDomain: "example.test", IP: "203.0.113.7", Port: &port,
		OwnershipEvidence: map[string]any{"org": "Example"},
		DNSEvidence:       map[string]any{"addresses": []string{"203.0.113.7"}},
		Status:            "auto_accepted", Reason: "仅候选",
		QueryID: queryID, ProviderJobID: "job-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if candidate.QueryID == nil || *candidate.QueryID != queryID || candidate.ProviderJobID != "job-1" {
		t.Fatalf("candidate source = %+v", candidate)
	}

	if _, err := d.SetTaskCyberspaceCandidateStatus(task.ID, candidate.ID, "approved", "操作者：tester；原因：确认"); err != nil {
		t.Fatal(err)
	}
	queryID2, err := d.RecordTaskCyberspaceQueryReturningID(ctx, TaskCyberspaceQuery{
		TaskID: task.ID, Provider: "fofa", Query: `domain="example.test"`, Page: 1, PageSize: 20,
		Status: "success", ResultCount: 1, ProviderJobID: "job-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := d.UpsertTaskCyberspaceCandidate(TaskCyberspaceCandidateInput{
		TaskID: task.ID, Source: "fofa", Target: "app.example.test", Kind: "service",
		RootDomain: "example.test", IP: "203.0.113.8", Port: &port,
		OwnershipEvidence: map[string]any{"org": "Example Updated"},
		DNSEvidence:       map[string]any{"addresses": []string{"203.0.113.8"}},
		Status:            "pending", Reason: "仅候选",
		QueryID: queryID2, ProviderJobID: "job-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != candidate.ID || updated.Status != "approved" || updated.Reason != "操作者：tester；原因：确认" {
		t.Fatalf("manual decision not preserved: %+v", updated)
	}
	if updated.QueryID == nil || *updated.QueryID != queryID2 || updated.ProviderJobID != "job-2" {
		t.Fatalf("candidate source not refreshed: %+v", updated)
	}

	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM task_cyberspace_candidates WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM task_cyberspace_queries WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"task_cyberspace_candidates", "task_cyberspace_queries"} {
		if err := insertArchiveRows(tx, table, snapshot.Tables[table]); err != nil {
			tx.Rollback()
			t.Fatalf("restore %s: %v", table, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	restoredPage, err := d.ListTaskCyberspaceCandidates(task.ID, "", 1, 20)
	if err != nil || restoredPage.Total != 1 {
		t.Fatalf("restored candidates=%+v err=%v", restoredPage, err)
	}
	restoredCandidate := restoredPage.Items[0]
	if restoredCandidate.QueryID == nil || *restoredCandidate.QueryID != queryID2 ||
		restoredCandidate.ProviderJobID != "job-2" || restoredCandidate.Status != "approved" {
		t.Fatalf("restored candidate source = %+v", restoredCandidate)
	}
	restoredQueries, err := d.ListTaskCyberspaceQueries(task.ID, 10)
	if err != nil || len(restoredQueries) != 2 {
		t.Fatalf("restored queries=%+v err=%v", restoredQueries, err)
	}

	// An archive written before the source columns existed still restores with
	// empty provider identifiers instead of NULL violating NOT NULL.
	for _, table := range []string{"task_cyberspace_candidates", "task_cyberspace_queries"} {
		rows, err := decodeArchiveRows(snapshot.Tables[table])
		if err != nil {
			t.Fatal(err)
		}
		for i := range rows {
			delete(rows[i], "provider_job_id")
			delete(rows[i], "provider_request_id")
			delete(rows[i], "query_id")
		}
		raw, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM `+table+` WHERE task_id=$1`, task.ID); err != nil {
			t.Fatal(err)
		}
		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := insertArchiveRows(tx, table, raw); err != nil {
			tx.Rollback()
			t.Fatalf("legacy restore %s: %v", table, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	legacyPage, err := d.ListTaskCyberspaceCandidates(task.ID, "", 1, 20)
	if err != nil || legacyPage.Total != 1 {
		t.Fatalf("legacy candidates=%+v err=%v", legacyPage, err)
	}
	if legacyPage.Items[0].QueryID != nil || legacyPage.Items[0].ProviderJobID != "" {
		t.Fatalf("legacy candidate source = %+v", legacyPage.Items[0])
	}
	legacyQueries, err := d.ListTaskCyberspaceQueries(task.ID, 10)
	if err != nil || len(legacyQueries) != 2 {
		t.Fatalf("legacy queries=%+v err=%v", legacyQueries, err)
	}
	for _, q := range legacyQueries {
		if q.ProviderJobID != "" || q.ProviderRequestID != "" {
			t.Fatalf("legacy query source = %+v", q)
		}
	}
}
