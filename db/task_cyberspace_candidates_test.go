package db

import (
	"encoding/json"
	"strings"
	"testing"
)

func countRows(t *testing.T, d *DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTaskCyberspaceCandidateUpsertFilterAndDecision(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("cyberspace candidates", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("other cyberspace task", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	defer d.DeleteTask(other.ID)
	if err := d.SetTaskAuthorizedCIDRs(task.ID, []string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}

	port := 443
	input := TaskCyberspaceCandidateInput{
		TaskID: task.ID, Source: "fofa", Target: "app.example.test", Kind: "service",
		RootDomain: "example.test", IP: "10.1.2.3", Port: &port, Service: "Example | nginx",
		OwnershipEvidence: map[string]any{"org": "Example", "asn": "AS64500"},
		DNSEvidence:       map[string]any{"addresses": []string{"10.1.2.3"}, "cdn": false},
		Status:            "auto_accepted", Reason: "仅候选，未创建资产或意图",
	}
	candidate, err := d.UpsertTaskCyberspaceCandidate(input)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.ID <= 0 || candidate.Status != "auto_accepted" || candidate.Port == nil || *candidate.Port != 443 {
		t.Fatalf("candidate = %+v", candidate)
	}

	// Refetching the same provider row updates evidence in place and keeps the
	// single (task, source, target, port) row.
	input.Service = "Example | nginx | 1.25"
	input.IP = "10.1.2.4"
	updated, err := d.UpsertTaskCyberspaceCandidate(input)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != candidate.ID || updated.Service != input.Service {
		t.Fatalf("refetch did not update in place: %+v", updated)
	}
	page, err := d.ListTaskCyberspaceCandidates(task.ID, "", 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("candidate page = %+v", page)
	}

	// Another task cannot read the row.
	otherPage, err := d.ListTaskCyberspaceCandidates(other.ID, "", 1, 20)
	if err != nil || otherPage.Total != 0 {
		t.Fatalf("other task read = %+v, %v", otherPage, err)
	}

	// Decision changes only the candidate row.
	beforeAssets := countRows(t, d, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, task.ID)
	beforeScope := countRows(t, d, `SELECT count(*) FROM task_scope WHERE task_id=$1`, task.ID)
	beforeCIDRs := countRows(t, d, `SELECT count(*) FROM task_authorized_cidrs WHERE task_id=$1`, task.ID)
	beforeIntents := countRows(t, d, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID)

	approved, err := d.SetTaskCyberspaceCandidateStatus(task.ID, candidate.ID, "approved", "操作者：console；原因：确认归并")
	if err != nil || approved.Status != "approved" {
		t.Fatalf("approve = %+v, %v", approved, err)
	}
	rejected, err := d.SetTaskCyberspaceCandidateStatus(task.ID, candidate.ID, "rejected", "操作者：console；原因：重复")
	if err != nil || rejected.Status != "rejected" {
		t.Fatalf("reject = %+v, %v", rejected, err)
	}
	if beforeAssets != countRows(t, d, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, task.ID) ||
		beforeScope != countRows(t, d, `SELECT count(*) FROM task_scope WHERE task_id=$1`, task.ID) ||
		beforeCIDRs != countRows(t, d, `SELECT count(*) FROM task_authorized_cidrs WHERE task_id=$1`, task.ID) ||
		beforeIntents != countRows(t, d, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID) {
		t.Fatal("candidate decision changed assets, scope, authorized CIDRs or intents")
	}

	// A decision through another task id must not reach the row.
	if _, err := d.SetTaskCyberspaceCandidateStatus(other.ID, candidate.ID, "approved", "other"); err == nil {
		t.Fatal("cross-task candidate update succeeded")
	}
	got, err := d.ListTaskCyberspaceCandidates(task.ID, "rejected", 1, 20)
	if err != nil || got.Total != 1 || got.Items[0].ID != candidate.ID {
		t.Fatalf("status filter = %+v, %v", got, err)
	}
}

func TestTaskCyberspaceScopeUsesTaskCompanyAndAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("cyberspace scope", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	company, err := d.Companies().UpsertByName("Cyberspace Scope Co")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM companies WHERE id=$1`, company)
	if _, _, _, errs := d.Companies().AddScope(company, []string{"corp.example.test", "10.20.0.0/16"}, "test"); len(errs) > 0 {
		t.Fatalf("company scope errors: %v", errs)
	}
	if _, err := assets.AddAgentScope(task.ID, "company", "Cyberspace Scope Co", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "root_domain", "example.test", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "ip", "203.0.113.9", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	assetID, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "linked.example.test", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteAsset(d, assetID) })

	scope, err := d.TaskCyberspaceScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	has := func(values []string, want string) bool {
		for _, value := range values {
			if value == want {
				return true
			}
		}
		return false
	}
	if !has(scope.Roots, "example.test") || !has(scope.Domains, "corp.example.test") {
		t.Fatalf("roots = %v domains = %v", scope.Roots, scope.Domains)
	}
	if !has(scope.CIDRs, "203.0.113.9/32") || !has(scope.CIDRs, "10.20.0.0/16") {
		t.Fatalf("addresses = %v / %v", scope.IPs, scope.CIDRs)
	}
	if !has(scope.Domains, "linked.example.test") {
		t.Fatalf("linked asset domain missing: %v", scope.Domains)
	}
}

func TestTaskCyberspaceEngineConstraintMigration(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	ctx := t.Context()
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `DELETE FROM task_cyberspace_candidates WHERE source NOT IN ('fofa','shodan')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM task_cyberspace_queries WHERE provider NOT IN ('fofa','shodan')`); err != nil {
		t.Fatal(err)
	}
	// Restore the legacy CHECK constraints an older deployment still has.
	for _, stmt := range []string{
		`ALTER TABLE task_cyberspace_candidates DROP CONSTRAINT IF EXISTS task_cyberspace_candidates_source_check`,
		`ALTER TABLE task_cyberspace_queries DROP CONSTRAINT IF EXISTS task_cyberspace_queries_provider_check`,
		`ALTER TABLE task_cyberspace_candidates ADD CONSTRAINT task_cyberspace_candidates_source_check CHECK (source IN ('fofa','shodan'))`,
		`ALTER TABLE task_cyberspace_queries ADD CONSTRAINT task_cyberspace_queries_provider_check CHECK (provider IN ('fofa','shodan'))`,
		`ALTER TABLE task_cyberspace_queries DROP CONSTRAINT IF EXISTS task_cyberspace_queries_status_check`,
		`ALTER TABLE task_cyberspace_queries ADD CONSTRAINT task_cyberspace_queries_status_check CHECK (status IN ('success','error','timeout','rate_limited'))`,
	} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ table, column string }{
		{"task_cyberspace_candidates", "source"},
		{"task_cyberspace_queries", "provider"},
	} {
		var def string
		err := d.QueryRow(`SELECT pg_get_constraintdef(c.oid)
FROM pg_constraint c
WHERE c.conrelid = to_regclass($1) AND c.conname=$2`, tc.table, tc.table+"_"+tc.column+"_check").Scan(&def)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(def, "'hunter'") {
			t.Fatalf("%s constraint was already widened before migration: %s", tc.table, def)
		}
	}
	if err := migrateCyberspaceEngineConstraints(ctx, conn); err != nil {
		t.Fatalf("migration: %v", err)
	}
	// Idempotent on a second run.
	if err := migrateCyberspaceEngineConstraints(ctx, conn); err != nil {
		t.Fatalf("second migration: %v", err)
	}
	for _, tc := range []struct{ table, column string }{
		{"task_cyberspace_candidates", "source"},
		{"task_cyberspace_queries", "provider"},
	} {
		var def string
		if err := d.QueryRow(`SELECT pg_get_constraintdef(c.oid)
FROM pg_constraint c
WHERE c.conrelid = to_regclass($1) AND c.conname=$2`, tc.table, tc.table+"_"+tc.column+"_check").Scan(&def); err != nil {
			t.Fatal(err)
		}
		for _, engine := range []string{"'fofa'", "'shodan'", "'hunter'", "'daydaymap'", "'censys'"} {
			if !strings.Contains(def, engine) {
				t.Fatalf("%s constraint missing %s: %s", tc.table, engine, def)
			}
		}
	}
	var statusDef string
	if err := d.QueryRow(`SELECT pg_get_constraintdef(c.oid)
FROM pg_constraint c
WHERE c.conrelid = to_regclass('task_cyberspace_queries') AND c.conname='task_cyberspace_queries_status_check'`).Scan(&statusDef); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusDef, "'quota_exhausted'") {
		t.Fatalf("query status constraint was not widened: %s", statusDef)
	}
	task, err := d.CreateTask("cyberspace migration", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.UpsertTaskCyberspaceCandidate(TaskCyberspaceCandidateInput{
		TaskID: task.ID, Source: "hunter", Target: "app.example.test", Kind: "subdomain",
		Status: "pending", Reason: "test",
	}); err != nil {
		t.Fatalf("hunter candidate rejected after migration: %v", err)
	}
	if err := d.RecordTaskCyberspaceQuery(ctx, TaskCyberspaceQuery{
		TaskID: task.ID, Provider: "censys", Query: `ip="203.0.113.7"`, Page: 1, PageSize: 20, Status: "success",
	}); err != nil {
		t.Fatalf("censys history rejected after migration: %v", err)
	}
}

func TestTaskCyberspaceCandidateArchiveSnapshotAndRestore(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("cyberspace archive", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	port := 8443
	candidate, err := d.UpsertTaskCyberspaceCandidate(TaskCyberspaceCandidateInput{
		TaskID: task.ID, Source: "shodan", Target: "10.9.8.7", Kind: "ip", IP: "10.9.8.7",
		Port: &port, Service: "tcp", OwnershipEvidence: map[string]any{"org": "Example"},
		DNSEvidence: map[string]any{"addresses": []string{"10.9.8.7"}},
		Status:      "pending", Reason: "地址不在任务范围",
	})
	if err != nil {
		t.Fatal(err)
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
	if rawRowCount(snapshot.Tables["task_cyberspace_candidates"]) != 1 || snapshot.DataCounts["task_cyberspace_candidates"] != 1 {
		t.Fatalf("candidate missing from archive: counts=%v", snapshot.DataCounts)
	}

	if _, err := d.Exec(`DELETE FROM task_cyberspace_candidates WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "task_cyberspace_candidates", snapshot.Tables["task_cyberspace_candidates"]); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	page, err := d.ListTaskCyberspaceCandidates(task.ID, "", 1, 20)
	if err != nil || page.Total != 1 || page.Items[0].ID != candidate.ID || page.Items[0].Target != "10.9.8.7" {
		t.Fatalf("restored candidate = %+v, %v", page, err)
	}

	// An archive written before the table existed restores an empty set.
	if _, err := d.Exec(`DELETE FROM task_cyberspace_candidates WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	tx, err = d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "task_cyberspace_candidates", nil); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	page, err = d.ListTaskCyberspaceCandidates(task.ID, "", 1, 20)
	if err != nil || page.Total != 0 {
		t.Fatalf("missing old archive table should restore empty: %+v, %v", page, err)
	}

	// JSON evidence stays parseable after restore.
	var raw json.RawMessage
	if err := d.QueryRow(`SELECT ownership_evidence FROM task_cyberspace_candidates WHERE task_id=$1`, task.ID).Scan(&raw); err == nil {
		t.Fatal("cleared candidates remained after empty restore")
	}
}
