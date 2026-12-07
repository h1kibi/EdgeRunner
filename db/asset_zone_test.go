package db

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func createZoneTestTask(t *testing.T, d *DB, label string) int64 {
	t.Helper()
	task, err := d.CreateTask(label, "zone isolation", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return task.ID
}

func TestAssetNetworkZoneIsolatesPrivateTaskAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	taskA := createZoneTestTask(t, d, "zone task A")
	taskB := createZoneTestTask(t, d, "zone task B")
	t.Cleanup(func() {
		_, _ = assets.DeleteByTaskID(taskA)
		_, _ = assets.DeleteByTaskID(taskB)
		_ = d.DeleteTask(taskA)
		_ = d.DeleteTask(taskB)
	})

	ipA, err := assets.UpsertIP(UpsertIPReq{IP: "172.18.0.2", TaskID: taskA})
	if err != nil {
		t.Fatal(err)
	}
	svcA, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://172.18.0.2:8080", TaskID: taskA})
	if err != nil {
		t.Fatal(err)
	}
	ipB, err := assets.UpsertIP(UpsertIPReq{IP: "172.18.0.2", TaskID: taskB})
	if err != nil {
		t.Fatal(err)
	}
	svcB, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://172.18.0.2:8080", TaskID: taskB})
	if err != nil {
		t.Fatal(err)
	}
	if ipA == ipB || svcA == svcB {
		t.Fatalf("private assets merged across tasks: ip %d/%d service %d/%d", ipA, ipB, svcA, svcB)
	}
	for _, taskID := range []int64{taskA, taskB} {
		if err := assets.AddAutoScope(taskID, "ip", "", "", "172.18.0.2", ""); err != nil {
			t.Fatal(err)
		}
		if err := assets.AddAutoScope(taskID, "service", "", "http://172.18.0.2:8080", "172.18.0.2", ""); err != nil {
			t.Fatal(err)
		}
	}
	for id, want := range map[int64]string{
		ipA:  fmt.Sprintf("task:%d:direct", taskA),
		svcA: fmt.Sprintf("task:%d:direct", taskA),
		ipB:  fmt.Sprintf("task:%d:direct", taskB),
		svcB: fmt.Sprintf("task:%d:direct", taskB),
	} {
		var zone string
		if err := d.QueryRow(`SELECT network_zone FROM assets WHERE id=$1`, id).Scan(&zone); err != nil {
			t.Fatal(err)
		}
		if zone != want {
			t.Fatalf("asset %d zone=%q want %q", id, zone, want)
		}
	}

	for taskID, own := range map[int64][]int64{taskA: {ipA, svcA}, taskB: {ipB, svcB}} {
		rows, err := assets.QueryByTask(taskID, "", 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != len(own) {
			t.Fatalf("task %d assets=%d want %d", taskID, len(rows), len(own))
		}
		for _, row := range rows {
			found := false
			for _, id := range own {
				found = found || row.ID == id
			}
			if !found {
				t.Fatalf("task %d leaked asset %d", taskID, row.ID)
			}
		}
		cov, err := assets.TaskCoverage(taskID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if cov.Denominator != 2 {
			t.Fatalf("task %d coverage denominator=%d want 2", taskID, cov.Denominator)
		}
	}
}

func TestAssetNetworkZoneSkipsBareCIDRCompanyAttribution(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	suffix := time.Now().UnixNano()
	var companyA, companyB int64
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`,
		fmt.Sprintf("Zone Corp A %d", suffix), fmt.Sprintf("zone-corp-a-%d", suffix)).Scan(&companyA); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`,
		fmt.Sprintf("Zone Corp B %d", suffix), fmt.Sprintf("zone-corp-b-%d", suffix)).Scan(&companyB); err != nil {
		t.Fatal(err)
	}
	for _, companyID := range []int64{companyA, companyB} {
		if _, err := d.Exec(`INSERT INTO company_scope(company_id,kind,net,raw) VALUES($1,'cidr','192.168.0.0/16','192.168.0.0/16')`, companyID); err != nil {
			t.Fatal(err)
		}
	}

	taskA, err := d.CreateTaskWithOptions("zone corp A", "goal", TaskCreateOptions{CompanyIDs: []int64{companyA}})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := d.CreateTaskWithOptions("zone corp B", "goal", TaskCreateOptions{CompanyIDs: []int64{companyB}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = assets.DeleteByTaskID(taskA.ID)
		_, _ = assets.DeleteByTaskID(taskB.ID)
		_ = d.DeleteTask(taskA.ID)
		_ = d.DeleteTask(taskB.ID)
		_, _ = d.Exec(`DELETE FROM company_scope WHERE company_id IN ($1,$2)`, companyA, companyB)
		_, _ = d.Exec(`DELETE FROM companies WHERE id IN ($1,$2)`, companyA, companyB)
	})

	ipA, err := assets.UpsertIP(UpsertIPReq{IP: "192.168.1.23", TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	ipB, err := assets.UpsertIP(UpsertIPReq{IP: "192.168.1.23", TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	if ipA == ipB {
		t.Fatal("private task assets merged across companies")
	}
	for _, id := range []int64{ipA, ipB} {
		var companyID *int64
		if err := d.QueryRow(`SELECT company_id FROM assets WHERE id=$1`, id).Scan(&companyID); err != nil {
			t.Fatal(err)
		}
		if companyID != nil {
			t.Fatalf("asset %d cross-assigned company %d from shared 192.168.0.0/16", id, *companyID)
		}
	}
}

func TestAssetNetworkZoneKeepsPublicAssetsGlobal(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	domain := fmt.Sprintf("zone-public-%d.example.com", time.Now().UnixNano())
	taskA, err := d.CreateTask("zone public A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := d.CreateTask("zone public B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	first, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	second, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(taskA.ID)
		_ = d.DeleteTask(taskB.ID)
		_, _ = assets.DeleteByIDs([]int64{first})
	})
	if first != second {
		t.Fatalf("public asset split across tasks: %d != %d", first, second)
	}
	var zone string
	var taskCount int
	if err := d.QueryRow(`SELECT network_zone, cardinality(task_ids) FROM assets WHERE id=$1`, first).Scan(&zone, &taskCount); err != nil {
		t.Fatal(err)
	}
	if zone != "global" {
		t.Fatalf("public asset zone=%q", zone)
	}
	if taskCount != 2 {
		t.Fatalf("public asset task count=%d", taskCount)
	}
}

func TestLegacyArchiveRestoreFillsNetworkZone(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task := createZoneTestTask(t, d, "legacy zone archive")
	domain := fmt.Sprintf("legacy-zone-%d.example.com", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task})
	if err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task, "root_domain", domain, "", "", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1`, domain)
		_ = d.DeleteTask(task)
	})
	if err := d.SetPaused(task, true); err != nil {
		t.Fatal(err)
	}

	job, err := d.QueueTaskArchive(task, testArchiveLabels)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task)
	if err != nil {
		t.Fatal(err)
	}
	strip := func(table string, fields ...string) {
		raw := snapshot.Tables[table]
		if len(raw) == 0 {
			return
		}
		var rows []map[string]any
		if err := json.Unmarshal(raw, &rows); err != nil {
			t.Fatalf("decode %s: %v", table, err)
		}
		for _, row := range rows {
			for _, field := range fields {
				delete(row, field)
			}
		}
		snapshot.Tables[table], _ = json.Marshal(rows)
	}
	strip("assets", "network_zone", "via_asset_id")
	strip("task_scope", "network_zone", "origin_asset_id")
	strip("tasks", "finish_reason")
	strip("findings", "triage_refs", "triage_reason")

	if err := d.CompleteTaskArchive(job.ID, snapshot, "legacy-zone.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(job.ID, snapshot, 0); err != nil {
		t.Fatalf("legacy restore: %v", err)
	}

	var zone string
	if err := d.QueryRow(`SELECT network_zone FROM assets WHERE domain=$1`, domain).Scan(&zone); err != nil {
		t.Fatal(err)
	}
	if zone != "global" {
		t.Fatalf("restored asset zone=%q", zone)
	}
	var scopeZone string
	if err := d.QueryRow(`SELECT network_zone FROM task_scope WHERE task_id=$1 AND domain=$2`,
		task, domain).Scan(&scopeZone); err != nil {
		t.Fatal(err)
	}
	if scopeZone != "global" {
		t.Fatalf("restored scope zone=%q", scopeZone)
	}
	if _, err := d.Assets().GetByIDs([]int64{assetID}); err != nil {
		t.Fatal(err)
	}
}
