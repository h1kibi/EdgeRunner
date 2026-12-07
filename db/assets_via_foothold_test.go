package db

import (
	"database/sql"
	"fmt"
	"testing"
)

func createViaFootholdLedgerRow(t *testing.T, d *DB, taskID, assetID int64, pivot string) TaskFoothold {
	t.Helper()
	foothold, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: "ssh", Privilege: "user", PivotName: pivot,
	})
	if err != nil {
		t.Fatalf("create foothold ledger row: %v", err)
	}
	return foothold
}

func TestUpsertIPMergesSameFootholdInstance(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, viaAssetID := newFootholdCredentialTestTask(t, d, "via-merge")
	taskID := task.ID
	defer func() {
		_, _ = assets.DeleteByTaskID(taskID)
		_ = d.DeleteTask(taskID)
	}()

	ledger := createViaFootholdLedgerRow(t, d, taskID, viaAssetID, "pivot-merge")
	zone := fmt.Sprintf("task:%d:via:fh:%d", taskID, ledger.ID)
	req := UpsertIPReq{IP: "10.9.8.7", TaskID: taskID, NetworkZone: zone, ViaAssetID: viaAssetID, ViaFootholdID: ledger.ID}
	first, err := assets.UpsertIP(req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := assets.UpsertIP(req)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("same instance produced two rows: %d / %d", first, second)
	}
	var count int
	var foothold sql.NullInt64
	if err := d.QueryRow(`SELECT count(*), min(via_foothold_id) FROM assets
WHERE type='ip' AND ip=$1 AND network_zone=$2`, "10.9.8.7", zone).Scan(&count, &foothold); err != nil {
		t.Fatal(err)
	}
	if count != 1 || !foothold.Valid || foothold.Int64 != ledger.ID {
		t.Fatalf("rows=%d via_foothold_id=%v", count, foothold)
	}
}

func TestUpsertIPSplitsFootholdInstances(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, entryAssetID := newFootholdCredentialTestTask(t, d, "via-split")
	taskID := task.ID
	defer func() {
		_, _ = assets.DeleteByTaskID(taskID)
		_ = d.DeleteTask(taskID)
	}()

	ledgerA := createViaFootholdLedgerRow(t, d, taskID, entryAssetID, "pivot-a")
	ledgerB := createViaFootholdLedgerRow(t, d, taskID, entryAssetID, "pivot-b")

	zoneA := fmt.Sprintf("task:%d:via:fh:%d", taskID, ledgerA.ID)
	zoneB := fmt.Sprintf("task:%d:via:fh:%d", taskID, ledgerB.ID)
	idA, err := assets.UpsertIP(UpsertIPReq{IP: "10.9.8.7", TaskID: taskID, NetworkZone: zoneA, ViaAssetID: entryAssetID, ViaFootholdID: ledgerA.ID})
	if err != nil {
		t.Fatal(err)
	}
	idB, err := assets.UpsertIP(UpsertIPReq{IP: "10.9.8.7", TaskID: taskID, NetworkZone: zoneB, ViaAssetID: entryAssetID, ViaFootholdID: ledgerB.ID})
	if err != nil {
		t.Fatal(err)
	}
	if idA == idB {
		t.Fatalf("two foothold instances merged into asset %d", idA)
	}

	rows, err := assets.QueryByTask(taskID, "ip", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("QueryByTask returned %d rows, want 2", len(rows))
	}
	instances := map[int64]string{}
	for _, row := range rows {
		if row.ViaFootholdID == nil {
			t.Fatalf("asset %d has no via_foothold_id", row.ID)
		}
		instances[*row.ViaFootholdID] = row.NetworkZone
	}
	if instances[ledgerA.ID] != zoneA || instances[ledgerB.ID] != zoneB {
		t.Fatalf("instances = %+v", instances)
	}
}

func TestUpsertIPKeepsLegacyViaAssetZone(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, viaAssetID := newFootholdCredentialTestTask(t, d, "via-legacy")
	taskID := task.ID
	defer func() {
		_, _ = assets.DeleteByTaskID(taskID)
		_ = d.DeleteTask(taskID)
	}()

	zone := fmt.Sprintf("task:%d:via:%d", taskID, viaAssetID)
	id, err := assets.UpsertIP(UpsertIPReq{IP: "10.9.8.8", TaskID: taskID, NetworkZone: zone, ViaAssetID: viaAssetID})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := assets.QueryByTask(taskID, "ip", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != id || rows[0].NetworkZone != zone || rows[0].ViaFootholdID != nil {
		t.Fatalf("legacy row = %+v", rows)
	}
}

func TestUpsertIPRejectsUnknownFoothold(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, viaAssetID := newFootholdCredentialTestTask(t, d, "via-invalid")
	taskID := task.ID
	defer func() {
		_, _ = assets.DeleteByTaskID(taskID)
		_ = d.DeleteTask(taskID)
	}()

	ledger := createViaFootholdLedgerRow(t, d, taskID, viaAssetID, "pivot-removed")
	if _, err := d.Exec(`DELETE FROM task_footholds WHERE id=$1`, ledger.ID); err != nil {
		t.Fatal(err)
	}
	zone := fmt.Sprintf("task:%d:via:fh:%d", taskID, ledger.ID)
	if _, err := assets.UpsertIP(UpsertIPReq{
		IP: "10.9.8.9", TaskID: taskID, NetworkZone: zone,
		ViaAssetID: viaAssetID, ViaFootholdID: ledger.ID,
	}); err == nil {
		t.Fatalf("UpsertIP accepted removed foothold ledger row %d", ledger.ID)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='ip' AND ip=$1 AND network_zone=$2`,
		"10.9.8.9", zone).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("rejected reference left %d asset rows", count)
	}
}

func TestAssetFootholdReferenceMigrationPreservesInventory(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, entryID := newFootholdCredentialTestTask(t, d, "via-migration")
	defer func() {
		_, _ = d.Assets().DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	stale := createViaFootholdLedgerRow(t, d, task.ID, entryID, "stale-entry")
	valid := createViaFootholdLedgerRow(t, d, task.ID, entryID, "valid-entry")
	if _, err := d.Exec(`ALTER TABLE assets DROP CONSTRAINT assets_via_foothold_id_fkey`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM task_footholds WHERE id=$1`, stale.ID); err != nil {
		t.Fatal(err)
	}
	staleZone := fmt.Sprintf("task:%d:via:fh:%d", task.ID, stale.ID)
	for _, in := range []UpsertIPReq{
		{IP: "10.94.0.1", TaskID: task.ID, NetworkZone: staleZone, ViaAssetID: entryID, ViaFootholdID: stale.ID},
		{IP: "10.94.0.2", TaskID: task.ID, NetworkZone: fmt.Sprintf("task:%d:via:fh:%d", task.ID, valid.ID), ViaAssetID: entryID, ViaFootholdID: valid.ID},
	} {
		if _, err := d.Assets().UpsertIP(in); err != nil {
			t.Fatal(err)
		}
	}
	migrated, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	rows, err := migrated.Assets().QueryByTask(task.ID, "ip", 10, 0)
	if err != nil || len(rows) != 2 {
		t.Fatalf("migration must preserve both assets: rows=%d, err=%v", len(rows), err)
	}
	for _, row := range rows {
		if row.ViaAssetID == nil || *row.ViaAssetID != entryID {
			t.Fatal("migration removed the entry asset reference")
		}
		switch row.IP {
		case "10.94.0.1":
			if row.ViaFootholdID != nil || row.NetworkZone != staleZone {
				t.Fatalf("migration changed historical inventory: %+v", row)
			}
		case "10.94.0.2":
			if row.ViaFootholdID == nil || *row.ViaFootholdID != valid.ID {
				t.Fatal("migration removed a valid ledger reference")
			}
		default:
			t.Fatalf("unexpected asset: %q", row.IP)
		}
	}
}
