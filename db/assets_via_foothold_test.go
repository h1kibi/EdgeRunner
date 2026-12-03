package db

import (
	"database/sql"
	"fmt"
	"testing"
)

func createViaFootholdTestTask(t *testing.T, d *DB) int64 {
	t.Helper()
	task, err := d.CreateTask("via foothold assets", "via foothold", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return task.ID
}

func TestUpsertIPMergesSameFootholdInstance(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	taskID := createViaFootholdTestTask(t, d)
	defer func() {
		_, _ = assets.DeleteByTaskID(taskID)
		_ = d.DeleteTask(taskID)
	}()

	zone := fmt.Sprintf("task:%d:via:fh:11", taskID)
	req := UpsertIPReq{IP: "10.9.8.7", TaskID: taskID, NetworkZone: zone, ViaAssetID: 5, ViaFootholdID: 11}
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
	if count != 1 || !foothold.Valid || foothold.Int64 != 11 {
		t.Fatalf("rows=%d via_foothold_id=%v", count, foothold)
	}
}

func TestUpsertIPSplitsFootholdInstances(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	taskID := createViaFootholdTestTask(t, d)
	defer func() {
		_, _ = assets.DeleteByTaskID(taskID)
		_ = d.DeleteTask(taskID)
	}()

	zoneA := fmt.Sprintf("task:%d:via:fh:11", taskID)
	zoneB := fmt.Sprintf("task:%d:via:fh:12", taskID)
	idA, err := assets.UpsertIP(UpsertIPReq{IP: "10.9.8.7", TaskID: taskID, NetworkZone: zoneA, ViaAssetID: 5, ViaFootholdID: 11})
	if err != nil {
		t.Fatal(err)
	}
	idB, err := assets.UpsertIP(UpsertIPReq{IP: "10.9.8.7", TaskID: taskID, NetworkZone: zoneB, ViaAssetID: 5, ViaFootholdID: 12})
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
	if instances[11] != zoneA || instances[12] != zoneB {
		t.Fatalf("instances = %+v", instances)
	}
}

func TestUpsertIPKeepsLegacyViaAssetZone(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	taskID := createViaFootholdTestTask(t, d)
	defer func() {
		_, _ = assets.DeleteByTaskID(taskID)
		_ = d.DeleteTask(taskID)
	}()

	zone := fmt.Sprintf("task:%d:via:5", taskID)
	id, err := assets.UpsertIP(UpsertIPReq{IP: "10.9.8.8", TaskID: taskID, NetworkZone: zone, ViaAssetID: 5})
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
