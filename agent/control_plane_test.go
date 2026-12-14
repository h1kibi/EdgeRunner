package agent

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	"golang.org/x/crypto/ssh"
)

// newControlTestToolSet wires the real stores and a pivot manager for the
// control-plane tests. Registration is only meaningful with both ledgers.
func newControlTestToolSet(t *testing.T, d *db.DB, taskID int64) (*ToolSet, *pivot.Manager) {
	t.Helper()
	guard := egress.NewGuard()
	mgr := pivot.NewManager(pivot.Config{
		TaskID: taskID, Guard: guard, HostKeys: pivot.NewHostKeyStore(""), IdleTimeout: time.Hour,
	})
	t.Cleanup(mgr.Shutdown)
	ts := NewToolSet(d.Exploration(taskExplorationID(t, d, taskID)), "control-test")
	ts.SetTaskID(taskID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFootholdStore(d)
	ts.SetLedgerStore(d)
	ts.SetEgressGuard(guard)
	ts.SetPivotManager(mgr)
	return ts, mgr
}

func taskExplorationID(t *testing.T, d *db.DB, taskID int64) int64 {
	t.Helper()
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	return expID
}

// setControlOwner points fact writeback at the task's origin fact, matching a
// worker run where ownerNode is the running intent.
func setControlOwner(t *testing.T, d *db.DB, ts *ToolSet, taskID int64) {
	t.Helper()
	origin, err := d.Exploration(taskExplorationID(t, d, taskID)).OriginFactID()
	if err != nil || origin <= 0 {
		t.Fatalf("origin fact = %d err=%v", origin, err)
	}
	ts.SetOwnerNode(origin)
}

// authOKAnchors counts auth_ok fact nodes and how many of them anchor assetID.
func authOKAnchors(t *testing.T, d *db.DB, taskID, assetID int64) (facts, anchored int) {
	t.Helper()
	expID := taskExplorationID(t, d, taskID)
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND payload->>'progress_event'='auth_ok'`, expID).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if assetID > 0 {
		if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes n
JOIN exploration_anchors ea ON ea.node_id=n.id
WHERE n.exploration_id=$1 AND n.payload->>'progress_event'='auth_ok' AND ea.asset_id=$2`, expID, assetID).Scan(&anchored); err != nil {
			t.Fatal(err)
		}
	}
	return facts, anchored
}

func activeFootholds(t *testing.T, d *db.DB, taskID, assetID int64, kind, pivotName string) []db.TaskFoothold {
	t.Helper()
	rows, err := d.ListTaskFootholds(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var out []db.TaskFoothold
	for _, row := range rows {
		if row.AssetID == assetID && row.Kind == kind && row.PivotName == pivotName &&
			(row.State == "active" || row.State == "degraded") {
			out = append(out, row)
		}
	}
	return out
}

func TestRegisterControlPointDirectSSH(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("control direct ssh", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	reg, err := ts.registerControlPoint(controlPoint{
		Kind: "ssh", Host: "10.77.0.5", Port: 22, Service: "ssh", Username: "alice",
		Fingerprint: sshEntryFingerprint("alice", "10.77.0.5", 22), Note: "SSH 连接成功并执行",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantZone := fmt.Sprintf("task:%d:direct", task.ID)
	if reg.NetworkZone != wantZone || reg.FootholdID <= 0 {
		t.Fatalf("registration = %+v, want zone=%q with foothold id", reg, wantZone)
	}
	rows := activeFootholds(t, d, task.ID, reg.AssetID, "ssh", "")
	if len(rows) != 1 {
		t.Fatalf("active ssh footholds = %+v", rows)
	}
	if rows[0].Privilege != "user" || rows[0].EntryFingerprint != "ssh|alice|10.77.0.5|22" {
		t.Fatalf("foothold = %+v", rows[0])
	}
	if rows[0].InstanceEpoch != 0 || rows[0].LastVerifiedAt == nil {
		t.Fatalf("foothold epoch/verified = %+v", rows[0])
	}
	assets, err := d.Assets().GetByIDs([]int64{reg.AssetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
	if assets[0].NetworkZone != wantZone || assets[0].ViaFootholdID != nil || assets[0].ViaAssetID != nil {
		t.Fatalf("direct asset = %+v", assets[0])
	}
	if !assetHasPortService(assets[0], 22, "ssh") {
		t.Fatalf("direct asset ports = %+v", assets[0].OpenPorts)
	}
}

func TestRegisterControlPointViaPivotUsesFootholdZone(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("control via pivot", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	parentAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.77.0.5", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	parent, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: parentAsset, Kind: "ssh", PivotName: "jump",
		State: "active", InstanceEpoch: 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ts.registerControlPoint(controlPoint{
		Kind: "ssh", Host: "10.77.1.9", Port: 22, Service: "ssh", Username: "svc",
		Pivot: "jump", PivotEpoch: parent.InstanceEpoch,
		Fingerprint: sshEntryFingerprint("svc", "10.77.1.9", 22),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantZone := fmt.Sprintf("task:%d:via:fh:%d", task.ID, parent.ID)
	if reg.NetworkZone != wantZone || reg.ViaFootholdID != parent.ID || reg.ViaAssetID != parentAsset {
		t.Fatalf("registration = %+v, want zone=%q viaAsset=%d viaFoothold=%d", reg, wantZone, parentAsset, parent.ID)
	}
	if wantZone == fmt.Sprintf("task:%d:direct", task.ID) {
		t.Fatal("via zone must differ from direct")
	}
	assets, err := d.Assets().GetByIDs([]int64{reg.AssetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
	if assets[0].NetworkZone != wantZone || assets[0].ViaFootholdID == nil || *assets[0].ViaFootholdID != parent.ID {
		t.Fatalf("via asset = %+v", assets[0])
	}
	rows := activeFootholds(t, d, task.ID, reg.AssetID, "ssh", "jump")
	if len(rows) != 1 || rows[0].InstanceEpoch != parent.InstanceEpoch {
		t.Fatalf("via foothold = %+v", rows)
	}
}

func TestRegisterControlPointRequiresLivePivotFoothold(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("control missing pivot", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	_, err = ts.registerControlPoint(controlPoint{
		Kind: "ssh", Host: "10.77.4.4", Port: 22, Service: "ssh", Username: "alice",
		Pivot: "missing", PivotEpoch: 1,
	})
	if err == nil {
		t.Fatal("unregistered pivot must not produce a direct asset")
	}
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil || len(rows) != 0 {
		t.Fatalf("footholds = %+v err=%v", rows, err)
	}
	assets, err := d.Assets().QueryByTask(task.ID, "", 100, 0)
	if err != nil || len(assets) != 0 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
}

func TestRegisterControlPointRepeatedSuccessKeepsOneActiveRow(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("control repeat", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	cp := controlPoint{
		Kind: "ssh", Host: "10.77.2.7", Port: 22, Service: "ssh", Username: "alice",
		Fingerprint: sshEntryFingerprint("alice", "10.77.2.7", 22),
	}
	first, err := ts.registerControlPoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ts.registerControlPoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	if first.FootholdID != second.FootholdID || first.AssetID != second.AssetID {
		t.Fatalf("repeated success created a new row: first=%+v second=%+v", first, second)
	}
	if rows := activeFootholds(t, d, task.ID, first.AssetID, "ssh", ""); len(rows) != 1 {
		t.Fatalf("active rows = %+v", rows)
	}
}

func TestRegisterControlPointExpiredFootholdStaysExpired(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("control expired", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	parentAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.77.0.5", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	parent, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: parentAsset, Kind: "ssh", PivotName: "jump",
		State: "active", InstanceEpoch: 200,
	})
	if err != nil {
		t.Fatal(err)
	}
	zone, viaAssetID, viaFootholdID := ts.footholdZone("jump", parent.InstanceEpoch)
	targetAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{
		IP: "10.77.3.8", TaskID: task.ID, NetworkZone: zone,
		ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
	})
	if err != nil {
		t.Fatal(err)
	}
	old, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: targetAsset, Kind: "ssh", PivotName: "jump",
		State: "expired", InstanceEpoch: 100, EntryFingerprint: "ssh|old|10.77.3.8|22",
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ts.registerControlPoint(controlPoint{
		Kind: "ssh", Host: "10.77.3.8", Port: 22, Service: "ssh", Username: "new",
		Pivot: "jump", PivotEpoch: parent.InstanceEpoch,
		Fingerprint: sshEntryFingerprint("new", "10.77.3.8", 22),
	})
	if err != nil {
		t.Fatal(err)
	}
	if reg.FootholdID == old.ID {
		t.Fatalf("expired foothold %d was reactivated", old.ID)
	}
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var oldRow *db.TaskFoothold
	for i := range rows {
		if rows[i].ID == old.ID {
			oldRow = &rows[i]
		}
	}
	if oldRow == nil || oldRow.State != "expired" {
		t.Fatalf("expired row = %+v", oldRow)
	}
	active := activeFootholds(t, d, task.ID, targetAsset, "ssh", "jump")
	if len(active) != 1 || active[0].ID != reg.FootholdID || active[0].InstanceEpoch != parent.InstanceEpoch {
		t.Fatalf("active rows = %+v", active)
	}
}

func TestRecordPivotFootholdAutoRegistersBridgeEntry(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot bridge entry", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	sess := &pivot.Session{
		ID: 1, Name: "web", Mode: pivot.ModeHTTPBridge,
		StartedAt: time.Unix(0, 1_700_000_000_000_000_000), EntryFingerprint: "bridge-entry",
	}
	outcome, err := ts.recordPivotFoothold(sess, pivotEntry{BridgeURL: "http://10.77.0.20:8080/shell.php"}, 0, "", "已部署")
	if err != nil || !outcome.Registered || outcome.FootholdID <= 0 {
		t.Fatalf("outcome = %+v err=%v", outcome, err)
	}
	wantZone := fmt.Sprintf("task:%d:direct", task.ID)
	if outcome.NetworkZone != wantZone {
		t.Fatalf("zone = %q, want %q", outcome.NetworkZone, wantZone)
	}
	assets, err := d.Assets().GetByIDs([]int64{outcome.AssetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
	if assets[0].IP != "10.77.0.20" || assets[0].NetworkZone != wantZone || !assetHasPortService(assets[0], 8080, "http") {
		t.Fatalf("bridge asset = %+v", assets[0])
	}
	rows := activeFootholds(t, d, task.ID, outcome.AssetID, "webshell", "web")
	if len(rows) != 1 {
		t.Fatalf("bridge foothold = %+v", rows)
	}
}

func TestRecordPivotFootholdReportsUnresolvedEntry(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot unresolved entry", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	outcome, err := ts.recordPivotFoothold(&pivot.Session{
		ID: 2, Name: "broken", Mode: pivot.ModeHTTPBridge, StartedAt: time.Now(),
	}, pivotEntry{}, 0, "", "")
	if err != nil {
		t.Fatalf("unresolved entry must not block the session: %v", err)
	}
	if outcome.Registered || outcome.Reason == "" {
		t.Fatalf("outcome = %+v, want registered=false with reason", outcome)
	}
}

func TestPivotOpenAutoRegistersEntryThroughParent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot open auto", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)

	redisHost, redisPort := newFakeRedisServer(t)
	parent, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "parent", Mode: pivot.ModePortForward, Host: redisHost, Port: redisPort,
	}, pivot.Auth{})
	if err != nil {
		t.Fatal(err)
	}
	parentAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.77.0.9", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	parentFH, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: parentAsset, Kind: "rce_shell", PivotName: "parent",
		State: "active", InstanceEpoch: parent.StartedAt.UnixNano(),
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, _ := json.Marshal(map[string]any{
		"name": "child", "mode": pivot.ModePortForward, "via_pivot": "parent",
		"host": redisHost, "port": redisPort,
	})
	res, err := ts.pivotOpen().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("pivot_open failed: err=%v result=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["foothold_registered"] != true {
		t.Fatalf("pivot_open result = %s", res.Flatten())
	}
	footholdID := int64(out["foothold_id"].(float64))
	if footholdID <= 0 {
		t.Fatalf("foothold_id = %v", out["foothold_id"])
	}
	wantZone := fmt.Sprintf("task:%d:via:fh:%d", task.ID, parentFH.ID)
	if out["network_zone"] != wantZone {
		t.Fatalf("network_zone = %v, want %q", out["network_zone"], wantZone)
	}
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var child *db.TaskFoothold
	for i := range rows {
		if rows[i].ID == footholdID {
			child = &rows[i]
		}
	}
	if child == nil || child.PivotName != "child" || child.Kind != "rce_shell" {
		t.Fatalf("child foothold = %+v", child)
	}
	assets, err := d.Assets().GetByIDs([]int64{child.AssetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
	if assets[0].NetworkZone != wantZone || assets[0].ViaFootholdID == nil || *assets[0].ViaFootholdID != parentFH.ID {
		t.Fatalf("child asset = %+v", assets[0])
	}
}

func TestSSHExecRegistersFootholdThroughLivePivot(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("ssh exec control", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)

	sshHost, sshPort := newExecSSHServer(t, "alice", "s3cr3t")
	sess, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "pf", Mode: pivot.ModePortForward, Host: sshHost, Port: sshPort,
	}, pivot.Auth{})
	if err != nil {
		t.Fatal(err)
	}
	parentAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.77.0.11", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	parentFH, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: parentAsset, Kind: "rce_shell", PivotName: "pf",
		State: "active", InstanceEpoch: sess.StartedAt.UnixNano(),
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, _ := json.Marshal(map[string]any{
		"host": sshHost, "port": sshPort, "username": "alice", "password": "s3cr3t",
		"command": "id", "pivot": "pf",
	})
	res, err := ts.sshExec().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("ssh_exec failed: err=%v result=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(out["stdout"]), "uid=0") {
		t.Fatalf("stdout = %v", out["stdout"])
	}
	if out["foothold_registered"] != true {
		t.Fatalf("ssh_exec result = %s", res.Flatten())
	}
	wantZone := fmt.Sprintf("task:%d:via:fh:%d", task.ID, parentFH.ID)
	if out["network_zone"] != wantZone || int64(out["via_foothold_id"].(float64)) != parentFH.ID {
		t.Fatalf("control fields = %v", out)
	}
	footholdID := int64(out["foothold_id"].(float64))
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sshRow *db.TaskFoothold
	for i := range rows {
		if rows[i].ID == footholdID {
			sshRow = &rows[i]
		}
	}
	if sshRow == nil || sshRow.Kind != "ssh" || sshRow.PivotName != "pf" {
		t.Fatalf("ssh foothold = %+v", sshRow)
	}
	if sshRow.EntryFingerprint != fmt.Sprintf("ssh|alice|%s|%d", sshHost, sshPort) {
		t.Fatalf("fingerprint = %q", sshRow.EntryFingerprint)
	}
	assets, err := d.Assets().GetByIDs([]int64{sshRow.AssetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
	if assets[0].NetworkZone != wantZone || assets[0].ViaFootholdID == nil || *assets[0].ViaFootholdID != parentFH.ID {
		t.Fatalf("ssh asset = %+v", assets[0])
	}
}

// pivot_open with an SSH credential is a real authentication attempt: it must
// respect the breaker and the per-target budget, and it must write the matrix.
func TestPivotOpenSSHRecordsAttemptAndEnforcesBudget(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot ssh credential", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)

	sshHost, sshPort := newExecSSHServer(t, "alice", "s3cr3t")
	if _, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "jump", Mode: pivot.ModePortForward, Host: sshHost, Port: sshPort,
	}, pivot.Auth{}); err != nil {
		t.Fatal(err)
	}

	base := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	svc := &cellRecordingService{verifyCredentialService: base}
	cred, err := svc.StoreCandidate(task.ID, db.TaskCredential{
		Role: "ssh", Kind: "password", Username: "alice", Protocol: "ssh",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(1)

	raw, _ := json.Marshal(map[string]any{
		"name": "sshlog", "mode": pivot.ModeSSH, "via_pivot": "jump",
		"host": sshHost, "port": sshPort, "user": "alice",
		"credential_id": cred.ID, "network_zone": "global",
	})
	res, err := ts.pivotOpen().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("pivot_open failed: err=%v result=%s", err, res.Flatten())
	}
	if len(svc.statuses) != 1 || svc.statuses[0] != "ssh:"+db.AttemptOK {
		t.Fatalf("pivot SSH auth outcome = %v", svc.statuses)
	}
	if svc.keys[0].Identity != "alice" || svc.keys[0].Zone != "global" {
		t.Fatalf("cell key = %+v, want alice/global", svc.keys[0])
	}

	// Reusing the session name fails before the target is contacted and must
	// not add another authentication cell.
	base.used = 0
	raw, _ = json.Marshal(map[string]any{
		"name": "sshlog", "mode": pivot.ModeSSH, "via_pivot": "jump",
		"host": sshHost, "port": sshPort, "user": "alice",
		"credential_id": cred.ID, "network_zone": "global",
	})
	res, err = ts.pivotOpen().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "已存在") {
		t.Fatalf("duplicate pivot name was not refused: %s", res.Flatten())
	}
	if len(svc.statuses) != 1 {
		t.Fatalf("duplicate pivot name wrote an authentication cell: %v", svc.statuses)
	}

	// The first attempt consumed the single allowed try.
	base.used = 1
	raw, _ = json.Marshal(map[string]any{
		"name": "sshlog2", "mode": pivot.ModeSSH, "via_pivot": "jump",
		"host": sshHost, "port": sshPort, "user": "alice",
		"credential_id": cred.ID, "network_zone": "global",
	})
	res, err = ts.pivotOpen().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
		t.Fatalf("pivot SSH budget not enforced: %s", res.Flatten())
	}
	if len(svc.statuses) != 1 {
		t.Fatalf("refused attempt wrote another cell: %v", svc.statuses)
	}
}

func TestSSHExecFailedCommandLeavesNoFoothold(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("ssh exec failure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	if _, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "dead", Mode: pivot.ModePortForward, Host: "127.0.0.1", Port: addr.Port,
	}, pivot.Auth{}); err != nil {
		t.Fatal(err)
	}

	raw, _ := json.Marshal(map[string]any{
		"host": "127.0.0.1", "port": addr.Port, "username": "alice",
		"password": "s3cr3t", "command": "id", "pivot": "dead",
	})
	res, err := ts.sshExec().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("handshake against a closed listener succeeded: %s", res.Flatten())
	}
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil || len(rows) != 0 {
		t.Fatalf("failed connection left footholds: %+v err=%v", rows, err)
	}
}

func TestDBInspectRegistersDBExecFoothold(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("db inspect control", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	setControlOwner(t, d, ts, task.ID)

	redisHost, redisPort := newFakeRedisServer(t)
	sess, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "dbpf", Mode: pivot.ModePortForward, Host: redisHost, Port: redisPort,
	}, pivot.Auth{})
	if err != nil {
		t.Fatal(err)
	}
	parentAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.77.0.12", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	parentFH, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: parentAsset, Kind: "rce_shell", PivotName: "dbpf",
		State: "active", InstanceEpoch: sess.StartedAt.UnixNano(),
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := &controlCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(task.ID, db.TaskCredential{
		Role: "db", Kind: "password", Username: "default", Protocol: "redis",
	}, "redis-secret")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetCredentialService(svc)

	raw, _ := json.Marshal(map[string]any{
		"kind": "redis", "host": redisHost, "port": redisPort, "username": "default",
		"credential_id": cred.ID, "pivot": "dbpf", "mode": "ping",
	})
	res, err := ts.dbInspect().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("db_inspect failed: err=%v result=%s", err, res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "redis:auth_ok" {
		t.Fatalf("credential attempts = %v", svc.recorded)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	wantZone := fmt.Sprintf("task:%d:via:fh:%d", task.ID, parentFH.ID)
	if out["network_zone"] != wantZone || int64(out["via_foothold_id"].(float64)) != parentFH.ID {
		t.Fatalf("control fields = %v", out)
	}
	footholdID := int64(out["foothold_id"].(float64))
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var dbRow *db.TaskFoothold
	for i := range rows {
		if rows[i].ID == footholdID {
			dbRow = &rows[i]
		}
	}
	if dbRow == nil || dbRow.Kind != "db_exec" || dbRow.PivotName != "dbpf" {
		t.Fatalf("db foothold = %+v", dbRow)
	}
	if dbRow.EntryFingerprint != fmt.Sprintf("db|redis|default|%s|%d", redisHost, redisPort) {
		t.Fatalf("fingerprint = %q", dbRow.EntryFingerprint)
	}
	assets, err := d.Assets().GetByIDs([]int64{dbRow.AssetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
	if assets[0].NetworkZone != wantZone || assets[0].ViaFootholdID == nil || *assets[0].ViaFootholdID != parentFH.ID {
		t.Fatalf("db asset = %+v", assets[0])
	}
	facts, anchored := authOKAnchors(t, d, task.ID, dbRow.AssetID)
	if facts != 1 || anchored != 1 {
		t.Fatalf("auth_ok facts=%d anchored=%d, want 1/1 on asset %d", facts, anchored, dbRow.AssetID)
	}
}

func TestCredentialVerifySSHRegistersControlPoint(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential verify ssh control", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	setControlOwner(t, d, ts, task.ID)

	sshHost, sshPort := newTestSSHServer(t, "alice", "s3cr3t")
	sess, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "verifypf", Mode: pivot.ModePortForward, Host: sshHost, Port: sshPort,
	}, pivot.Auth{})
	if err != nil {
		t.Fatal(err)
	}
	parentAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.77.0.13", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	parentFH, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: parentAsset, Kind: "rce_shell", PivotName: "verifypf",
		State: "active", InstanceEpoch: sess.StartedAt.UnixNano(),
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := &controlCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(task.ID, db.TaskCredential{
		Role: "ssh", Kind: "password", Username: "alice", Protocol: "ssh",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetCredentialService(svc)

	raw, _ := json.Marshal(map[string]any{
		"credential_id": cred.ID, "target": sshHost, "port": sshPort,
		"protocol": "ssh", "pivot": "verifypf",
	})
	res, err := ts.credentialVerify().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("credential_verify failed: err=%v result=%s", err, res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "ssh:auth_ok" {
		t.Fatalf("credential attempts = %v", svc.recorded)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	wantZone := fmt.Sprintf("task:%d:via:fh:%d", task.ID, parentFH.ID)
	if out["network_zone"] != wantZone || int64(out["via_foothold_id"].(float64)) != parentFH.ID {
		t.Fatalf("control fields = %v", out)
	}
	footholdID := int64(out["foothold_id"].(float64))
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var row *db.TaskFoothold
	for i := range rows {
		if rows[i].ID == footholdID {
			row = &rows[i]
		}
	}
	if row == nil || row.Kind != "ssh" || row.PivotName != "verifypf" {
		t.Fatalf("verify foothold = %+v", row)
	}
	if row.EntryFingerprint != fmt.Sprintf("ssh|alice|%s|%d", sshHost, sshPort) {
		t.Fatalf("fingerprint = %q", row.EntryFingerprint)
	}
	facts, anchored := authOKAnchors(t, d, task.ID, row.AssetID)
	if facts != 1 || anchored != 1 {
		t.Fatalf("auth_ok facts=%d anchored=%d, want 1/1 on asset %d", facts, anchored, row.AssetID)
	}
}

func TestCredentialVerifySSHRegistrationFailureStillRecordsAuthOK(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential verify ssh no foothold", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	setControlOwner(t, d, ts, task.ID)

	sshHost, sshPort := newTestSSHServer(t, "alice", "s3cr3t")
	if _, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "unregistered", Mode: pivot.ModePortForward, Host: sshHost, Port: sshPort,
	}, pivot.Auth{}); err != nil {
		t.Fatal(err)
	}
	svc := &controlCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(task.ID, db.TaskCredential{
		Role: "ssh", Kind: "password", Username: "alice", Protocol: "ssh",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetCredentialService(svc)

	raw, _ := json.Marshal(map[string]any{
		"credential_id": cred.ID, "target": sshHost, "port": sshPort,
		"protocol": "ssh", "pivot": "unregistered",
	})
	res, err := ts.credentialVerify().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("credential_verify failed: err=%v result=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != db.AttemptOK || out["foothold_registered"] != false || out["foothold_error"] == "" {
		t.Fatalf("result = %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "ssh:auth_ok" {
		t.Fatalf("credential attempts = %v", svc.recorded)
	}
	facts, _ := authOKAnchors(t, d, task.ID, 0)
	if facts != 1 {
		t.Fatalf("auth_ok facts = %d, want 1", facts)
	}
}

type controlCredentialService struct {
	*fakeCredentialService
	recorded       []string
	reservationFor map[int64]string
}

func (f *controlCredentialService) RecordCredentialOutcome(_ int64, _ int64, _ string, _ int, protocol, status, _ string, _ time.Time) error {
	f.recorded = append(f.recorded, protocol+":"+status)
	return nil
}

func (f *controlCredentialService) ReserveCredentialAttempt(_ int64, _ int64, _ string, _ int, protocol string, key db.CredentialCellKey, limit int) (db.CredentialAttemptReservation, error) {
	if f.reservationFor == nil {
		f.reservationFor = map[int64]string{}
	}
	f.reservationFor[1] = protocol
	return db.CredentialAttemptReservation{
		Allowed: true, Used: 1, Limit: limit,
		Identity: key.Identity, NetworkZone: key.Zone, ReservationID: 1,
	}, nil
}

func (f *controlCredentialService) ReleaseCredentialAttempt(int64, int64, int64) error {
	return nil
}

func (f *controlCredentialService) RecordReservedCredentialOutcomeDetail(_ int64, _ int64, reservationID int64, status, _, _ string, _ time.Time, _ bool) error {
	protocol := f.reservationFor[reservationID]
	if protocol == "" {
		protocol = "ssh"
	}
	f.recorded = append(f.recorded, protocol+":"+status)
	return nil
}

func assetHasPortService(a *db.Asset, port int, service string) bool {
	for _, entry := range a.OpenPorts {
		gotPort, _ := entry["port"].(float64)
		if int(gotPort) != port {
			continue
		}
		gotService, _ := entry["service"].(string)
		if strings.EqualFold(gotService, service) {
			return true
		}
	}
	return false
}

// newExecSSHServer answers one exec request with a fixed uid line. It is a real
// SSH server so ssh_exec exercises dial, handshake and session execution.
func newExecSSHServer(t *testing.T, username, password string) (string, int) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, supplied []byte) (*ssh.Permissions, error) {
			if meta.User() == username && string(supplied) == password {
				return nil, nil
			}
			return nil, errors.New("invalid credentials")
		},
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveExecSSHConn(conn, config)
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func serveExecSSHConn(conn net.Conn, config *ssh.ServerConfig) {
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "test only")
			continue
		}
		channel, channelReqs, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer channel.Close()
			for req := range channelReqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				_, _ = channel.Write([]byte("uid=0(root) gid=0(root) groups=0(root)\n"))
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}

// newFakeRedisServer answers the handshake, PING and INFO commands that
// db_inspect redis ping needs. HELLO is rejected so go-redis falls back to RESP2.
func newFakeRedisServer(t *testing.T) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveFakeRedis(conn)
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func serveFakeRedis(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		args, err := readRESPArgs(reader)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		switch strings.ToUpper(args[0]) {
		case "HELLO":
			_, _ = io.WriteString(conn, "-ERR unknown command 'hello'\r\n")
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
		case "INFO":
			info := "# Server\r\nredis_version:7.2.0\r\n"
			_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(info), info)
		default:
			_, _ = io.WriteString(conn, "+OK\r\n")
		}
	}
}

func readRESPArgs(reader *bufio.Reader) ([]string, error) {
	header, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	header = strings.TrimRight(header, "\r\n")
	if !strings.HasPrefix(header, "*") {
		return nil, fmt.Errorf("unexpected redis command header %q", header)
	}
	count, err := strconv.Atoi(header[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, count)
	for range count {
		sizeLine, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sizeLine = strings.TrimRight(sizeLine, "\r\n")
		if !strings.HasPrefix(sizeLine, "$") {
			return nil, fmt.Errorf("unexpected redis bulk header %q", sizeLine)
		}
		size, err := strconv.Atoi(sizeLine[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(reader, buf); err != nil {
			return nil, err
		}
		if _, err := reader.ReadString('\n'); err != nil {
			return nil, err
		}
		args = append(args, string(buf))
	}
	return args, nil
}
