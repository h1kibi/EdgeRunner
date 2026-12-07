package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pivot"
)

func TestFootholdReportWritesObservationsAndGatewayRole(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("foothold report", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	entry, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.0.0.4", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: entry, Kind: "ssh", Privilege: "user",
		PivotName: "p1", State: "active", InstanceEpoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFootholdStore(d)

	res, err := ts.footholdReport().Call(context.Background(), json.RawMessage(`{
		"pivot":"p1",
		"self_ips":["10.0.0.4","10.0.0.4"],
		"gateway_ips":["10.0.0.1"],
		"interface_cidrs":["10.0.0.0/24"],
		"probed_cidrs":["10.0.0.9"]
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("foothold_report: %v %s", err, res.Flatten())
	}
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("footholds = %+v err=%v", rows, err)
	}
	row := rows[0]
	if len(row.SelfIPs) != 1 || row.SelfIPs[0] != "10.0.0.4" {
		t.Fatalf("self_ips = %+v", row.SelfIPs)
	}
	if len(row.GatewayIPs) != 1 || row.GatewayIPs[0] != "10.0.0.1" {
		t.Fatalf("gateway_ips = %+v", row.GatewayIPs)
	}
	sources := map[string]string{}
	for _, nic := range row.InternalNICs {
		sources[nic.CIDR] = nic.Source
	}
	if sources["10.0.0.0/24"] != "interface" {
		t.Fatalf("interface observation missing: %+v", row.InternalNICs)
	}
	if sources["10.0.0.9/32"] != "probed" {
		t.Fatalf("probed observation should be /32: %+v", row.InternalNICs)
	}
	verified, err := d.ListVerifiedFootholdCIDRs(task.ID, "p1", 1)
	if err != nil || len(verified) != 0 {
		t.Fatalf("reported addresses entered the verified scope: %v, %v", verified, err)
	}
	var role string
	if err := d.QueryRow(`SELECT COALESCE(extra->>'network_role','') FROM assets WHERE type='ip' AND ip='10.0.0.1'`).Scan(&role); err != nil {
		t.Fatal(err)
	}
	if role != "gateway" {
		t.Fatalf("gateway role = %q", role)
	}
	overview := ts.footholdOverview(5)
	if len(overview) != 1 || overview[0]["gateway_ips"] == nil || overview[0]["self_ips"] == nil {
		t.Fatalf("foothold overview = %+v", overview)
	}
	if footholdFirstCheckBlock(ts) == "" {
		t.Fatal("active foothold should add the first-check prompt block")
	}
}

func TestAddIntentDemotesGatewaysAndOwnInterfaces(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("gateway guard", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	as := d.Assets()
	entry, err := as.UpsertIP(db.UpsertIPReq{IP: "10.0.0.4", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := as.UpsertIP(db.UpsertIPReq{IP: "10.0.0.1", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.MarkNetworkRole(task.ID, []string{"10.0.0.1"}, "gateway"); err != nil {
		t.Fatal(err)
	}
	selfAsset, err := as.UpsertIP(db.UpsertIPReq{IP: "10.0.0.5", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: entry, Kind: "ssh", Privilege: "user",
		PivotName: "p1", State: "active", SelfIPs: []string{"10.0.0.4", "10.0.0.5"},
	}); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())
	ts.SetFootholdStore(d)

	gatewayIntent := intentItem{
		Summary: "deep on gateway", Effort: db.EffortDeep,
		AssetIDs: []json.RawMessage{json.RawMessage(fmt.Sprint(gateway))},
	}
	if _, err := ts.addOneIntent(gatewayIntent); err == nil || !strings.Contains(err.Error(), "网关") {
		t.Fatalf("gateway deep intent error = %v", err)
	}

	parent, err := store.AddNode(db.KindFact, map[string]any{"fact_type": db.FactTypeObservation, "summary": "gateway credentials"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	gatewayIntent.ParentIDs = []json.RawMessage{json.RawMessage(fmt.Sprint(parent))}
	if _, err := ts.addOneIntent(gatewayIntent); err != nil {
		t.Fatalf("gateway deep intent with evidence rejected: %v", err)
	}

	selfIntent := intentItem{
		Summary: "target own interface", Effort: db.EffortStandard,
		AssetIDs: []json.RawMessage{json.RawMessage(fmt.Sprint(selfAsset))},
	}
	if _, err := ts.addOneIntent(selfIntent); err == nil || !strings.Contains(err.Error(), "自身接口") {
		t.Fatalf("self-interface intent error = %v", err)
	}

	entryIntent := intentItem{
		Summary: "privilege check on foothold host", Effort: db.EffortStandard,
		AssetIDs: []json.RawMessage{json.RawMessage(fmt.Sprint(entry))},
	}
	if _, err := ts.addOneIntent(entryIntent); err != nil {
		t.Fatalf("foothold entry asset should remain targetable: %v", err)
	}
}

type footholdTestDriver struct{}

func (footholdTestDriver) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("test driver")
}

func (footholdTestDriver) Healthy(context.Context) error { return nil }
func (footholdTestDriver) MaxConcurrency() int           { return 1 }
func (footholdTestDriver) Close() error                  { return nil }

func openTestFootholdSession(t *testing.T, manager *pivot.Manager, name string) {
	t.Helper()
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) {
		return footholdTestDriver{}, nil
	})
	if _, err := manager.OpenWithAuth(context.Background(), pivot.Spec{
		Name: name, Mode: pivot.ModePortForward, Host: "127.0.0.1", Port: 1,
	}, pivot.Auth{}); err != nil {
		t.Fatalf("open test pivot session: %v", err)
	}
}

func footholdGuardToolSet(t *testing.T, manager *pivot.Manager) *ToolSet {
	t.Helper()
	store := &fakeFootholdStore{rows: []db.TaskFoothold{{
		TaskID: 1, AssetID: 7, PivotName: "p", State: "active", SelfIPs: []string{"10.0.0.5"},
	}}}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetFootholdStore(store)
	if manager != nil {
		ts.SetPivotManager(manager)
	}
	return ts
}

func TestFootholdSelfTargetsSkipsReclaimedSession(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	ts := footholdGuardToolSet(t, manager)

	self, assets := ts.footholdSelfTargets()
	if len(self) != 0 || len(assets) != 0 {
		t.Fatalf("reclaimed foothold still counted as self: self=%v assets=%v", self, assets)
	}
	if footholdFirstCheckBlock(ts) != "" {
		t.Fatal("reclaimed foothold still enabled the first-check prompt")
	}
}

func TestFootholdSelfTargetsKeepsOriginalBehaviourWithoutManager(t *testing.T) {
	ts := footholdGuardToolSet(t, nil)

	self, assets := ts.footholdSelfTargets()
	if !self["10.0.0.5"] || !assets[7] {
		t.Fatalf("nil manager changed foothold self handling: self=%v assets=%v", self, assets)
	}
	if footholdFirstCheckBlock(ts) == "" {
		t.Fatal("nil manager suppressed the first-check prompt")
	}
}

func TestFootholdSelfTargetsKeepsActiveSession(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	openTestFootholdSession(t, manager, "p")
	ts := footholdGuardToolSet(t, manager)

	self, assets := ts.footholdSelfTargets()
	if !self["10.0.0.5"] || !assets[7] {
		t.Fatalf("active foothold was dropped: self=%v assets=%v", self, assets)
	}
	if footholdFirstCheckBlock(ts) == "" {
		t.Fatal("active foothold did not enable the first-check prompt")
	}
}

func footholdGuardRowForSession(t *testing.T, manager *pivot.Manager, name string) (db.TaskFoothold, *pivot.Session) {
	t.Helper()
	session, ok := manager.Get(name)
	if !ok || session == nil {
		t.Fatalf("session %q missing", name)
	}
	return db.TaskFoothold{
		TaskID: 1, AssetID: 7, PivotName: name, State: "active",
		SelfIPs:          []string{"10.0.0.5"},
		InstanceEpoch:    session.StartedAt.UnixNano(),
		EntryFingerprint: session.EntryFingerprint,
	}, session
}

func footholdGuardToolSetWithRow(t *testing.T, manager *pivot.Manager, row db.TaskFoothold) (*ToolSet, *fakeFootholdStore) {
	t.Helper()
	store := &fakeFootholdStore{rows: []db.TaskFoothold{row}}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetFootholdStore(store)
	ts.SetPivotManager(manager)
	return ts, store
}

func TestFootholdGuardSkipsStaleInstanceEpoch(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	openTestFootholdSession(t, manager, "p")
	row, _ := footholdGuardRowForSession(t, manager, "p")
	row.InstanceEpoch--
	ts, store := footholdGuardToolSetWithRow(t, manager, row)

	self, assets := ts.footholdSelfTargets()
	if len(self) != 0 || len(assets) != 0 {
		t.Fatalf("stale epoch row still treated as current: self=%v assets=%v", self, assets)
	}
	if len(store.updates) != 1 || store.updates[0].name != "p" ||
		store.updates[0].epoch != row.InstanceEpoch || store.updates[0].state != "superseded" {
		t.Fatalf("stale epoch row was not superseded: %+v", store.updates)
	}

	ts, _ = footholdGuardToolSetWithRow(t, manager, row)
	if footholdFirstCheckBlock(ts) != "" {
		t.Fatal("stale epoch row enabled the first-check prompt")
	}
}

func TestFootholdGuardSkipsFingerprintMismatch(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	openTestFootholdSession(t, manager, "p")
	row, session := footholdGuardRowForSession(t, manager, "p")
	if session.EntryFingerprint == "" {
		t.Fatal("test session has no entry fingerprint")
	}
	row.EntryFingerprint = "stale-entry"
	ts, store := footholdGuardToolSetWithRow(t, manager, row)

	if footholdFirstCheckBlock(ts) != "" {
		t.Fatal("fingerprint-mismatched row enabled the first-check prompt")
	}
	if len(store.updates) != 1 || store.updates[0].state != "superseded" {
		t.Fatalf("fingerprint-mismatched row was not superseded: %+v", store.updates)
	}

	ts, _ = footholdGuardToolSetWithRow(t, manager, row)
	self, assets := ts.footholdSelfTargets()
	if len(self) != 0 || len(assets) != 0 {
		t.Fatalf("fingerprint-mismatched row still treated as current: self=%v assets=%v", self, assets)
	}
}

func TestFootholdGuardKeepsMatchingIdentity(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	openTestFootholdSession(t, manager, "p")
	row, _ := footholdGuardRowForSession(t, manager, "p")
	ts, store := footholdGuardToolSetWithRow(t, manager, row)

	self, assets := ts.footholdSelfTargets()
	if !self["10.0.0.5"] || !assets[7] {
		t.Fatalf("matching identity row was dropped: self=%v assets=%v", self, assets)
	}
	if footholdFirstCheckBlock(ts) == "" {
		t.Fatal("matching identity row did not enable the first-check prompt")
	}
	if len(store.updates) != 0 {
		t.Fatalf("matching identity row was superseded: %+v", store.updates)
	}
}
