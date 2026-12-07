package agent

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
)

func pivotPolicyToolSet(target string) *ToolSet {
	allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: target}}
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return nil, allow, nil
	})
	_, network, _ := net.ParseCIDR(target + "/32")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetEgressGuard(guard)
	return ts
}

func TestCheckEgressUsesInjectedAutoPivotScope(t *testing.T) {
	ts := pivotPolicyToolSet("10.1.2.3")
	ctx := WithTaskRuntime(context.Background(), TaskRuntimeServices{AutoPivotScope: true})
	if _, ok := ts.applyTaskRuntime(ctx, 1); !ok {
		t.Fatal("task runtime was not applied")
	}
	if err := ts.checkEgress("p1", "10.1.2.3", 80, ""); err == nil {
		t.Fatal("auto pivot scope=true did not require a reachability record")
	}

	ctx = WithTaskRuntime(context.Background(), TaskRuntimeServices{AutoPivotScope: false})
	ts.applyTaskRuntime(ctx, 1)
	if err := ts.checkEgress("p1", "10.1.2.3", 80, ""); err != nil {
		t.Fatalf("auto pivot scope=false rejected an allowed target: %v", err)
	}
}

func TestCheckEgressUsesInjectedPivotCloudMetadata(t *testing.T) {
	ts := pivotPolicyToolSet("169.254.169.254")
	ctx := WithTaskRuntime(context.Background(), TaskRuntimeServices{PivotCloudMetadata: false})
	ts.applyTaskRuntime(ctx, 1)
	if err := ts.checkEgress("p1", "169.254.169.254", 80, ""); err == nil {
		t.Fatal("cloud metadata switch=false did not reject the metadata address")
	}

	ctx = WithTaskRuntime(context.Background(), TaskRuntimeServices{PivotCloudMetadata: true})
	ts.applyTaskRuntime(ctx, 1)
	if err := ts.checkEgress("p1", "169.254.169.254", 80, ""); err != nil {
		t.Fatalf("cloud metadata switch=true rejected an allowed target: %v", err)
	}
}

type footholdUpdate struct {
	name  string
	epoch int64
	state string
	note  string
}

type fakeFootholdStore struct {
	rows    []db.TaskFoothold
	updates []footholdUpdate
	upserts []db.TaskFoothold
}

func (f *fakeFootholdStore) UpsertTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error) {
	f.upserts = append(f.upserts, in)
	return in, nil
}

func (f *fakeFootholdStore) ListTaskFootholds(int64) ([]db.TaskFoothold, error) {
	return f.rows, nil
}

func (f *fakeFootholdStore) UpdateTaskFootholdState(_ int64, name string, epoch int64, state, note string) (bool, error) {
	f.updates = append(f.updates, footholdUpdate{name: name, epoch: epoch, state: state, note: note})
	return true, nil
}

func (f *fakeFootholdStore) SupersedeTaskFootholdsForAsset(int64, int64, string, string) (int64, error) {
	return 0, nil
}

func (f *fakeFootholdStore) AppendFootholdProbedCIDR(int64, string, int64, string) error {
	return nil
}

func TestPivotCloseReportsAlreadyClosedLedgerEntry(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	store := &fakeFootholdStore{rows: []db.TaskFoothold{{TaskID: 1, PivotName: "p", InstanceEpoch: 42, State: "active"}}}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	ts.SetFootholdStore(store)

	res := callAgentTool(t, ts.pivotClose(), map[string]any{"name": "p"})
	text := res.Flatten()
	if res.IsError || !strings.Contains(text, `"already_closed":true`) {
		t.Fatalf("reclaimed session was not reported as already closed: %s", text)
	}
	if len(store.updates) != 1 || store.updates[0].name != "p" || store.updates[0].epoch != 42 ||
		store.updates[0].state != "lost" || store.updates[0].note != "会话已回收" {
		t.Fatalf("ledger update = %+v", store.updates)
	}
}

func TestFootholdZoneUsesLedgerInstanceID(t *testing.T) {
	store := &fakeFootholdStore{rows: []db.TaskFoothold{
		{ID: 41, TaskID: 1, AssetID: 8, PivotName: "p", State: "superseded", InstanceEpoch: 100},
		{ID: 42, TaskID: 1, AssetID: 9, PivotName: "p", State: "active", InstanceEpoch: 200},
	}}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetFootholdStore(store)

	zone, viaAsset, viaFoothold := ts.footholdZone("p", 200)
	if zone != "task:1:via:fh:42" || viaAsset != 9 || viaFoothold != 42 {
		t.Fatalf("zone=%q asset=%d foothold=%d", zone, viaAsset, viaFoothold)
	}
	if zone, _, _ := ts.footholdZone("p", 100); zone != "" {
		t.Fatalf("superseded older epoch produced zone %q", zone)
	}
	if zone, _, _ := ts.footholdZone("p", 999); zone != "" {
		t.Fatalf("wrong epoch produced zone %q", zone)
	}
	if zone, viaAsset, viaFoothold := ts.footholdZone("p", 0); zone != "task:1:via:fh:42" || viaAsset != 9 || viaFoothold != 42 {
		t.Fatalf("epoch-less fallback zone=%q asset=%d foothold=%d", zone, viaAsset, viaFoothold)
	}
	if zone, _, _ := ts.footholdZone("missing", 200); zone != "" {
		t.Fatalf("unmatched pivot produced zone %q", zone)
	}

	store.rows = []db.TaskFoothold{{TaskID: 1, AssetID: 9, PivotName: "legacy", State: "active"}}
	zone, viaAsset, viaFoothold = ts.footholdZone("legacy", 0)
	if zone != "task:1:via:9" || viaAsset != 9 || viaFoothold != 0 {
		t.Fatalf("legacy zone=%q asset=%d foothold=%d", zone, viaAsset, viaFoothold)
	}
}

func TestPivotCloseRejectsUnknownName(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	store := &fakeFootholdStore{}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	ts.SetFootholdStore(store)

	res := callAgentTool(t, ts.pivotClose(), map[string]any{"name": "typo"})
	if !res.IsError || !strings.Contains(res.Flatten(), "跳板不存在") {
		t.Fatalf("unknown pivot name was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(store.updates) != 0 {
		t.Fatalf("unknown name changed the ledger: %+v", store.updates)
	}
}

type negotiationConn struct{}

func (negotiationConn) Read(p []byte) (int, error)  { return copy(p, "HTTP/1.0 200 OK\r\n"), nil }
func (negotiationConn) Write(p []byte) (int, error) { return len(p), nil }
func (negotiationConn) Close() error                { return nil }
func (negotiationConn) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (negotiationConn) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (negotiationConn) SetDeadline(time.Time) error { return nil }
func (negotiationConn) SetReadDeadline(time.Time) error {
	return nil
}
func (negotiationConn) SetWriteDeadline(time.Time) error { return nil }

type negotiationDriver struct {
	mode      string
	halfOK    bool
	oneshotOK bool
}

func (d *negotiationDriver) DialContext(context.Context, string, string) (net.Conn, error) {
	if d.mode == pivot.BridgeModeHalf && d.halfOK {
		return negotiationConn{}, nil
	}
	if d.mode == pivot.BridgeModeOneshot && d.oneshotOK {
		return negotiationConn{}, nil
	}
	return nil, errors.New("tunnel blocked")
}

func (d *negotiationDriver) Healthy(context.Context) error { return nil }
func (d *negotiationDriver) MaxConcurrency() int           { return 1 }
func (d *negotiationDriver) Close() error                  { return nil }

func allowBridgeHost(ts *ToolSet) {
	allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"}}
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return nil, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.5/32")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	ts.SetEgressGuard(guard)
}

func TestPivotOpenAutoFallsBackToOneshot(t *testing.T) {
	var modes []string
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		modes = append(modes, spec.BridgeMode)
		return &negotiationDriver{mode: spec.BridgeMode, oneshotOK: true}, nil
	})
	store := &fakeFootholdStore{}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	ts.SetFootholdStore(store)
	allowBridgeHost(ts)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "auto-pivot", "mode": pivot.ModeAuto,
		"bridge_url": "http://10.0.0.5:8080/bridge.php", "bridge_token": "token",
		"bridge_lang": "php", "verify_target": "127.0.0.1:80", "asset_id": 7,
	})
	if res.IsError {
		t.Fatalf("auto bridge negotiation failed: %s", res.Flatten())
	}
	if strings.Join(modes, ",") != "full,half,oneshot" {
		t.Fatalf("attempted modes = %v", modes)
	}
	if len(store.upserts) != 1 || store.upserts[0].State != "active" {
		t.Fatalf("verified session not recorded: %+v", store.upserts)
	}
}

func TestPivotOpenAutoUsesHalf(t *testing.T) {
	var modes []string
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		modes = append(modes, spec.BridgeMode)
		return &negotiationDriver{mode: spec.BridgeMode, halfOK: true}, nil
	})
	store := &fakeFootholdStore{}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	ts.SetFootholdStore(store)
	allowBridgeHost(ts)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "auto-half", "mode": pivot.ModeAuto,
		"bridge_url": "http://10.0.0.5:8080/bridge.php", "bridge_token": "token",
		"bridge_lang": "php", "verify_target": "127.0.0.1:80", "asset_id": 7,
	})
	if res.IsError {
		t.Fatalf("half negotiation failed: %s", res.Flatten())
	}
	if strings.Join(modes, ",") != "full,half" {
		t.Fatalf("attempted modes = %v", modes)
	}
	if len(store.upserts) != 1 {
		t.Fatalf("half session not recorded: %+v", store.upserts)
	}
}

func TestPivotOpenAutoFailsBothModesWithoutLedger(t *testing.T) {
	var modes []string
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		modes = append(modes, spec.BridgeMode)
		return &negotiationDriver{mode: spec.BridgeMode, oneshotOK: false}, nil
	})
	store := &fakeFootholdStore{}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	ts.SetFootholdStore(store)
	allowBridgeHost(ts)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "auto-fail", "mode": pivot.ModeAuto,
		"bridge_url": "http://10.0.0.5:8080/bridge.php", "bridge_token": "token",
		"bridge_lang": "php", "verify_target": "127.0.0.1:80", "asset_id": 7,
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "自动协商失败") {
		t.Fatalf("both failed modes were not reported: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if strings.Join(modes, ",") != "full,half,oneshot" {
		t.Fatalf("attempted modes = %v", modes)
	}
	if len(store.upserts) != 0 || len(manager.List()) != 0 {
		t.Fatalf("failed negotiation left a session or ledger row: upserts=%+v sessions=%+v", store.upserts, manager.List())
	}
}

func TestDefaultVerifyTargetFollowsBridgePort(t *testing.T) {
	cases := map[string]string{
		"http://10.0.0.5/cb.php":             "127.0.0.1:80",
		"https://10.0.0.5:8443/bridge.php":   "127.0.0.1:8443",
		"http://10.0.0.5:8080/uploads/b.php": "127.0.0.1:8080",
		"not-a-url":                          "127.0.0.1:80",
		"":                                   "127.0.0.1:80",
	}
	for in, want := range cases {
		if got := defaultVerifyTarget(in); got != want {
			t.Fatalf("defaultVerifyTarget(%q)=%q want %q", in, got, want)
		}
	}
}
