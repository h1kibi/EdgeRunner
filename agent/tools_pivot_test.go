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
	if err := ts.checkEgress(context.Background(), "p1", "10.1.2.3", 80, ""); err == nil {
		t.Fatal("auto pivot scope=true did not require a reachability record")
	}

	ctx = WithTaskRuntime(context.Background(), TaskRuntimeServices{AutoPivotScope: false})
	ts.applyTaskRuntime(ctx, 1)
	if err := ts.checkEgress(context.Background(), "p1", "10.1.2.3", 80, ""); err != nil {
		t.Fatalf("auto pivot scope=false rejected an allowed target: %v", err)
	}
}

func TestCheckEgressUsesInjectedPivotCloudMetadata(t *testing.T) {
	ts := pivotPolicyToolSet("169.254.169.254")
	ctx := WithTaskRuntime(context.Background(), TaskRuntimeServices{PivotCloudMetadata: false})
	ts.applyTaskRuntime(ctx, 1)
	if err := ts.checkEgress(context.Background(), "p1", "169.254.169.254", 80, ""); err == nil {
		t.Fatal("cloud metadata switch=false did not reject the metadata address")
	}

	ctx = WithTaskRuntime(context.Background(), TaskRuntimeServices{PivotCloudMetadata: true})
	ts.applyTaskRuntime(ctx, 1)
	if err := ts.checkEgress(context.Background(), "p1", "169.254.169.254", 80, ""); err != nil {
		t.Fatalf("cloud metadata switch=true rejected an allowed target: %v", err)
	}
}

// The tool's TaskEngagement.Program is a run-start snapshot. The guard must read
// the task's current profile, so an operator change reaches the next request.
func TestCheckEgressUsesCurrentProgramScope(t *testing.T) {
	ts := pivotPolicyToolSet("10.1.2.3")
	ts.SetEngagement(TaskEngagement{Program: db.ProgramProfile{Scope: []string{"10.1.2.3"}}})
	current := db.ProgramProfile{Scope: []string{"other.example"}}
	ts.egress.SetProgramLoader(func(int64) (db.ProgramProfile, error) { return current, nil })

	if err := ts.checkEgress(context.Background(), "p1", "10.1.2.3", 80, ""); err == nil ||
		!strings.Contains(err.Error(), "ProgramProfile scope") {
		t.Fatalf("stale snapshot overrode the current scope: %v", err)
	}
	current = db.ProgramProfile{Scope: []string{"10.1.2.3"}}
	if err := ts.checkEgress(context.Background(), "p1", "10.1.2.3", 80, ""); err != nil {
		t.Fatalf("current scope rejected the target: %v", err)
	}
}

// A policy change that lands during a rate-limit wait must be re-evaluated
// before the request is sent.
func TestCheckEgressRechecksPolicyAfterPacing(t *testing.T) {
	ts := pivotPolicyToolSet("10.1.2.3")
	allowed := db.ProgramProfile{Scope: []string{"10.1.2.3"}, RPS: 100}
	denied := db.ProgramProfile{Scope: []string{"other.example"}, RPS: 100}
	calls := 0
	ts.egress.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		calls++
		if calls <= 5 {
			return allowed, nil
		}
		return denied, nil
	})
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	ts.egress.SetClock(func() time.Time { return now })

	if err := ts.checkEgress(context.Background(), "p1", "10.1.2.3", 80, ""); err != nil {
		t.Fatalf("first request rejected: %v", err)
	}
	err := ts.checkEgress(context.Background(), "p1", "10.1.2.3", 80, "")
	if err == nil || !strings.Contains(err.Error(), "限速等待后出站复核拒绝") {
		t.Fatalf("post-wait policy change was not enforced: %v", err)
	}
	if calls < 6 {
		t.Fatalf("policy was read %d times, want a check after the pacing wait", calls)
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

func (f *fakeFootholdStore) RegisterTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error) {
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

// dialRecordingDriver records every target the tunnel was asked to dial, so a
// rejected verification target can be proven to have caused no connection.
type dialRecordingDriver struct {
	targets []string
}

func (d *dialRecordingDriver) DialContext(_ context.Context, _, target string) (net.Conn, error) {
	d.targets = append(d.targets, target)
	return nil, errors.New("unexpected tunnel dial")
}

func (d *dialRecordingDriver) Healthy(context.Context) error { return nil }
func (d *dialRecordingDriver) MaxConcurrency() int           { return 1 }
func (d *dialRecordingDriver) Close() error                  { return nil }

func TestPivotOpenRejectsForbiddenVerifyTarget(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &dialRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })

	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		block := []db.AssetInterceptRule{{Action: "block", Enabled: true, Kind: "exact_ip", Pattern: "10.9.9.9"}}
		allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"}}
		return block, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.0/8")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "pf", "mode": pivot.ModePortForward, "host": "10.0.0.5", "port": 22,
		"verify_target": "10.9.9.9:22",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "verify_target 被出站检查拒绝") {
		t.Fatalf("forbidden verify target was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(driver.targets) != 0 {
		t.Fatalf("forbidden verify target was dialed: %v", driver.targets)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("rejected verify target left a session: %+v", sessions)
	}
}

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
		"bridge_lang": "php", "asset_id": 7,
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
		"bridge_lang": "php", "asset_id": 7,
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
		"bridge_lang": "php", "asset_id": 7,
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

type verifyRecordingDriver struct {
	targets []string
}

func (d *verifyRecordingDriver) DialContext(_ context.Context, _, target string) (net.Conn, error) {
	d.targets = append(d.targets, target)
	return negotiationConn{}, nil
}

func (d *verifyRecordingDriver) Healthy(context.Context) error { return nil }
func (d *verifyRecordingDriver) MaxConcurrency() int           { return 1 }
func (d *verifyRecordingDriver) Close() error                  { return nil }

func verifyTargetToolSet(manager *pivot.Manager, driver *verifyRecordingDriver, verifyTargets []*net.IPNet) *ToolSet {
	allow := []db.AssetInterceptRule{
		{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"},
		{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.1.2.3"},
		{Action: "allow", Enabled: true, Kind: "exact_domain", Pattern: "verify.example"},
	}
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return nil, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.0/8")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	guard.SetFootholdCIDRsLoader(func(_ int64, name string, epoch int64) ([]*net.IPNet, error) {
		if epoch <= 0 || name != "pf" {
			return nil, nil
		}
		return verifyTargets, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	ts.SetEgressGuard(guard)
	ts.SetAutoPivotScope(true)
	return ts
}

// Verification is checked after the session exists and is one bounded
// handshake: an envelope-authorized target is not rejected because the fresh
// session has no reachability observation yet.
func TestPivotOpenVerifyTargetAllowsAuthorizedBoundedHandshake(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &verifyRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })
	ts := verifyTargetToolSet(manager, driver, nil)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "pf", "mode": pivot.ModePortForward, "host": "10.0.0.5", "port": 22,
		"verify_target": "10.1.2.3:22", "asset_id": 7,
	})
	text := res.Flatten()
	if res.IsError || !strings.Contains(text, `"verified":true`) {
		t.Fatalf("live-session verify failed: isErr=%v text=%s", res.IsError, text)
	}
	if len(driver.targets) != 1 || driver.targets[0] != "10.1.2.3:22" {
		t.Fatalf("verification dials = %v", driver.targets)
	}
	if sessions := manager.List(); len(sessions) != 1 {
		t.Fatalf("verified session was not kept: %+v", sessions)
	}
}

// A verify target outside the task's pre-authorized envelope is refused before
// the verification dial, and no session survives.
func TestPivotOpenVerifyTargetRejectsOutOfEnvelope(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &verifyRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })
	ts := verifyTargetToolSet(manager, driver, nil)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "pf", "mode": pivot.ModePortForward, "host": "10.0.0.5", "port": 22,
		"verify_target": "192.168.1.5:22",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "verify_target 被出站检查拒绝") {
		t.Fatalf("out-of-envelope verify target was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(driver.targets) != 0 {
		t.Fatalf("rejected verification dialed: %v", driver.targets)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("rejected verification left a session: %+v", sessions)
	}
}

// An explicit loopback verify_target is not the platform's default bridge
// endpoint, so it must pass the task's allow rules like any other destination.
func TestPivotOpenExplicitLoopbackVerifyTargetRequiresTaskRule(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &verifyRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })
	ts := verifyTargetToolSet(manager, driver, nil)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "pf", "mode": pivot.ModePortForward, "host": "10.0.0.5", "port": 22,
		"verify_target": "127.0.0.1:22",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "verify_target 被出站检查拒绝") {
		t.Fatalf("explicit loopback verify target skipped task rules: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(driver.targets) != 0 {
		t.Fatalf("rejected loopback verification dialed: %v", driver.targets)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("rejected loopback verification left a session: %+v", sessions)
	}
}

// An allow rule that names the explicit loopback target still authorizes it.
func TestPivotOpenExplicitLoopbackVerifyTargetAllowedByRule(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &verifyRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })

	allow := []db.AssetInterceptRule{
		{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"},
		{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"},
	}
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return nil, allow, nil
	})
	guard.SetHostIPs(nil)
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "pf", "mode": pivot.ModePortForward, "host": "10.0.0.5", "port": 22,
		"verify_target": "127.0.0.1:22", "asset_id": 7,
	})
	if res.IsError || !strings.Contains(res.Flatten(), `"verified":true`) {
		t.Fatalf("explicit loopback with an allow rule failed: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(driver.targets) != 1 || driver.targets[0] != "127.0.0.1:22" {
		t.Fatalf("verification dials = %v", driver.targets)
	}
}

// dialTarget resolves the final address itself, so it must load the current
// task rules rather than trust the earlier check's rule snapshot.
func TestDialTargetReloadsTaskRulesForResolvedAddress(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &dialRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		block := []db.AssetInterceptRule{{Action: "block", Enabled: true, Kind: "cidr", Pattern: "10.1.2.0/24"}}
		return block, nil, nil
	})
	guard.SetHostIPs(nil)
	ts.SetEgressGuard(guard)
	if _, err := manager.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "pf", Mode: pivot.ModePortForward, Host: "10.0.0.5", Port: 22,
	}, pivot.Auth{}); err != nil {
		t.Fatal(err)
	}

	if _, err := ts.dialTarget(context.Background(), "pf", "tcp", "10.1.2.3:80", ""); err == nil ||
		!strings.Contains(err.Error(), "出站检查拒绝") {
		t.Fatalf("dialTarget skipped the task block rule: %v", err)
	}
	if len(driver.targets) != 0 {
		t.Fatalf("blocked address was dialed: %v", driver.targets)
	}
}

// A verification hostname is resolved locally; the tunnel dials the checked
// address, never a name the remote endpoint would resolve itself.
func TestPivotOpenVerifyTargetDialsCheckedAddress(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &verifyRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })
	_, observed, _ := net.ParseCIDR("10.1.2.3/32")
	ts := verifyTargetToolSet(manager, driver, []*net.IPNet{observed})
	ts.egress.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "verify.example" {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP("10.1.2.3")}, nil
	})

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "pf", "mode": pivot.ModePortForward, "host": "10.0.0.5", "port": 22,
		"verify_target": "verify.example:22",
	})
	if res.IsError || !strings.Contains(res.Flatten(), `"verified":true`) {
		t.Fatalf("hostname verify failed: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(driver.targets) != 1 || driver.targets[0] != "10.1.2.3:22" {
		t.Fatalf("verification dials = %v, want the checked address", driver.targets)
	}
}

// HTTP bridge verification must pass the same live-session check before the
// VerifyTunnel dial; a forbidden target closes the half-open session untried.
func TestPivotOpenBridgeRejectsVerifyTargetBeforeTunnelDial(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	driver := &verifyRecordingDriver{}
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) { return driver, nil })

	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		block := []db.AssetInterceptRule{{Action: "block", Enabled: true, Kind: "exact_ip", Pattern: "10.9.9.9"}}
		allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"}}
		return block, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.0/8")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "bridge", "mode": pivot.ModeHTTPBridge,
		"bridge_url": "http://10.0.0.5:8080/bridge.php", "bridge_token": "token",
		"bridge_lang": "php", "bridge_mode": pivot.BridgeModeFull,
		"verify_target": "10.9.9.9:22",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "验证目标被拒绝") {
		t.Fatalf("forbidden bridge verify target was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if len(driver.targets) != 0 {
		t.Fatalf("forbidden bridge verify target was dialed: %v", driver.targets)
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("rejected bridge verification left a session: %+v", sessions)
	}
}

// The session entry keeps its hostname for identity but the driver receives the
// address the outbound policy checked, so the entry dial cannot re-resolve.
func TestPivotOpenPinsEntryDialToCheckedAddress(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	var got pivot.Spec
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		got = spec
		return &verifyRecordingDriver{}, nil
	})
	ts := verifyTargetToolSet(manager, &verifyRecordingDriver{}, nil)
	ts.egress.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "entry.example" {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP("10.0.0.5")}, nil
	})

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "pf", "mode": pivot.ModePortForward, "host": "entry.example", "port": 22,
	})
	if res.IsError {
		t.Fatalf("entry open failed: %s", res.Flatten())
	}
	if got.Host != "entry.example" || got.DialAddr != "10.0.0.5:22" {
		t.Fatalf("spec host=%q dial=%q, want the checked address", got.Host, got.DialAddr)
	}
}

// A task-bound connection must never be dialed without the task's egress guard.
// Production wires it (server/manager's egress guard; task runtime services), so
// a nil guard here is a wiring defect, not an absent policy: refuse before the
// socket is opened instead of falling through to a direct dial.
func TestDialTargetRequiresGuardForTask(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if conn, err := ln.Accept(); err == nil {
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()

	ts := NewToolSet(nil, "")
	ts.SetTaskID(7)
	_, err = ts.dialTarget(context.Background(), "", "tcp", ln.Addr().String(), "")
	if err == nil || !strings.Contains(err.Error(), "出站保护未配置") {
		t.Fatalf("task-bound dial without a guard = %v, want refusal", err)
	}
	select {
	case <-accepted:
		t.Fatal("refused dial still opened a connection")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestPivotRecoveryGateBlocksStaleActiveInstance(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot recovery stale", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	defer mgr.Shutdown()

	assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.81.0.5", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	row, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", PivotName: "stale",
		State: "active", InstanceEpoch: 11, EntryFingerprint: "ssh|root|10.81.0.5|22",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_footholds SET last_verified_at=now()-interval '2 hours' WHERE id=$1`, row.ID); err != nil {
		t.Fatal(err)
	}

	raw := []byte(`{"name":"stale","mode":"ssh","host":"10.81.0.5","port":22,"user":"root"}`)
	res, err := ts.pivotOpen().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("stale recovery was not refused: %s", res.Flatten())
	}
	text := res.Flatten()
	for _, want := range []string{`"blocked":true`, `"need_human":true`, `"requires_human_confirmation":true`, "未建立隧道"} {
		if !strings.Contains(text, want) {
			t.Fatalf("stale refusal missing %q: %s", want, text)
		}
	}
	if !ts.Writes().HumanNeeded {
		t.Fatal("stale refusal did not mark the run for human handoff")
	}
	if _, ok := mgr.Get("stale"); ok {
		t.Fatal("stale recovery still created a session")
	}
	facts, err := ts.ts.ListNeedHumanFacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 || !strings.Contains(db.ParseFactPayload(facts[0].Payload).Summary, "跳板恢复被拒绝：stale") {
		t.Fatalf("need_human facts = %+v", facts)
	}
	// A repeated attempt reuses the handoff fact instead of spamming the graph.
	if _, err := ts.pivotOpen().Call(context.Background(), raw, nil); err != nil {
		t.Fatal(err)
	}
	facts, err = ts.ts.ListNeedHumanFacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 {
		t.Fatalf("repeated refusal wrote %d need_human facts", len(facts))
	}
}

func TestPivotRecoveryGateBlocksRetiredInstance(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot recovery retired", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	defer mgr.Shutdown()

	assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.81.0.6", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	row, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", PivotName: "retired",
		State: "lost", InstanceEpoch: 12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_footholds SET last_verified_at=now()-interval '2 hours' WHERE id=$1`, row.ID); err != nil {
		t.Fatal(err)
	}
	res, blocked := ts.pivotRecoveryBlockedResult(context.Background(), "retired", nil)
	if !blocked || !res.IsError {
		t.Fatalf("a retired (lost) instance must require a human hand-off: blocked=%v result=%s", blocked, res.Flatten())
	}
	if !ts.Writes().HumanNeeded {
		t.Fatal("retired-instance refusal did not hand off")
	}
}

func TestPivotEntryChangeGateBlocksFingerprintMismatch(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot recovery fingerprint", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	defer mgr.Shutdown()

	assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.81.0.7", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", PivotName: "fp",
		State: "active", InstanceEpoch: 13, EntryFingerprint: "old-entry",
	}); err != nil {
		t.Fatal(err)
	}
	sess := &pivot.Session{Name: "fp", EntryFingerprint: "new-entry"}
	res, blocked := ts.pivotEntryChangedResult(context.Background(), sess, nil)
	if !blocked || !res.IsError {
		t.Fatalf("entry change was not refused: blocked=%v result=%s", blocked, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"need_human":true`) || !ts.Writes().HumanNeeded {
		t.Fatalf("entry-change refusal did not hand off: %s", res.Flatten())
	}
	if _, blocked := ts.pivotEntryChangedResult(context.Background(),
		&pivot.Session{Name: "fp", EntryFingerprint: "old-entry"}, nil); blocked {
		t.Fatal("matching fingerprint must not be refused")
	}
}
