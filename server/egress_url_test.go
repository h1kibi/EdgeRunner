package server

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/traffic"
)

func egressReq(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Request{Method: http.MethodGet, URL: u, Host: u.Host}
}

// exact_url / fuzzy_url rules must be enforced at the recording proxy's egress.
// They were dead there because checkEgressAllowed dropped the request and passed
// nil for the URL list.
func TestEgressGateEnforcesURLRules(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	// A global fuzzy_url block on a path segment.
	rule, err := m.pg.CreateAssetInterceptRule("fuzzy_url", "/admin/export", "禁止导出", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteAssetInterceptRule(rule.ID) })

	if allowed, _ := m.checkEgressAllowed(0, "app.example", egressReq(t, "http://app.example/admin/export?all=1")); allowed {
		t.Fatal("fuzzy_url rule not enforced at egress")
	}
	if allowed, _ := m.checkEgressAllowed(0, "app.example", egressReq(t, "http://app.example/public/index")); !allowed {
		t.Fatal("unrelated path was blocked")
	}

	// An exact_url rule matches only the full URL.
	exact, err := m.pg.CreateAssetInterceptRule("exact_url", "http://app.example/only-this", "精确拦截", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteAssetInterceptRule(exact.ID) })
	if allowed, _ := m.checkEgressAllowed(0, "app.example", egressReq(t, "http://app.example/only-this")); allowed {
		t.Fatal("exact_url rule not enforced at egress")
	}
}

// A task allow-list must restrict the egress to its own targets, and a task block
// must refuse them — both keyed off the run tag the proxy carries.
func TestEgressGateHonoursTaskRules(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("egress task rules", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, _ := parseTaskID(task.ID)

	allow, err := m.assets.CreateTaskInterceptRule(taskID, "allow", "fuzzy_domain", "internal.lab", "仅在范围", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.assets.DeleteTaskInterceptRule(taskID, allow.ID) })

	if allowed, _ := m.checkEgressAllowed(taskID, "app.internal.lab", egressReq(t, "http://app.internal.lab/api")); !allowed {
		t.Fatal("in-allowlist host blocked at egress")
	}
	if allowed, _ := m.checkEgressAllowed(taskID, "public.example", egressReq(t, "http://public.example/api")); allowed {
		t.Fatal("out-of-allowlist host escaped the task rule at egress")
	}
	// Another task (no tag, or an unrelated one) is not affected by that allow list.
	if allowed, _ := m.checkEgressAllowed(0, "public.example", egressReq(t, "http://public.example/api")); !allowed {
		t.Fatal("untagged request was scoped to a task's allow list")
	}
}

func TestForwardedEgressUsesCurrentTaskRules(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("forwarded egress policy", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := parseTaskID(task.ID)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	const authorizedHost = "10.197.83.44"
	if err := m.pg.SetTaskAuthorizedCIDRs(taskID, []string{authorizedHost + "/32"}); err != nil {
		t.Fatal(err)
	}
	allow, err := m.assets.CreateTaskInterceptRule(taskID, "allow", "exact_ip", authorizedHost, "", true)
	if err != nil {
		t.Fatal(err)
	}
	guard := m.EgressGuard()
	req := egress.CheckRequest{Mode: egress.ModePivot, TaskID: taskID, Host: authorizedHost, Port: 8080}
	if decision := guard.Check(req); !decision.Allowed {
		t.Fatalf("task allow rule not applied: %+v", decision)
	}
	if err := m.assets.ToggleTaskInterceptRule(taskID, allow.ID, false); err != nil {
		t.Fatal(err)
	}
	req.AllowRules = []db.AssetInterceptRule{allow} // A stale caller copy cannot widen the envelope.
	req.Host = "10.197.83.45"
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != "envelope_not_matched" {
		t.Fatalf("revoked rule still effective: %+v", decision)
	}
	session := openLifecycleFixture(t, task.PivotManager(), "session-a")
	epoch := session.StartedAt.UnixNano()
	staleEpoch := epoch - 1
	assetID, err := m.assets.UpsertIP(db.UpsertIPReq{IP: authorizedHost, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a stale ledger row that still appears active after replacement.
	if _, err := m.pg.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: "ssh", PivotName: session.Name, InstanceEpoch: staleEpoch,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.AppendFootholdProbedCIDR(taskID, session.Name, staleEpoch, authorizedHost+"/32"); err != nil {
		t.Fatal(err)
	}
	req.Host, req.AutoPivotScope = authorizedHost, true
	req.PivotName, req.PivotEpoch = session.Name, staleEpoch
	if got := guard.Check(req); got.Allowed || got.ReasonCode != egress.ReasonCodeObservationNotMatched {
		t.Fatalf("older session epoch %d still authorized the host: %+v", staleEpoch, got)
	}
	if _, err := m.pg.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: "ssh", PivotName: session.Name, InstanceEpoch: epoch,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.AppendFootholdProbedCIDR(taskID, session.Name, epoch, authorizedHost+"/32"); err != nil {
		t.Fatal(err)
	}
	req.PivotEpoch = epoch
	if got := guard.Check(req); !got.Allowed {
		t.Fatalf("current session's verified host rejected: %+v", got)
	}
	for _, other := range []struct {
		name  string
		epoch int64
	}{{"session-b", epoch}, {session.Name, epoch + 1}, {"", 0}} {
		req.PivotName, req.PivotEpoch = other.name, other.epoch
		if got := guard.Check(req); got.Allowed || got.ReasonCode != egress.ReasonCodeObservationNotMatched {
			t.Fatalf("session %q/%d borrowed another session's observation: %+v", other.name, other.epoch, got)
		}
	}
	req.PivotName, req.PivotEpoch = session.Name, epoch
	if err := m.pg.SetTaskAuthorizedCIDRs(taskID, nil); err != nil {
		t.Fatal(err)
	}
	if got := guard.Check(req); !got.Allowed {
		t.Fatalf("empty envelope should not block the target: %+v", got)
	}
	if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
		t.Fatal(err)
	}
	req.Host = "192.0.2.4"
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != "rule_read_failed" {
		t.Fatalf("deleted task could still forward a request: %+v", decision)
	}
}

// A CONNECT carries no path: a hard block rule must still refuse the tunnel, a
// URL-only allow list must let the handshake through (the inner request is judged
// by its full URL), and a host-based allow list must be enforced.
func TestEgressConnectHandling(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("connect rules", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, _ := parseTaskID(task.ID)

	connectReq := func(host string) *http.Request {
		u, _ := url.Parse("https://" + host + ":443")
		return &http.Request{Method: http.MethodConnect, URL: u, Host: host + ":443"}
	}

	// Global block: the tunnel is refused outright.
	block, err := m.pg.CreateAssetInterceptRule("fuzzy_domain", ".gov.cn", "禁测", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteAssetInterceptRule(block.ID) })
	if allowed, _ := m.checkEgressAllowed(taskID, "a.gov.cn", connectReq("a.gov.cn")); allowed {
		t.Fatal("block rule did not stop the CONNECT tunnel")
	}

	// URL-only allow list: the handshake must pass (no path to judge yet).
	urlAllow, err := m.assets.CreateTaskInterceptRule(taskID, "allow", "fuzzy_url", "/allowed/only", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.assets.DeleteTaskInterceptRule(taskID, urlAllow.ID) })
	if allowed, _ := m.checkEgressAllowed(taskID, "secure.example", connectReq("secure.example")); !allowed {
		t.Fatal("URL-only allow list blocked the TLS handshake")
	}
	// ... but the decrypted request is then judged by its path.
	if allowed, _ := m.checkEgressAllowed(taskID, "secure.example", egressReq(t, "https://secure.example/other/path")); allowed {
		t.Fatal("inner request escaped the URL allow list")
	}
}

func TestEgressGateUsesDestinationPort(t *testing.T) {
	m := &Manager{egressGuard: egress.NewGuard(8787)}
	req := egressReq(t, "http://127.0.0.1:8787/status")
	req.Host = "example.invalid:80"
	if allowed, reason := m.checkEgressAllowed(0, req.URL.Hostname(), req); allowed || !strings.Contains(reason, "控制端口") {
		t.Fatalf("wrong disposition for control destination: allowed=%t reason=%q", allowed, reason)
	}
}

var _ = db.AssetInterceptRule{}

// With the proxy always in the request path, capture-off deployments keep a real
// egress point. ProxyAddr must therefore hand out the MITM address regardless of
// the capture switch, and ProxyCACert must stay set (the MITM re-signs certs either
// way). Recording is a separate signal the worker reads for its traffic_* tools.
func TestProxyStaysInPathWhenCaptureOff(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	tr, err := traffic.Open(filepath.Join(m.dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.traffic = tr
	t.Cleanup(func() { _ = tr.Close() })
	// SetTrafficEnabled persists into the SHARED settings table: restore the previous
	// value or every later test in the package sees capture on.
	prevCapture := m.pg.GetBool(settingTrafficCapture, false)
	t.Cleanup(func() { _ = m.SetTrafficEnabled(prevCapture) })

	if err := m.SetTrafficEnabled(false); err != nil {
		t.Fatal(err)
	}
	if got := m.ProxyAddr(); got != tr.ProxyAddr() {
		t.Fatalf("capture off: ProxyAddr = %q, want the MITM %q", got, tr.ProxyAddr())
	}
	if m.ProxyCACert() == "" {
		t.Fatal("capture off: no CA, so HTTPS through the MITM would fail and the egress gate would never see it")
	}
	if tr.Recording() {
		t.Fatal("capture off: recording still enabled")
	}
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	if !tr.Recording() {
		t.Fatal("capture on: recording not enabled")
	}
	if got := m.ProxyAddr(); got != tr.ProxyAddr() {
		t.Fatalf("capture on: ProxyAddr = %q, want %q", got, tr.ProxyAddr())
	}
}

// The proxy must not gate on the Manager task snapshot: the guard's loader is
// the current policy source for every request.
func TestProxyEgressIgnoresStaleTaskProfile(t *testing.T) {
	guard := egress.NewGuard(8787)
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{Scope: []string{"new.example"}}, nil
	})
	m := &Manager{
		egressGuard: guard,
		tasks: map[string]*Task{
			"42": {ID: "42", ProgramProfile: db.ProgramProfile{Scope: []string{"old.example"}}},
		},
	}
	if allowed, reason := m.checkEgressAllowed(42, "new.example", egressReq(t, "http://new.example/")); !allowed {
		t.Fatalf("current policy rejected the target: %s", reason)
	}
	if allowed, _ := m.checkEgressAllowed(42, "old.example", egressReq(t, "http://old.example/")); allowed {
		t.Fatal("stale task snapshot overrode the current policy")
	}
}

// The proxy must apply the task's stored ProgramProfile, not the Manager task
// snapshot captured when the run was assembled.
func TestProxyEgressUsesCurrentProgramScope(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("proxy scope", "goal", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
		ProgramProfile: db.ProgramProfile{Scope: []string{"old.example"}, RPS: 100},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, _ := parseTaskID(task.ID)

	if _, err := m.pg.Exec(`UPDATE tasks SET program_profile=$1::jsonb WHERE id=$2`,
		`{"scope":["new.example"],"rps":100}`, taskID); err != nil {
		t.Fatal(err)
	}
	if allowed, reason := m.checkEgressAllowed(taskID, "new.example", egressReq(t, "http://new.example/")); !allowed {
		t.Fatalf("current scope rejected the target: %s", reason)
	}
	if allowed, _ := m.checkEgressAllowed(taskID, "old.example", egressReq(t, "http://old.example/")); allowed {
		t.Fatal("stale task snapshot overrode the current scope")
	}
}
