package agent

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
)

func TestPivotOpenNeoregRejectsInvalidParameters(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	called := false
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) {
		called = true
		return &chiselAgentTestDriver{}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	allowBridgeHost(ts)

	cases := []struct {
		name    string
		payload map[string]any
		want    string
	}{
		{"missing-url", map[string]any{"name": "n1", "mode": "neoreg", "bridge_token": "key"}, "bridge_url"},
		{"missing-key", map[string]any{
			"name": "n2", "mode": "neoreg", "bridge_url": "http://10.0.0.5:8080/tunnel.php",
		}, "bridge_token"},
		{"bad-scheme", map[string]any{
			"name": "n3", "mode": "neoreg", "bridge_url": "ftp://10.0.0.5:21/tunnel.php", "bridge_token": "key",
		}, "http"},
		{"userinfo", map[string]any{
			"name": "n4", "mode": "neoreg", "bridge_url": "http://u:p@10.0.0.5:8080/tunnel.php", "bridge_token": "key",
		}, "用户信息"},
		{"query", map[string]any{
			"name": "n5", "mode": "neoreg", "bridge_url": "http://10.0.0.5:8080/tunnel.php?x=1", "bridge_token": "key",
		}, "查询参数"},
		{"control-url", map[string]any{
			"name": "n6", "mode": "neoreg", "bridge_url": "http://10.0.0.5:8080/tunnel.php\n", "bridge_token": "key",
		}, "控制字符"},
		{"control-key", map[string]any{
			"name": "n7", "mode": "neoreg", "bridge_url": "http://10.0.0.5:8080/tunnel.php", "bridge_token": "key\nline",
		}, "bridge_token"},
	}
	for _, tc := range cases {
		res := callAgentTool(t, ts.pivotOpen(), tc.payload)
		if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
			t.Fatalf("%s: isErr=%v text=%s，期望包含 %q", tc.name, res.IsError, res.Flatten(), tc.want)
		}
	}
	if called {
		t.Fatal("非法参数仍构造了 neoreg 驱动")
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("非法参数留下了会话：%+v", sessions)
	}
}

func TestPivotOpenNeoregRejectsOutboundServer(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	called := false
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) {
		called = true
		return &chiselAgentTestDriver{}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		block := []db.AssetInterceptRule{{Action: "block", Enabled: true, Kind: "exact_ip", Pattern: "10.9.9.9"}}
		allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.7.7.7"}}
		return block, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.0/8")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "neoreg-denied", "mode": "neoreg",
		"bridge_url": "http://10.9.9.9:8080/tunnel.php", "bridge_token": "key",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "被出站检查拒绝") {
		t.Fatalf("neoreg URL 未经过出站检查：isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if called {
		t.Fatal("被拒绝的 neoreg URL 仍构造了驱动")
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("被拒绝的 neoreg URL 留下了会话：%+v", sessions)
	}
}

func TestPivotOpenNeoregPinsEntryDialToCheckedAddress(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	var got pivot.Spec
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		got = spec
		return &chiselAgentTestDriver{}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"}}
		return nil, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.0/24")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "neoreg.example" {
			return nil, &net.DNSError{Err: "unexpected host", Name: host}
		}
		return []net.IP{net.ParseIP("10.0.0.5")}, nil
	})
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "neoreg-entry", "mode": "neoreg",
		"bridge_url": "http://neoreg.example:8080/tunnel.php", "bridge_token": "neoreg-key-123",
	})
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("neoreg 会话建立失败：%s", text)
	}
	if got.Mode != pivot.ModeNeoreg || got.BridgeURL != "http://neoreg.example:8080/tunnel.php" ||
		got.BridgeToken != "neoreg-key-123" || got.DialAddr != "10.0.0.5:8080" {
		t.Fatalf("neoreg spec 异常：%+v", got)
	}
	for _, want := range []string{
		`"transport_mode":"neoreg"`, `"health_status":"alive"`,
		`"supports_streaming":true`, `"tcp_stream"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("neoreg 结果缺少 %q：%s", want, text)
		}
	}
	if strings.Contains(text, "neoreg-key-123") {
		t.Fatalf("neoreg 结果泄露了 bridge_token：%s", text)
	}
}

func TestPivotOpenNeoregViaPivotSetsParent(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	var neoregSpec pivot.Spec
	calls := 0
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		calls++
		if calls == 2 {
			neoregSpec = spec
		}
		return &chiselAgentTestDriver{}, nil
	})
	if _, err := manager.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "parent", Mode: pivot.ModePortForward, Host: "10.0.0.5", Port: 8080,
	}, pivot.Auth{}); err != nil {
		t.Fatalf("准备上级跳板失败：%v", err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetPivotManager(manager)
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"}}
		return nil, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.0/24")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "neoreg-child", "mode": "neoreg", "via_pivot": "parent",
		"bridge_url": "http://10.0.0.5:8080/tunnel.php", "bridge_token": "key",
	})
	if res.IsError {
		t.Fatalf("经上级跳板建立 neoreg 会话失败：%s", res.Flatten())
	}
	if neoregSpec.ViaPivot != "parent" || neoregSpec.Mode != pivot.ModeNeoreg ||
		neoregSpec.DialAddr != "10.0.0.5:8080" {
		t.Fatalf("neoreg via_pivot spec 异常：%+v", neoregSpec)
	}
}

func TestRecordPivotFootholdAutoRegistersNeoregEntry(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot neoreg entry", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	sess := &pivot.Session{
		ID: 1, Name: "neo", Mode: pivot.ModeNeoreg,
		StartedAt: time.Unix(0, 1_700_000_000_000_000_000), EntryFingerprint: "neoreg-entry",
	}
	outcome, err := ts.recordPivotFoothold(sess, pivotEntry{BridgeURL: "http://10.77.0.30:8080/tunnel.php"}, 0, "", "已上传")
	if err != nil || !outcome.Registered || outcome.FootholdID <= 0 {
		t.Fatalf("outcome = %+v err=%v", outcome, err)
	}
	assets, err := d.Assets().GetByIDs([]int64{outcome.AssetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
	if assets[0].IP != "10.77.0.30" || !assetHasPortService(assets[0], 8080, "http") {
		t.Fatalf("neoreg asset = %+v", assets[0])
	}
	rows := activeFootholds(t, d, task.ID, outcome.AssetID, "webshell", "neo")
	if len(rows) != 1 {
		t.Fatalf("neoreg foothold = %+v", rows)
	}
}
