package agent

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
)

type chiselAgentTestDriver struct{}

func (d *chiselAgentTestDriver) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unexpected tunnel dial")
}
func (d *chiselAgentTestDriver) Healthy(context.Context) error { return nil }
func (d *chiselAgentTestDriver) MaxConcurrency() int           { return 16 }
func (d *chiselAgentTestDriver) Close() error                  { return nil }

func TestPivotOpenChiselRejectsInvalidParameters(t *testing.T) {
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
		{"missing-server", map[string]any{"name": "c1", "mode": "chisel"}, "chisel_server"},
		{"bad-scheme", map[string]any{"name": "c2", "mode": "chisel", "chisel_server": "ftp://10.0.0.5:21"}, "http"},
		{"bad-host", map[string]any{"name": "c3", "mode": "chisel", "chisel_server": "http://ho st:80"}, "chisel_server"},
		{"control-char", map[string]any{"name": "c3b", "mode": "chisel", "chisel_server": "http://10.0.0.5:8080\n"}, "控制字符"},
		{"user-without-password", map[string]any{
			"name": "c4", "mode": "chisel", "chisel_server": "http://10.0.0.5:8080", "user": "alice",
		}, "认证"},
	}
	for _, tc := range cases {
		res := callAgentTool(t, ts.pivotOpen(), tc.payload)
		if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
			t.Fatalf("%s: isErr=%v text=%s，期望包含 %q", tc.name, res.IsError, res.Flatten(), tc.want)
		}
	}
	if called {
		t.Fatal("非法参数仍构造了 chisel 驱动")
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("非法参数留下了会话：%+v", sessions)
	}
}

func TestPivotOpenChiselRejectsOutboundServer(t *testing.T) {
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
		allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"}}
		return block, allow, nil
	})
	_, network, _ := net.ParseCIDR("10.0.0.0/8")
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "chisel-denied", "mode": "chisel", "chisel_server": "http://10.9.9.9:8080",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "被出站检查拒绝") {
		t.Fatalf("chisel server 未经过出站检查：isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if called {
		t.Fatal("被拒绝的 chisel server 仍构造了驱动")
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("被拒绝的 chisel server 留下了会话：%+v", sessions)
	}
}

func TestPivotOpenChiselPinsEntryDialToCheckedAddress(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	var got pivot.Spec
	calls := 0
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		calls++
		if calls == 1 {
			got = spec
		}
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
		if host != "chisel.example" {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP("10.0.0.5")}, nil
	})
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "chisel-entry", "mode": "chisel",
		"chisel_server": "http://chisel.example:8443", "chisel_fingerprint": "fp-123",
	})
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("chisel 会话建立失败：%s", text)
	}
	if got.Mode != pivot.ModeChisel || got.ChiselServer != "http://chisel.example:8443" ||
		got.ChiselFingerprint != "fp-123" || got.DialAddr != "10.0.0.5:8443" {
		t.Fatalf("chisel spec 异常：%+v", got)
	}
	for _, want := range []string{
		`"transport_mode":"chisel"`, `"health_status":"alive"`,
		`"supports_streaming":true`, `"tcp_stream"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("chisel 结果缺少 %q：%s", want, text)
		}
	}
}

func TestPivotOpenChiselViaPivotSetsParent(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	var chiselSpec pivot.Spec
	calls := 0
	manager.SetDriverFactory(func(spec pivot.Spec) (pivot.Driver, error) {
		calls++
		if calls == 2 {
			chiselSpec = spec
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
		"name": "chisel-child", "mode": "chisel", "via_pivot": "parent",
		"chisel_server": "http://10.0.0.5:8080",
	})
	if res.IsError {
		t.Fatalf("经上级跳板建立 chisel 会话失败：%s", res.Flatten())
	}
	if chiselSpec.ViaPivot != "parent" || chiselSpec.Mode != pivot.ModeChisel ||
		chiselSpec.DialAddr != "10.0.0.5:8080" {
		t.Fatalf("chisel via_pivot spec 异常：%+v", chiselSpec)
	}
}
