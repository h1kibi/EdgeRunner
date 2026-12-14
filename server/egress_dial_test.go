package server

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

// dialManager builds the manager slice the per-dial hook needs: one guard whose
// resolver stands in for DNS. m.assets is nil, so the dial reads no global rules.
func dialManager(t *testing.T, resolve map[string][]net.IP) *Manager {
	t.Helper()
	guard := egress.NewGuard()
	guard.SetHostIPs(nil)
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		ips, ok := resolve[host]
		if !ok {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		return ips, nil
	})
	return &Manager{egressGuard: guard}
}

// The dial decision must run on the address DNS actually returned, not on the
// name, and must hand that literal address back for the connection.
func TestEgressDialChecksAndPinsResolvedAddress(t *testing.T) {
	m := dialManager(t, map[string][]net.IP{
		"public.test":   {net.ParseIP("93.184.216.34")},
		"meta.test":     {net.ParseIP("100.100.100.200")},
		"loopback.test": {net.ParseIP("127.0.0.1")},
		"mixed.test":    {net.ParseIP("93.184.216.34"), net.ParseIP("10.1.2.3")},
	})

	ip, allowed, reason := m.egressDial(context.Background(), 0, "public.test", 80, "http://public.test/")
	if !allowed {
		t.Fatalf("公网地址被拒绝：%s", reason)
	}
	if !ip.Equal(net.ParseIP("93.184.216.34")) {
		t.Fatalf("返回地址 = %v，期望解析到的固定地址", ip)
	}

	if _, allowed, reason := m.egressDial(context.Background(), 0, "meta.test", 80, "http://meta.test/"); allowed || !strings.Contains(reason, "云元数据") {
		t.Fatalf("云元数据地址未被拒绝：allowed=%v reason=%s", allowed, reason)
	}
	if _, allowed, reason := m.egressDial(context.Background(), 0, "loopback.test", 80, "http://loopback.test/"); allowed || !strings.Contains(reason, "回环") {
		t.Fatalf("回环地址未被拒绝：allowed=%v reason=%s", allowed, reason)
	}
	// One private answer for an untagged task has no authorization context.
	if _, allowed, reason := m.egressDial(context.Background(), 0, "mixed.test", 80, "http://mixed.test/"); allowed || !strings.Contains(reason, "私网目标") {
		t.Fatalf("未授权私网地址未被拒绝：allowed=%v reason=%s", allowed, reason)
	}
}

// The dial reads the task policy at dial time: a scope added after the request
// was admitted must refuse the connection the same request is about to open.
func TestEgressDialUsesCurrentProgramPolicy(t *testing.T) {
	m := dialManager(t, map[string][]net.IP{"other.test": {net.ParseIP("93.184.216.34")}})
	var profile db.ProgramProfile
	m.egressGuard.SetProgramLoader(func(int64) (db.ProgramProfile, error) { return profile, nil })

	if _, allowed, _ := m.egressDial(context.Background(), 42, "other.test", 80, "http://other.test/"); !allowed {
		t.Fatal("空策略拒绝了目标")
	}

	profile = db.ProgramProfile{Scope: []string{"allowed.test"}}
	if _, allowed, reason := m.egressDial(context.Background(), 42, "other.test", 80, "http://other.test/"); allowed || !strings.Contains(reason, "scope") {
		t.Fatalf("拨号未读取当前 scope：allowed=%v reason=%s", allowed, reason)
	}

	profile = db.ProgramProfile{Services: []string{"443"}}
	if _, allowed, reason := m.egressDial(context.Background(), 42, "other.test", 80, "http://other.test/"); allowed || !strings.Contains(reason, "80") {
		t.Fatalf("拨号未读取当前服务限制：allowed=%v reason=%s", allowed, reason)
	}
}

// An unconfigured guard must refuse a dial instead of falling through to a
// direct connection.
func TestEgressDialRefusesWithoutGuard(t *testing.T) {
	m := &Manager{}
	if _, allowed, reason := m.egressDial(context.Background(), 0, "public.test", 80, "http://public.test/"); allowed {
		t.Fatalf("无出站保护时拨号被放行：%s", reason)
	}
}
