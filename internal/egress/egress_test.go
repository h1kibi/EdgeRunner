package egress

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func rule(kind, pattern, action string) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: true, Kind: kind, Pattern: pattern, Action: action}
}

func TestNormalizeIPVariants(t *testing.T) {
	cases := []struct {
		input string
		want  string
		ok    bool
	}{
		{"127.0.0.1", "127.0.0.1", true},
		{"2130706433", "127.0.0.1", true},
		{"0x7f000001", "127.0.0.1", true},
		{"0177.0.0.1", "127.0.0.1", true},
		{"0177.1", "127.0.0.1", true},
		{"127.1", "127.0.0.1", true},
		{"10.1", "10.0.0.1", true},
		{"192.168.257", "192.168.1.1", true},
		{"::ffff:127.0.0.1", "127.0.0.1", true},
		{"fd00::1", "fd00::1", true},
		{"0178.0.0.1", "", false},
		{"1.2.3.256", "", false},
		{"0x100000000", "", false},
		{"999999999999", "", false},
		{"host.example.com", "", false},
	}
	for _, tc := range cases {
		ip, ok := NormalizeIP(tc.input)
		if ok != tc.ok {
			t.Fatalf("NormalizeIP(%q) ok=%v, want %v", tc.input, ok, tc.ok)
		}
		if !ok {
			continue
		}
		if got := ip.String(); got != tc.want {
			t.Fatalf("NormalizeIP(%q)=%s, want %s", tc.input, got, tc.want)
		}
	}
	mapped, ok := NormalizeIP("::ffff:10.0.0.1")
	if !ok || len(mapped) != net.IPv4len {
		t.Fatalf("IPv4-mapped IPv6 未归一为 4 字节：len=%d ok=%v", len(mapped), ok)
	}
}

func TestExtractHostPort(t *testing.T) {
	cases := []struct {
		raw  string
		host string
		port int
	}{
		{"https://Example.COM./login", "example.com", 443},
		{"http://example.com/path", "example.com", 80},
		{"http://example.com:8080/path", "example.com", 8080},
		{"[::1]:8787", "::1", 8787},
		{"::1", "::1", 0},
		{"example.com:3306", "example.com", 3306},
		{"10.0.0.1", "10.0.0.1", 0},
	}
	for _, tc := range cases {
		host, port := ExtractHostPort(tc.raw)
		if host != tc.host || port != tc.port {
			t.Fatalf("ExtractHostPort(%q)=(%q,%d), want (%q,%d)", tc.raw, host, port, tc.host, tc.port)
		}
	}
}

func TestGuardDirect(t *testing.T) {
	guard := NewGuard(8787, 8788, 5432)
	guard.SetHostIPs([]net.IP{net.ParseIP("192.168.1.10")})

	cases := []struct {
		name    string
		req     CheckRequest
		allowed bool
	}{
		{"回环地址拒绝", CheckRequest{Mode: ModeDirect, Host: "127.0.0.1", Port: 80}, false},
		{"八进制回环拒绝", CheckRequest{Mode: ModeDirect, Host: "0177.0.0.1", Port: 80}, false},
		{"云元数据拒绝", CheckRequest{Mode: ModeDirect, Host: "169.254.169.254", Port: 80}, false},
		{"宿主机网卡地址拒绝", CheckRequest{Mode: ModeDirect, Host: "192.168.1.10", Port: 9999}, false},
		{"直连私网无预授权放行", CheckRequest{Mode: ModeDirect, TaskID: 1, Host: "10.8.0.5", Port: 22}, true},
		{"直连公网无预授权放行", CheckRequest{Mode: ModeDirect, Host: "8.8.8.8", Port: 443}, true},
		{"直连私网命中预授权", CheckRequest{Mode: ModeDirect, TaskID: 1, Host: "10.8.0.5", Port: 22, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8")}, true},
		{"直连私网越出预授权拒绝", CheckRequest{Mode: ModeDirect, TaskID: 1, Host: "10.8.0.5", Port: 22, AuthorizedCIDRs: mustCIDRs("192.168.0.0/16")}, false},
		{
			"allow CIDR 命中",
			CheckRequest{Mode: ModeDirect, Host: "10.8.3.4", Port: 22, AllowRules: []db.AssetInterceptRule{rule("cidr", "10.8.0.0/16", "allow")}},
			true,
		},
		{
			"allow CIDR 未命中拒绝",
			CheckRequest{Mode: ModeDirect, Host: "10.9.3.4", Port: 22, AllowRules: []db.AssetInterceptRule{rule("cidr", "10.8.0.0/16", "allow")}},
			false,
		},
		{
			"十进制地址命中 block CIDR",
			CheckRequest{Mode: ModeDirect, Host: "168296453", Port: 80, BlockRules: []db.AssetInterceptRule{rule("cidr", "10.8.0.0/16", "block")}},
			false,
		},
		{
			"八进制地址命中 block CIDR",
			CheckRequest{Mode: ModeDirect, Host: "012.010.0.5", Port: 80, BlockRules: []db.AssetInterceptRule{rule("cidr", "10.8.0.0/16", "block")}},
			false,
		},
		{
			"规范地址命中 block CIDR",
			CheckRequest{Mode: ModeDirect, Host: "10.8.0.5", Port: 80, BlockRules: []db.AssetInterceptRule{rule("cidr", "10.8.0.0/16", "block")}},
			false,
		},
		{
			"规则读取失败拒绝",
			CheckRequest{Mode: ModeDirect, Host: "8.8.8.8", Port: 443, RuleErr: errors.New("数据库不可读")},
			false,
		},
	}
	for _, tc := range cases {
		decision := guard.Check(tc.req)
		if decision.Allowed != tc.allowed {
			t.Fatalf("%s: allowed=%v reason=%q, want %v", tc.name, decision.Allowed, decision.Reason, tc.allowed)
		}
		if !decision.Allowed && decision.Reason == "" {
			t.Fatalf("%s: 拒绝时未返回原因", tc.name)
		}
	}
}

func TestGuardPivot(t *testing.T) {
	guard := NewGuard(8787, 8788, 5432)
	guard.SetHostIPs([]net.IP{net.ParseIP("192.168.1.10")})
	observed := mustCIDRs("10.1.2.3/32")
	allowPrivate := []db.AssetInterceptRule{rule("exact_ip", "10.1.2.3", "allow")}
	allowLoopback := []db.AssetInterceptRule{rule("exact_ip", "127.0.0.1", "allow")}
	allowMetadata := []db.AssetInterceptRule{rule("exact_ip", "169.254.169.254", "allow")}
	cases := []struct {
		name string
		req  CheckRequest
		code string
	}{
		{"回环无包络默认放行", CheckRequest{Host: "127.0.0.1", Port: 8000}, ""},
		{"回环控制端口保持阻断", CheckRequest{Host: "127.0.0.1", Port: 5432, AllowRules: allowLoopback}, "host_control_port"},
		{"回环存在显式授权", CheckRequest{Host: "127.0.0.1", Port: 8000, AllowRules: allowLoopback}, ""},
		{"宿主网卡控制端口保持阻断", CheckRequest{Host: "192.168.1.10", Port: 8787}, "host_control_port"},
		{"宿主网卡拒绝显式授权", CheckRequest{TaskID: 7, Host: "192.168.1.10", Port: 80, AuthorizedCIDRs: mustCIDRs("192.168.1.10/32"), AllowRules: []db.AssetInterceptRule{rule("exact_ip", "192.168.1.10", "allow")}}, "host_interface"},
		{"云元数据开关允许访问", CheckRequest{Host: "169.254.169.254", Port: 80, PivotCloudMetadata: true}, ""},
		{"授权不能覆盖云元数据开关", CheckRequest{Host: "169.254.169.254", Port: 80, AllowRules: allowMetadata}, "cloud_metadata_disabled"},
		{"可达观测在无包络时可放行", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, FootholdCIDRs: observed}, ""},
		{"有界请求在无包络时可放行", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AllowBoundedProbe: true}, ""},
		{"观测不覆盖更窄白名单", CheckRequest{Host: "10.1.2.4", Port: 80, AutoPivotScope: true, FootholdCIDRs: mustCIDRs("10.1.2.0/24"), AllowRules: allowPrivate}, "allow_not_matched"},
		{"自动范围无包络时不要求观测", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AllowRules: allowPrivate}, ""},
		{"自动范围与白名单相交", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, FootholdCIDRs: observed, AllowRules: allowPrivate}, ""},
		{"固定白名单不依赖观测", CheckRequest{Host: "10.1.2.3", Port: 80, AllowRules: allowPrivate}, ""},
		{"空包络不拦截内网", CheckRequest{Host: "10.1.2.3", Port: 80, TaskID: 1, AllowRules: allowPrivate}, ""},
		{"白名单不能越过窄包络", CheckRequest{Host: "10.1.2.3", Port: 80, TaskID: 1, AuthorizedCIDRs: mustCIDRs("192.168.0.0/16"), AllowRules: allowPrivate}, "envelope_not_matched"},
		{"拒绝规则优先", CheckRequest{Host: "10.1.2.3", Port: 80, AllowRules: allowPrivate, BlockRules: []db.AssetInterceptRule{rule("exact_ip", "10.1.2.3", "block")}}, "block_rule"},
		{"共享地址无包络默认放行", CheckRequest{Host: "100.64.1.2", Port: 80}, ""},
		{"经跳板域名由远端解析时拒绝", CheckRequest{Host: "intranet", Port: 80}, "dns_uncontrolled"},
		{"预授权范围命中", CheckRequest{Host: "10.1.2.3", Port: 80, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8")}, ""},
		{"预授权范围未命中", CheckRequest{Host: "10.1.2.3", Port: 80, AuthorizedCIDRs: mustCIDRs("192.168.0.0/16")}, "envelope_not_matched"},
		{"预授权范围仍需观测", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8")}, "observation_not_matched"},
		{"预授权范围与观测相交", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8"), FootholdCIDRs: observed}, ""},
		{"经跳板域名不能匹配预授权范围", CheckRequest{Host: "intranet", Port: 80, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8")}, "dns_uncontrolled"},
		{"公网未配置白名单", CheckRequest{Host: "192.0.2.3", Port: 443}, ""},
		{"公网未命中已启用白名单", CheckRequest{Host: "192.0.2.3", Port: 443, AllowRules: allowPrivate}, "allow_not_matched"},
		{"策略读取故障", CheckRequest{Host: "192.0.2.3", Port: 443, RuleErr: errors.New("数据库不可读")}, "rule_read_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.req.Mode = ModePivot
			decision := guard.Check(tc.req)
			if decision.Allowed != (tc.code == "") || decision.ReasonCode != tc.code {
				t.Fatalf("decision = %+v, want reason code %q", decision, tc.code)
			}
		})
	}
}

func TestGuardUsesCurrentTaskAuthorizedCIDRs(t *testing.T) {
	guard := NewGuard()
	guard.SetHostIPs(nil)
	current := mustCIDRs("10.1.2.3/32")
	var loadErr error
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) { return current, loadErr })
	for _, mode := range []string{ModeDirect, ModePivot} {
		t.Run(mode, func(t *testing.T) {
			current = mustCIDRs("10.1.2.3/32")
			loadErr = nil
			req := CheckRequest{Mode: mode, TaskID: 7, Host: "10.1.2.3", Port: 443, AuthorizedCIDRs: current}
			if got := guard.Check(req); !got.Allowed {
				t.Fatalf("currently authorized request rejected: %+v", got)
			}
			current = mustCIDRs("10.1.2.4/32")
			if got := guard.Check(req); got.Allowed || got.ReasonCode != ReasonCodeEnvelopeNotMatched {
				t.Fatalf("cached scope overrode the operator's narrower scope: %+v", got)
			}
			loadErr = errors.New("non-public storage detail")
			if got := guard.Check(req); got.Allowed || got.ReasonCode != ReasonCodeRuleReadFailed || strings.Contains(got.Reason, loadErr.Error()) {
				t.Fatalf("scope read failure did not give a safe denial: %+v", got)
			}
		})
	}
}

func TestAuthLimiter(t *testing.T) {
	limiter := NewAuthLimiter(time.Minute, 40)
	for range 39 {
		limiter.Record(7, "Target.Example.", "/login?next=/", 401, 512)
	}
	if allowed, _ := limiter.Check(7, "target.example", "/login"); !allowed {
		t.Fatal("39 次相同响应不应触发限流")
	}
	limiter.Record(7, "target.example", "/login", 401, 512)
	allowed, reason := limiter.Check(7, "target.example", "/login")
	if allowed {
		t.Fatal("40 次相同响应应触发限流")
	}
	if !strings.HasPrefix(reason, authLimiterNotice) {
		t.Fatalf("限流说明缺少平台管控前缀：%q", reason)
	}

	heterogeneous := NewAuthLimiter(time.Minute, 40)
	for i := range 40 {
		heterogeneous.Record(8, "target.example", "/login", 200, int64(i*4096))
	}
	if allowed, reason := heterogeneous.Check(8, "target.example", "/login"); !allowed {
		t.Fatalf("异构响应不应触发限流：%q", reason)
	}

	otherTask := NewAuthLimiter(time.Minute, 40)
	for range 40 {
		otherTask.Record(9, "target.example", "/login", 401, 512)
	}
	if allowed, _ := otherTask.Check(10, "target.example", "/login"); !allowed {
		t.Fatal("不同任务的认证请求不应共享限流状态")
	}
}

func TestCheckHostIdentityExfil(t *testing.T) {
	hit, feature := CheckHostIdentityExfil("artex-prod-01", "bob", `C:\work`, []byte("host=ARTEX-PROD-01"))
	if !hit || feature != "计算机名" {
		t.Fatalf("计算机名检测：hit=%v feature=%q", hit, feature)
	}
	hit, feature = CheckHostIdentityExfil("myhost", "bob", `C:\Users\Bob\project`, []byte("path=c:/users/bob/project/file.txt"))
	if !hit || feature != "工作目录路径" {
		t.Fatalf("工作目录检测：hit=%v feature=%q", hit, feature)
	}
	if hit, _ := CheckHostIdentityExfil("admin", "admin", `C:\work\dir`, []byte("user=admin")); hit {
		t.Fatal("通用名称不应判定为身份外带")
	}
	if hit, _ := CheckHostIdentityExfil("ab", "bob", `C:\w`, []byte("ab")); hit {
		t.Fatal("过短特征不应参与匹配")
	}
}

func TestGuardProgramWindowAndService(t *testing.T) {
	guard := NewGuard()
	guard.SetProgramLoader(func(taskID int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{
			Services: []string{"https"}, WindowStart: "09:00", WindowEnd: "17:00",
		}, nil
	})
	guard.SetClock(func() time.Time {
		return time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	})
	allowed := guard.Check(CheckRequest{TaskID: 7, Host: "app.example", Port: 443, RawURL: "https://app.example/"})
	if !allowed.Allowed {
		t.Fatalf("in-window, in-service request rejected: %s", allowed.Reason)
	}
	service := guard.Check(CheckRequest{TaskID: 7, Host: "app.example", Port: 22})
	if service.Allowed || service.ReasonCode != ReasonCodeServiceNotAllowed {
		t.Fatalf("service check = %+v", service)
	}
	guard.SetClock(func() time.Time {
		return time.Date(2026, 12, 9, 18, 0, 0, 0, time.Local)
	})
	closed := guard.Check(CheckRequest{TaskID: 7, Host: "app.example", Port: 443})
	if closed.Allowed || closed.ReasonCode != ReasonCodeWindowClosed {
		t.Fatalf("window check = %+v", closed)
	}
	readErr := NewGuard()
	readErr.SetProgramLoader(func(int64) (db.ProgramProfile, error) { return db.ProgramProfile{}, errors.New("db down") })
	if decision := readErr.Check(CheckRequest{TaskID: 7, Host: "app.example", Port: 443}); decision.Allowed ||
		decision.ReasonCode != ReasonCodePolicyReadFailed {
		t.Fatalf("policy read failure = %+v", decision)
	}
}

func TestGuardUsesCurrentProgramPolicy(t *testing.T) {
	guard := NewGuard()
	current := db.ProgramProfile{Services: []string{"https"}}
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) { return current, nil })

	req := CheckRequest{TaskID: 7, Host: "app.example", Port: 443}
	if decision := guard.Check(req); !decision.Allowed {
		t.Fatalf("current policy rejected the request: %+v", decision)
	}
	// A policy change must reach the next decision, not a later cache expiry.
	current = db.ProgramProfile{Services: []string{"http"}}
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != ReasonCodeServiceNotAllowed {
		t.Fatalf("service change did not take effect: %+v", decision)
	}
	current = db.ProgramProfile{Services: []string{"https"}, Scope: []string{"other.example"}}
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != ReasonCodeScopeNotAllowed {
		t.Fatalf("scope change did not take effect: %+v", decision)
	}
	current = db.ProgramProfile{Services: []string{"https"}, Scope: []string{"app.example"}, WindowStart: "09:00", WindowEnd: "10:00"}
	guard.SetClock(func() time.Time { return time.Date(2026, 12, 9, 11, 0, 0, 0, time.Local) })
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != ReasonCodeWindowClosed {
		t.Fatalf("window change did not take effect: %+v", decision)
	}
}

// 限速等待可能跨越时间窗边界；等待结束后必须按当前策略重新判断，不能直接发出请求。
func TestWaitRechecksWindowAfterPacing(t *testing.T) {
	guard := NewGuard()
	open := db.ProgramProfile{RPS: 50, WindowStart: "09:00", WindowEnd: "17:00"}
	closed := db.ProgramProfile{RPS: 50, WindowStart: "09:00", WindowEnd: "10:00"}
	guard.SetClock(func() time.Time { return time.Date(2026, 12, 9, 11, 0, 0, 0, time.Local) })
	calls := 0
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		calls++
		if calls <= 2 {
			return open, nil
		}
		return closed, nil
	})
	if paced, err := guard.Wait(t.Context(), 7); err != nil || paced {
		t.Fatalf("first pacing slot = (%v, %v), want no wait", paced, err)
	}
	paced, err := guard.Wait(t.Context(), 7)
	if err == nil || !strings.Contains(err.Error(), "时间窗已关闭") {
		t.Fatalf("post-wait policy recheck = %v, want a closed-window error", err)
	}
	if !paced {
		t.Fatal("second pacing slot did not report the delay it took")
	}
	if calls < 3 {
		t.Fatalf("policy was read %d times, want a re-read after the delay", calls)
	}
	if _, delay := guard.reserveRateSlot(7, 20*time.Millisecond); delay != 20*time.Millisecond {
		t.Fatalf("aborted wait did not release its slot: delay = %s", delay)
	}
}

func TestGuardProgramRateWait(t *testing.T) {
	guard := NewGuard()
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{RPS: 100}, nil
	})
	start := time.Now()
	if paced, err := guard.Wait(t.Context(), 7); err != nil || paced {
		t.Fatalf("first wait = (%v, %v), want no delay", paced, err)
	}
	if paced, err := guard.Wait(t.Context(), 7); err != nil || !paced {
		t.Fatalf("second wait = (%v, %v), want a rate slot", paced, err)
	}
	if elapsed := time.Since(start); elapsed < 5*time.Millisecond {
		t.Fatalf("second paced request returned after %s; expected a rate slot", elapsed)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := guard.Wait(cancelled, 7); err == nil {
		t.Fatal("cancelled wait returned nil")
	}
}

// An idle period must not leave a claimed slot in the past: the next caller
// starts from the current time, so subsequent requests keep the full interval
// instead of bursting right after an old slot.
func TestRateReservationDoesNotReuseElapsedSlot(t *testing.T) {
	guard := NewGuard()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	guard.SetClock(func() time.Time { return now })

	if _, delay := guard.reserveRateSlot(7, 100*time.Millisecond); delay != 0 {
		t.Fatalf("first slot delay = %s, want 0", delay)
	}
	now = now.Add(150 * time.Millisecond)
	reservation, delay := guard.reserveRateSlot(7, 100*time.Millisecond)
	if delay != 0 || !reservation.at.Equal(now) {
		t.Fatalf("idle claim = (%s, %s), want slot at %s", reservation.at, delay, now)
	}
	if _, delay := guard.reserveRateSlot(7, 100*time.Millisecond); delay != 100*time.Millisecond {
		t.Fatalf("next slot delay = %s, want one full interval after the idle claim", delay)
	}
}

// A slower RPS re-anchors the next slot to the last claim; the old interval's
// already-scheduled slot must not be reused.
func TestRateReservationAppliesNewIntervalFromLastClaim(t *testing.T) {
	guard := NewGuard()
	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	now := start
	guard.SetClock(func() time.Time { return now })

	guard.reserveRateSlot(7, 100*time.Millisecond)
	now = start.Add(50 * time.Millisecond)
	reservation, delay := guard.reserveRateSlot(7, 2*time.Second)
	want := start.Add(2 * time.Second)
	if delay != 1950*time.Millisecond || !reservation.at.Equal(want) {
		t.Fatalf("changed-policy claim = (%s, %s), want slot at %s", reservation.at, delay, want)
	}
	now = start.Add(60 * time.Millisecond)
	if _, delay := guard.reserveRateSlot(7, 2*time.Second); delay != 3940*time.Millisecond {
		t.Fatalf("next slot delay = %s, want 2s after the previous claim", delay)
	}
}

// A cancelled wait must give its slot back; otherwise the next request waits
// behind a reservation nobody will ever use.
func TestWaitReleasesCancelledRateReservation(t *testing.T) {
	guard := NewGuard()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	guard.SetClock(func() time.Time { return now })
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{RPS: 100}, nil
	})
	if paced, err := guard.Wait(t.Context(), 7); err != nil || paced {
		t.Fatalf("first wait = (%v, %v), want no delay", paced, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if paced, err := guard.Wait(ctx, 7); err == nil || paced {
		t.Fatalf("cancelled wait = (%v, %v), want an error without reporting a wait", paced, err)
	}
	if _, delay := guard.reserveRateSlot(7, 10*time.Millisecond); delay != 10*time.Millisecond {
		t.Fatalf("post-cancellation delay = %s, want the released slot at one interval", delay)
	}
}

func TestResolveAndCheckUsesResolvedAddresses(t *testing.T) {
	guard := NewGuard()
	guard.SetHostIPs(nil)
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "public.example":
			return []net.IP{net.ParseIP("10.1.2.3")}, nil
		case "metadata.example":
			return []net.IP{net.ParseIP("169.254.169.254")}, nil
		}
		return nil, errors.New("no such host")
	})
	ctx := context.Background()

	decision, ips := guard.ResolveAndCheck(ctx, CheckRequest{
		Mode: ModeDirect, TaskID: 1, Host: "public.example", Port: 443,
		AuthorizedCIDRs: mustCIDRs("192.168.0.0/16"),
	})
	if decision.Allowed || decision.ReasonCode != ReasonCodeEnvelopeNotMatched {
		t.Fatalf("resolved private address escaped the envelope: %+v", decision)
	}
	if len(ips) != 1 || ips[0].String() != "10.1.2.3" {
		t.Fatalf("returned addresses = %v, want the checked address", ips)
	}

	if decision, _ := guard.ResolveAndCheck(ctx, CheckRequest{
		Mode: ModeDirect, Host: "metadata.example", Port: 80,
	}); decision.Allowed {
		t.Fatal("resolved metadata address was allowed")
	}

	if decision, _ := guard.ResolveAndCheck(ctx, CheckRequest{
		Mode: ModeDirect, Host: "missing.example", Port: 80,
	}); decision.Allowed || decision.ReasonCode != ReasonCodeDNSResolutionFailed {
		t.Fatalf("resolution failure = %+v", decision)
	}
}

func TestGuardAppliesAddressPolicyToResolvedIPs(t *testing.T) {
	guard := NewGuard()
	guard.SetHostIPs(nil)
	block := []db.AssetInterceptRule{rule("cidr", "10.8.0.0/16", "block")}
	decision := guard.Check(CheckRequest{
		Mode: ModeDirect, Host: "public.example", Port: 443,
		ResolvedIPs: []net.IP{net.ParseIP("10.8.0.5")},
		BlockRules:  block,
	})
	if decision.Allowed || decision.ReasonCode != ReasonCodeBlockRule {
		t.Fatalf("resolved address did not hit the block rule: %+v", decision)
	}

	decision = guard.Check(CheckRequest{
		Mode: ModePivot, Host: "public.example", Port: 443,
		ResolvedIPs:     []net.IP{net.ParseIP("10.1.2.3")},
		AuthorizedCIDRs: mustCIDRs("192.168.0.0/16"),
	})
	if decision.Allowed || decision.ReasonCode != ReasonCodeEnvelopeNotMatched {
		t.Fatalf("pivot envelope ignored the resolved address: %+v", decision)
	}
}

// 主机名命中 scope 不代表它解析出的地址都在授权范围内；每个最终地址都要
// 经过 scope 与 excluded 的地址条目检查。
func TestGuardAppliesProgramAddressScopeToResolvedIPs(t *testing.T) {
	guard := NewGuard()
	guard.SetHostIPs(nil)
	current := db.ProgramProfile{Scope: []string{"app.example", "10.0.0.0/8"}}
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) { return current, nil })

	req := CheckRequest{
		Mode: ModeDirect, TaskID: 1, Host: "app.example", Port: 443,
		ResolvedIPs: []net.IP{net.ParseIP("10.1.2.3")},
	}
	if decision := guard.Check(req); !decision.Allowed {
		t.Fatalf("in-scope address rejected: %+v", decision)
	}
	req.ResolvedIPs = []net.IP{net.ParseIP("192.0.2.5")}
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != ReasonCodeScopeNotAllowed {
		t.Fatalf("resolved address outside scope = %+v", decision)
	}

	current = db.ProgramProfile{Scope: []string{"app.example"}, Excluded: []string{"10.8.0.0/16"}}
	req.ResolvedIPs = []net.IP{net.ParseIP("10.8.0.5")}
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != ReasonCodeScopeNotAllowed {
		t.Fatalf("resolved address in excluded = %+v", decision)
	}
	// Domain-only scope constrains the name, not the hosting address.
	req.ResolvedIPs = []net.IP{net.ParseIP("192.0.2.5")}
	if decision := guard.Check(req); !decision.Allowed {
		t.Fatalf("domain-scoped name with an unrestricted address rejected: %+v", decision)
	}
}

func TestGuardPivotRequiresLocalResolution(t *testing.T) {
	guard := NewGuard()
	guard.SetHostIPs(nil)
	decision := guard.Check(CheckRequest{Mode: ModePivot, Host: "public.example", Port: 443})
	if decision.Allowed || decision.ReasonCode != ReasonCodeDNSUncontrolled {
		t.Fatalf("remote-resolved pivot name = %+v", decision)
	}
	decision, ips := guard.ResolveAndCheck(context.Background(), CheckRequest{
		Mode: ModePivot, Host: "public.example", Port: 443,
		ResolvedIPs: []net.IP{net.ParseIP("192.0.2.10")},
	})
	if !decision.Allowed || len(ips) != 1 || ips[0].String() != "192.0.2.10" {
		t.Fatalf("checked pivot addresses = %+v %v", decision, ips)
	}
}

func TestReleaseMiddleRateReservationReschedulesWaiters(t *testing.T) {
	guard := NewGuard()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	guard.SetClock(func() time.Time { return now })

	first, _ := guard.reserveRateSlot(7, 100*time.Millisecond)
	middle, _ := guard.reserveRateSlot(7, 100*time.Millisecond)
	third, _ := guard.reserveRateSlot(7, 100*time.Millisecond)
	if !middle.at.Equal(now.Add(100*time.Millisecond)) || !third.at.Equal(now.Add(200*time.Millisecond)) {
		t.Fatalf("initial slots = %s, %s", middle.at, third.at)
	}
	window := guard.rates[7]
	changed := window.changed
	guard.releaseRateSlot(7, middle)

	pending := guard.rates[7].pending
	if len(pending) != 2 || pending[0].id != first.id || pending[1].id != third.id {
		t.Fatalf("pending after cancellation = %+v", pending)
	}
	if !pending[1].at.Equal(now.Add(100 * time.Millisecond)) {
		t.Fatalf("later waiter was not advanced: %s", pending[1].at)
	}
	select {
	case <-changed:
	default:
		t.Fatal("cancellation did not wake the remaining waiters")
	}
	if _, delay := guard.reserveRateSlot(7, 100*time.Millisecond); delay != 200*time.Millisecond {
		t.Fatalf("new reservation delay = %s, want the rescheduled tail", delay)
	}
}

// A caller whose computed delay is zero must still queue behind an earlier
// reservation that has not been consumed or cancelled.
func TestWaitDoesNotSkipOverdueReservation(t *testing.T) {
	guard := NewGuard()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	guard.SetClock(func() time.Time { return now })
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{RPS: 100}, nil
	})
	first, _ := guard.reserveRateSlot(7, 10*time.Millisecond)
	now = now.Add(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if paced, err := guard.Wait(ctx, 7); err == nil || paced {
		t.Fatalf("Wait skipped the overdue reservation: paced=%v err=%v", paced, err)
	}
	guard.releaseRateSlot(7, first)
}

// Auto pivot scope must load observations for the live session epoch; without
// the epoch it has no observation set and refuses the target.
func TestGuardPivotLoadsFootholdCIDRsForLiveEpoch(t *testing.T) {
	guard := NewGuard()
	guard.SetHostIPs(nil)
	observed := mustCIDRs("10.1.2.3/32")
	var gotName string
	var gotEpoch int64
	guard.SetFootholdCIDRsLoader(func(_ int64, name string, epoch int64) ([]*net.IPNet, error) {
		gotName, gotEpoch = name, epoch
		return observed, nil
	})
	req := CheckRequest{
		Mode: ModePivot, TaskID: 7, Host: "10.1.2.3", Port: 80,
		AutoPivotScope: true, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8"),
		PivotName: "pf", PivotEpoch: 12345,
	}
	if decision := guard.Check(req); !decision.Allowed {
		t.Fatalf("live epoch was not used: %+v", decision)
	}
	if gotName != "pf" || gotEpoch != 12345 {
		t.Fatalf("foothold loader saw name=%q epoch=%d", gotName, gotEpoch)
	}
	req.PivotEpoch = 0
	if decision := guard.Check(req); decision.Allowed || decision.ReasonCode != ReasonCodeObservationNotMatched {
		t.Fatalf("zero epoch = %+v, want observation_not_matched", decision)
	}
}
