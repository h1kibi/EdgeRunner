package egress

import (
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
		{"直连私网无预授权拒绝", CheckRequest{Mode: ModeDirect, TaskID: 1, Host: "10.8.0.5", Port: 22}, false},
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
		{"回环缺少授权", CheckRequest{Host: "127.0.0.1", Port: 8000}, "allow_not_configured"},
		{"回环控制端口保持阻断", CheckRequest{Host: "127.0.0.1", Port: 5432, AllowRules: allowLoopback}, "host_control_port"},
		{"回环存在显式授权", CheckRequest{Host: "127.0.0.1", Port: 8000, AllowRules: allowLoopback}, ""},
		{"宿主网卡控制端口保持阻断", CheckRequest{Host: "192.168.1.10", Port: 8787}, "host_control_port"},
		{"云元数据开关不能单独授权", CheckRequest{Host: "169.254.169.254", Port: 80, PivotCloudMetadata: true}, "allow_not_configured"},
		{"授权不能覆盖云元数据开关", CheckRequest{Host: "169.254.169.254", Port: 80, AllowRules: allowMetadata}, "cloud_metadata_disabled"},
		{"可达观测不能单独授权", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, FootholdCIDRs: observed}, "envelope_not_configured"},
		{"有界请求不能单独授权", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AllowBoundedProbe: true}, "envelope_not_configured"},
		{"观测不覆盖更窄白名单", CheckRequest{Host: "10.1.2.4", Port: 80, AutoPivotScope: true, FootholdCIDRs: mustCIDRs("10.1.2.0/24"), AllowRules: allowPrivate}, "allow_not_matched"},
		{"自动范围缺少观测", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AllowRules: allowPrivate}, "observation_not_matched"},
		{"自动范围与白名单相交", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, FootholdCIDRs: observed, AllowRules: allowPrivate}, ""},
		{"固定白名单不依赖观测", CheckRequest{Host: "10.1.2.3", Port: 80, AllowRules: allowPrivate}, ""},
		{"白名单不能越过空包络", CheckRequest{Host: "10.1.2.3", Port: 80, TaskID: 1, AllowRules: allowPrivate}, "envelope_not_configured"},
		{"白名单不能越过窄包络", CheckRequest{Host: "10.1.2.3", Port: 80, TaskID: 1, AuthorizedCIDRs: mustCIDRs("192.168.0.0/16"), AllowRules: allowPrivate}, "envelope_not_matched"},
		{"拒绝规则优先", CheckRequest{Host: "10.1.2.3", Port: 80, AllowRules: allowPrivate, BlockRules: []db.AssetInterceptRule{rule("exact_ip", "10.1.2.3", "block")}}, "block_rule"},
		{"共享地址缺少授权", CheckRequest{Host: "100.64.1.2", Port: 80}, "envelope_not_configured"},
		{"内网短域名缺少授权", CheckRequest{Host: "intranet", Port: 80}, "envelope_not_configured"},
		{"预授权范围命中", CheckRequest{Host: "10.1.2.3", Port: 80, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8")}, ""},
		{"预授权范围未命中", CheckRequest{Host: "10.1.2.3", Port: 80, AuthorizedCIDRs: mustCIDRs("192.168.0.0/16")}, "envelope_not_matched"},
		{"预授权范围仍需观测", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8")}, "observation_not_matched"},
		{"预授权范围与观测相交", CheckRequest{Host: "10.1.2.3", Port: 80, AutoPivotScope: true, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8"), FootholdCIDRs: observed}, ""},
		{"主机名不能匹配预授权范围", CheckRequest{Host: "intranet", Port: 80, AuthorizedCIDRs: mustCIDRs("10.0.0.0/8")}, "envelope_not_matched"},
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
