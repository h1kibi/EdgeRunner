package agent

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

// nonLoopbackListener binds a plain HTTP server to an address the egress guard
// can authorize (the guard always refuses loopback targets). Skips on a host
// with no bindable non-loopback IPv4 address.
func nonLoopbackListener(t *testing.T) (net.IP, net.Listener) {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("读取本机地址失败：%v", err)
	}
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		ln, listenErr := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
		if listenErr == nil {
			return ip, ln
		}
	}
	t.Skip("没有可绑定的非回环 IPv4 地址")
	return nil, nil
}

func reconToolSet(ip net.IP) *ToolSet {
	guard := egress.NewGuard()
	guard.SetHostIPs(nil)
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "web.test" {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		return []net.IP{ip}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetEgressGuard(guard)
	return ts
}

// web_recon issues ten requests over one pooled connection. Every one of them
// must claim a pacing slot; pacing only at entry (or only at dial) would let nine
// run back to back.
func TestWebReconPacesEveryRequest(t *testing.T) {
	ip, ln := nonLoopbackListener(t)
	var hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ts := reconToolSet(ip)
	ts.egress.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{RPS: 10}, nil
	})

	started := time.Now()
	res := callAgentTool(t, ts.webRecon(), map[string]any{
		"base_url": "http://web.test:" + strconv.Itoa(port),
	})
	elapsed := time.Since(started)

	if res.IsError {
		t.Fatalf("web_recon 失败：%s", res.Flatten())
	}
	if want := int64(len(webReconDefaultPaths)); hits.Load() != want {
		t.Fatalf("目标收到 %d 次请求，期望 %d 次", hits.Load(), want)
	}
	// Ten requests at 10 RPS: the last slot is roughly 900ms after the first.
	if elapsed < 700*time.Millisecond {
		t.Fatalf("%d 次请求仅耗时 %s，请求未逐个限速", hits.Load(), elapsed)
	}
}

// The destination policy is read per request. A scope narrowed between two
// requests must stop the next one before it reaches the target.
func TestWebReconRechecksPolicyPerRequest(t *testing.T) {
	ip, ln := nonLoopbackListener(t)
	var hits atomic.Int64
	var narrow atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) >= 2 {
			narrow.Store(true)
		}
		http.NotFound(w, r)
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ts := reconToolSet(ip)
	ts.egress.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		if narrow.Load() {
			return db.ProgramProfile{Scope: []string{"other.test"}}, nil
		}
		return db.ProgramProfile{Scope: []string{"web.test"}}, nil
	})

	res := callAgentTool(t, ts.webRecon(), map[string]any{
		"base_url": "http://web.test:" + strconv.Itoa(port),
	})
	if !res.IsError {
		t.Fatalf("策略收紧后 web_recon 仍然成功：%s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "出站检查拒绝") {
		t.Fatalf("拒绝原因不是策略拒绝：%s", res.Flatten())
	}
	if hits.Load() > 2 {
		t.Fatalf("策略收紧后目标仍收到 %d 次请求", hits.Load())
	}
}

// A URL-only allow list must keep working at the dial-time check. dialTarget used
// to run without the request URL, so exact_url/fuzzy_url rules could not match
// and every request was dropped even though the request-level check admitted it.
func TestWebReconDialKeepsURLAllowRule(t *testing.T) {
	ip, ln := nonLoopbackListener(t)
	var hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return nil, []db.AssetInterceptRule{{
			Kind: "fuzzy_url", Pattern: "web.test:" + strconv.Itoa(port), Enabled: true,
		}}, nil
	})
	guard.SetHostIPs(nil)
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "web.test" {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		return []net.IP{ip}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.webRecon(), map[string]any{
		"base_url": "http://web.test:" + strconv.Itoa(port),
	})
	if res.IsError {
		t.Fatalf("URL 白名单下的 web_recon 失败：%s", res.Flatten())
	}
	if want := int64(len(webReconDefaultPaths)); hits.Load() != want {
		t.Fatalf("目标收到 %d 次请求，期望 %d 次（拨号检查丢失 URL 时会被全部拒绝）", hits.Load(), want)
	}
}

// twoNonLoopbackListeners binds two addresses on the same port, so one hostname
// can resolve to either address without changing the URL. Skips when the host has
// fewer than two bindable non-loopback IPv4 addresses.
func twoNonLoopbackListeners(t *testing.T) (net.Listener, net.Listener, net.IP, net.IP) {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("读取本机地址失败：%v", err)
	}
	var ips []net.IP
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		ips = append(ips, ip)
	}
	for i := range len(ips) {
		for j := i + 1; j < len(ips); j++ {
			first, err := net.Listen("tcp", net.JoinHostPort(ips[i].String(), "0"))
			if err != nil {
				continue
			}
			port := first.Addr().(*net.TCPAddr).Port
			second, err := net.Listen("tcp", net.JoinHostPort(ips[j].String(), strconv.Itoa(port)))
			if err != nil {
				first.Close()
				continue
			}
			return first, second, ips[i], ips[j]
		}
	}
	t.Skip("没有两个可绑定到同一端口的非回环 IPv4 地址")
	return nil, nil, nil, nil
}

// A request must go to the address authorized at the moment it is sent. The
// resolver changes from A to B and the rules start blocking A between requests;
// reusing the first connection would deliver the next request to the now-blocked
// A while the per-request check had approved B.
func TestWebReconDoesNotReuseConnectionAcrossDNSAndPolicyChange(t *testing.T) {
	lnA, lnB, ipA, ipB := twoNonLoopbackListeners(t)
	var hitsA, hitsB atomic.Int64
	var switched atomic.Bool

	srvA := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA.Add(1)
		switched.Store(true)
		http.NotFound(w, r)
	}))
	srvA.Listener = lnA
	srvA.Start()
	defer srvA.Close()
	srvB := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB.Add(1)
		http.NotFound(w, r)
	}))
	srvB.Listener = lnB
	srvB.Start()
	defer srvB.Close()
	port := lnA.Addr().(*net.TCPAddr).Port

	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		if switched.Load() {
			return []db.AssetInterceptRule{{
				Kind: "exact_ip", Pattern: ipA.String(), Enabled: true,
			}}, nil, nil
		}
		return nil, nil, nil
	})
	guard.SetHostIPs(nil)
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "web.test" {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		if switched.Load() {
			return []net.IP{ipB}, nil
		}
		return []net.IP{ipA}, nil
	})
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{Scope: []string{"web.test"}}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.webRecon(), map[string]any{
		"base_url": "http://web.test:" + strconv.Itoa(port),
	})
	if res.IsError {
		t.Fatalf("web_recon 失败：%s", res.Flatten())
	}
	if hitsA.Load() != 1 {
		t.Fatalf("地址 A（策略收紧后禁止）收到 %d 次请求，期望仅首请求 1 次", hitsA.Load())
	}
	if hitsB.Load() == 0 {
		t.Fatal("DNS 变化后的地址 B 没有收到请求")
	}
}

// A refused base request must be reported, and no request may reach the target.
func TestWebReconRefusedBaseNeverConnects(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "should-not-arrive")
	}))
	defer srv.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)

	guard := egress.NewGuard()
	guard.SetHostIPs(nil)
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetEgressGuard(guard)

	res := callAgentTool(t, ts.webRecon(), map[string]any{
		"base_url": "http://denied.test:" + strconv.Itoa(port),
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "被出站检查拒绝") {
		t.Fatalf("回环目标未被拒绝：isErr=%v %s", res.IsError, res.Flatten())
	}
	if hits.Load() != 0 {
		t.Fatalf("被拒绝的目标收到 %d 次请求，期望 0 次", hits.Load())
	}
}
