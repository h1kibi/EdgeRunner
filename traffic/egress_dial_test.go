package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// pinnedNameClient builds a proxy client whose TLS trust is disabled: the proxy
// presents its own certificate for the requested name.
func pinnedNameClient(t *testing.T, proxyAddr string) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatalf("解析代理地址：%v", err)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2:   false,
			MaxIdleConnsPerHost: 4,
		},
	}
}

func serverHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("测试服务器端口无效：%v", err)
	}
	return u.Hostname(), port
}

// A plaintext request over the proxy resolves the target name at the dial, and
// the connection must go to the address the dial decision returned. The name
// does not exist in DNS, so success proves the pinned IP was used.
func TestEgressDialPinsPlainHTTPRequest(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "pinned-body")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)
	targetAddr := "pinned.egress.test:" + strconv.Itoa(targetPort)

	tr, addr := startRecordingTraffic(t)
	var calls atomic.Int64
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		calls.Add(1)
		if host != "pinned.egress.test" || port != targetPort {
			return nil, false, "拨号目标不符：" + host
		}
		if rawURL != "http://"+targetAddr+"/hello" {
			return nil, false, "请求 URL 未传到拨号检查：" + rawURL
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	client := pinnedNameClient(t, addr)
	resp, err := client.Get("http://" + targetAddr + "/hello")
	if err != nil {
		t.Fatalf("经代理请求失败：%v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "pinned-body" {
		t.Fatalf("响应 = %d %q，期望 200 pinned-body", resp.StatusCode, body)
	}
	if calls.Load() != 1 {
		t.Fatalf("拨号检查调用 %d 次，期望 1 次", calls.Load())
	}
	if hits.Load() != 1 {
		t.Fatalf("目标收到 %d 次请求，期望 1 次", hits.Load())
	}
}

// HTTPS goes through a CONNECT tunnel whose upstream dial is a different code
// path from the plaintext client; it must be pinned and checked the same way.
func TestEgressDialPinsConnectTunnel(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "tunnel-body")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)
	targetAddr := "secure.egress.test:" + strconv.Itoa(targetPort)

	tr, addr := startRecordingTraffic(t)
	var calls atomic.Int64
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		calls.Add(1)
		if host != "secure.egress.test" || port != targetPort {
			return nil, false, "隧道目标不符：" + host
		}
		if rawURL != "" {
			return nil, false, "CONNECT 不应携带请求 URL：" + rawURL
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	client := pinnedNameClient(t, addr)
	resp, err := client.Get("https://" + targetAddr + "/secure")
	if err != nil {
		t.Fatalf("经代理的 HTTPS 请求失败：%v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "tunnel-body" {
		t.Fatalf("响应 = %d %q，期望 200 tunnel-body", resp.StatusCode, body)
	}
	if calls.Load() != 1 || hits.Load() != 1 {
		t.Fatalf("拨号检查 %d 次、目标命中 %d 次，期望各 1 次", calls.Load(), hits.Load())
	}
}

// A refused dial must leave the target at zero connections, for both transports.
func TestEgressDialRefusalNeverConnects(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "should-not-arrive")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)
	targetAddr := "blocked.egress.test:" + strconv.Itoa(targetPort)

	tr, addr := startRecordingTraffic(t)
	tr.SetEgressDial(func(context.Context, int64, string, int, string) (net.IP, bool, string) {
		return nil, false, "测试拒绝该地址"
	})

	client := pinnedNameClient(t, addr)
	resp, err := client.Get("http://" + targetAddr + "/x")
	if err != nil {
		t.Fatalf("明文拦截应返回代理合成的失败响应，实际请求错误：%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("明文拦截状态 = %d，期望 502", resp.StatusCode)
	}

	if _, err := client.Get("https://" + targetAddr + "/x"); err == nil {
		t.Fatal("HTTPS 隧道拨号被拒绝后请求仍然成功")
	}
	if hits.Load() != 0 {
		t.Fatalf("被拒绝的目标收到 %d 次请求，期望 0 次", hits.Load())
	}
}

// startTunnelProxy is a minimal HTTP CONNECT proxy that records each target it
// is asked to reach and forwards the tunnel to it.
func startTunnelProxy(t *testing.T) (string, <-chan string) {
	return startTunnelProxyOn(t, "127.0.0.1")
}

func startTunnelProxyOn(t *testing.T, host string) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Skipf("无法绑定上游代理 %s：%v", host, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	targets := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					targets <- req.Method + " " + req.URL.String()
					return
				}
				targets <- req.Host
				target, err := net.Dial("tcp", req.Host)
				if err != nil {
					return
				}
				defer target.Close()
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				go func() { _, _ = io.Copy(target, br) }()
				_, _ = io.Copy(c, target)
			}(conn)
		}
	}()
	return ln.Addr().String(), targets
}

func waitTunnelTarget(t *testing.T, targets <-chan string) string {
	t.Helper()
	select {
	case target := <-targets:
		return target
	case <-time.After(5 * time.Second):
		t.Fatal("上游代理没有收到目标连接")
		return ""
	}
}

// The global upstream proxy resolves the name it receives. The recording proxy
// must resolve and authorize the target locally and hand the proxy a literal
// address, so the actual connection cannot be chosen by the proxy's DNS.
func TestUpstreamProxyReceivesPinnedTargetAddress(t *testing.T) {
	var hits atomic.Int64
	var hosted atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		hosted.Store(r.Host)
		_, _ = io.WriteString(w, "via-pinned")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)
	target := "http://pinned.upstream.test:" + strconv.Itoa(targetPort) + "/hello"

	upstream, connects := startTunnelProxy(t)
	tr, addr := startRecordingTraffic(t)
	if err := tr.SetUpstreamProxy("http://" + upstream); err != nil {
		t.Fatalf("设置上游代理：%v", err)
	}
	var dialChecks atomic.Int64
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		dialChecks.Add(1)
		if host != "pinned.upstream.test" || port != targetPort {
			return nil, false, fmt.Sprintf("目标不符：%s:%d", host, port)
		}
		if rawURL != target {
			return nil, false, "拨号检查未收到请求 URL：" + rawURL
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	client := pinnedNameClient(t, addr)
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("经上游代理请求失败：%v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "via-pinned" {
		t.Fatalf("响应 = %d %q", resp.StatusCode, body)
	}
	if dialChecks.Load() != 1 {
		t.Fatalf("目标拨号检查 %d 次，期望 1 次", dialChecks.Load())
	}
	if got := waitTunnelTarget(t, connects); got != net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort)) {
		t.Fatalf("上游代理收到目标 %q，期望固定后的 IP:port", got)
	}
	if got, _ := hosted.Load().(string); got != "pinned.upstream.test:"+strconv.Itoa(targetPort) {
		t.Fatalf("目标收到 Host %q，期望原主机名（TLS/虚拟主机语义不能丢）", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("目标收到 %d 次请求，期望 1 次", hits.Load())
	}
}

// Without a per-dial check the host cannot verify what the upstream proxy will
// resolve, so a hostname target is refused instead of being sent uncontrolled.
func TestUpstreamProxyRefusesHostnameWithoutVerification(t *testing.T) {
	upstream, connects := startTunnelProxy(t)
	tr, addr := startRecordingTraffic(t)
	if err := tr.SetUpstreamProxy("http://" + upstream); err != nil {
		t.Fatalf("设置上游代理：%v", err)
	}

	client := pinnedNameClient(t, addr)
	resp, err := client.Get("http://unverified.egress.test:8080/x")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("未配置拨号核验时状态 = %d，期望 502", resp.StatusCode)
	}
	select {
	case target := <-connects:
		t.Fatalf("上游代理仍收到未核验目标 %q", target)
	case <-time.After(300 * time.Millisecond):
	}
}

// Two requests inside one client TLS tunnel reuse the same upstream connection.
// The address that connection still reaches must be checked again, so a policy
// change between requests stops the second one even though the name still passes
// the request gate.
func TestEgressPinRechecksReusedTunnel(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "one")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)

	tr, addr := startRecordingTraffic(t)
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		if host != "reused.egress.test" || port != targetPort {
			return nil, false, fmt.Sprintf("目标不符：%s:%d", host, port)
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})
	var deny atomic.Bool
	var calls atomic.Int64
	tr.SetEgressPin(func(_ context.Context, taskID int64, host string, port int, rawURL string, ip net.IP) (bool, string) {
		calls.Add(1)
		if !ip.Equal(net.IPv4(127, 0, 0, 1)) {
			return false, "复用连接地址不符：" + ip.String()
		}
		if deny.Load() {
			return false, "复用连接地址已被策略禁止"
		}
		return true, ""
	})

	client := pinnedNameClient(t, addr)
	target := "https://reused.egress.test:" + strconv.Itoa(targetPort)
	resp, err := client.Get(target + "/one")
	if err != nil {
		t.Fatalf("首个请求失败：%v", err)
	}
	firstBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(firstBody) != "one" {
		t.Fatalf("首个响应 = %d %q", resp.StatusCode, firstBody)
	}

	deny.Store(true)
	resp, err = client.Get(target + "/two")
	if err != nil {
		t.Fatalf("复用连接被拒绝时请求错误：%v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "复用连接地址已被策略禁止") {
		t.Fatalf("第二个响应 = %d %q，期望策略拒绝", resp.StatusCode, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("目标收到 %d 次请求，期望旧连接上的第二个请求被拦截", hits.Load())
	}
	if calls.Load() < 2 {
		t.Fatalf("复用连接地址检查 %d 次，期望至少 2 次", calls.Load())
	}
}

// Through an upstream proxy the socket's RemoteAddr is the proxy, not the
// target. The pin check must see the pinned target address so reuse is judged
// against the destination the tunnel actually reaches.
func TestEgressPinSeesPinnedAddressThroughUpstream(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-tunnel")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)

	upstream, _ := startTunnelProxyOn(t, "127.0.0.2")
	tr, addr := startRecordingTraffic(t)
	if err := tr.SetUpstreamProxy("http://" + upstream); err != nil {
		t.Fatalf("设置上游代理：%v", err)
	}
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		if host != "reuse.upstream.test" || port != targetPort {
			return nil, false, fmt.Sprintf("目标不符：%s:%d", host, port)
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})
	var deny atomic.Bool
	var seen atomic.Value
	tr.SetEgressPin(func(_ context.Context, taskID int64, host string, port int, rawURL string, ip net.IP) (bool, string) {
		seen.Store(ip.String())
		if deny.Load() {
			return false, "上游隧道目标已被策略禁止"
		}
		return true, ""
	})

	client := pinnedNameClient(t, addr)
	target := "https://reuse.upstream.test:" + strconv.Itoa(targetPort)
	resp, err := client.Get(target + "/one")
	if err != nil {
		t.Fatalf("经上游代理的首个请求失败：%v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首个响应 = %d", resp.StatusCode)
	}
	deny.Store(true)
	resp, err = client.Get(target + "/two")
	if err != nil {
		t.Fatalf("上游隧道复用被拒绝时请求错误：%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("第二个响应 = %d，期望策略拒绝", resp.StatusCode)
	}
	if got, _ := seen.Load().(string); got != "127.0.0.1" {
		t.Fatalf("复用地检查收到地址 %q，期望固定后的目标地址而非上游代理", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("目标收到 %d 次请求，期望 1 次", hits.Load())
	}
}

// requestWithHost sends one request through the proxy whose Host header names a
// different authority than the URL, which is what makes CONNECT and request
// target diverge inside one TLS tunnel.
func requestWithHost(t *testing.T, client *http.Client, rawURL, host string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("构造请求：%v", err)
	}
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("经代理请求 %s host=%s：%v", rawURL, host, err)
	}
	return resp
}

// One CONNECT tunnel is reused for every inner request, and the library never
// redials for a changed inner Host on a TLS connection. The platform must not
// forward such a request to the CONNECT target's address under the different
// name the request gate just approved.
func TestEgressRejectsInnerHostDifferentFromConnectTarget(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tunnel-body")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)

	tr, addr := startRecordingTraffic(t)
	tr.SetEgressGate(func(_ int64, host string, _ *http.Request) (bool, string) {
		return true, ""
	})
	tr.SetEgressDial(func(_ context.Context, _ int64, host string, port int, _ string) (net.IP, bool, string) {
		if host != "same.egress.test" || port != targetPort {
			return nil, false, fmt.Sprintf("拨号目标不符：%s:%d", host, port)
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})
	var pinCalls atomic.Int64
	tr.SetEgressPin(func(_ context.Context, _ int64, host string, port int, _ string, ip net.IP) (bool, string) {
		pinCalls.Add(1)
		if host != "same.egress.test" || port != targetPort || !ip.Equal(net.IPv4(127, 0, 0, 1)) {
			return false, fmt.Sprintf("复用目标不符：%s:%d %v", host, port, ip)
		}
		return true, ""
	})

	client := pinnedNameClient(t, addr)
	target := "https://same.egress.test:" + strconv.Itoa(targetPort)
	resp, err := client.Get(target + "/one")
	if err != nil {
		t.Fatalf("首个请求失败：%v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首个响应 = %d，期望 200", resp.StatusCode)
	}

	resp = requestWithHost(t, client, target+"/two", "alias.egress.test")
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !containsPlatformNotice(string(body)) {
		t.Fatalf("Host 与隧道目标不一致的请求响应 = %d %q，期望平台 403", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "不一致") {
		t.Fatalf("拒绝原因没有说明目标不一致：%q", body)
	}
	if pinCalls.Load() != 1 {
		t.Fatalf("复用地址检查 %d 次，期望只有首个一致请求被检查", pinCalls.Load())
	}
}

// A narrowed address policy only takes effect if the reused tunnel's real
// address is checked before each send. A different inner Host previously made
// that check skip, so the tightened rule could be bypassed on the same tunnel.
func TestEgressPinTighteningAppliesAcrossChangedHost(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "tunnel-body")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)

	tr, addr := startRecordingTraffic(t)
	tr.SetEgressGate(func(_ int64, host string, _ *http.Request) (bool, string) {
		return true, ""
	})
	tr.SetEgressDial(func(_ context.Context, _ int64, host string, port int, _ string) (net.IP, bool, string) {
		if host != "tight.egress.test" || port != targetPort {
			return nil, false, fmt.Sprintf("拨号目标不符：%s:%d", host, port)
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})
	var deny atomic.Bool
	tr.SetEgressPin(func(_ context.Context, _ int64, _ string, _ int, _ string, _ net.IP) (bool, string) {
		if deny.Load() {
			return false, "复用连接地址已被策略禁止"
		}
		return true, ""
	})

	client := pinnedNameClient(t, addr)
	target := "https://tight.egress.test:" + strconv.Itoa(targetPort)
	resp, err := client.Get(target + "/one")
	if err != nil {
		t.Fatalf("首个请求失败：%v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首个响应 = %d，期望 200", resp.StatusCode)
	}

	deny.Store(true)
	resp = requestWithHost(t, client, target+"/two", "allowed.egress.test")
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !containsPlatformNotice(string(body)) {
		t.Fatalf("策略收紧后的请求响应 = %d %q，期望平台 403", resp.StatusCode, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("目标收到 %d 次请求，期望收紧后的请求不被转发", hits.Load())
	}
}

// Normal traffic: requests that keep the tunnel's own destination must pass the
// per-send address check and be forwarded.
func TestEgressPinAllowsSameTargetTunnelReuse(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "same-body")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)

	tr, addr := startRecordingTraffic(t)
	tr.SetEgressGate(func(_ int64, host string, _ *http.Request) (bool, string) {
		return host == "same.egress.test", "仅允许该目标"
	})
	tr.SetEgressDial(func(_ context.Context, _ int64, host string, port int, _ string) (net.IP, bool, string) {
		if host != "same.egress.test" || port != targetPort {
			return nil, false, fmt.Sprintf("拨号目标不符：%s:%d", host, port)
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})
	var pinCalls atomic.Int64
	tr.SetEgressPin(func(_ context.Context, _ int64, host string, port int, _ string, ip net.IP) (bool, string) {
		pinCalls.Add(1)
		if host != "same.egress.test" || port != targetPort || !ip.Equal(net.IPv4(127, 0, 0, 1)) {
			return false, fmt.Sprintf("复用目标不符：%s:%d %v", host, port, ip)
		}
		return true, ""
	})

	client := pinnedNameClient(t, addr)
	target := "https://same.egress.test:" + strconv.Itoa(targetPort)
	for _, path := range []string{"/one", "/two"} {
		resp, err := client.Get(target + path)
		if err != nil {
			t.Fatalf("请求 %s 失败：%v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "same-body" {
			t.Fatalf("响应 %s = %d %q，期望 200 same-body", path, resp.StatusCode, body)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("目标收到 %d 次请求，期望 2 次", hits.Load())
	}
	if pinCalls.Load() != 2 {
		t.Fatalf("复用地址检查 %d 次，期望每个请求各一次", pinCalls.Load())
	}
}

// The dial decision must see the run tag: a plaintext request that carries the
// Proxy-Authorization credential is attributed to its task at the dial, not only
// at the request gate (which strips the header before forwarding).
func TestEgressDialReceivesRunTag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tagged-body")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)

	tr, addr := startRecordingTraffic(t)
	var seenTask atomic.Int64
	var seenURL atomic.Value
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		seenTask.Store(taskID)
		seenURL.Store(rawURL)
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	proxyURL, err := url.Parse("http://artex:t42_i7@" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	target := "http://tagged.egress.test:" + strconv.Itoa(targetPort) + "/tagged"
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("带任务的请求失败：%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态 = %d", resp.StatusCode)
	}
	if seenTask.Load() != 42 {
		t.Fatalf("拨号检查收到 task_id=%d，期望 42", seenTask.Load())
	}
	if got, _ := seenURL.Load().(string); got != target {
		t.Fatalf("拨号检查收到 URL=%q，期望 %q", got, target)
	}
}

// A pivot request connects to the pivot's local SOCKS listener, not to the
// target. That listener is authorized by the gate before the tunnel opens, so
// the dial hook must dial it without judging it as a target.
func TestEgressDialSkipsPivotListenerDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			_ = conn.Close()
		}
	}()

	tr := &Traffic{}
	tr.SetPivotResolver(func(int64, int64, int) (*url.URL, error) {
		return &url.URL{Scheme: "socks5", Host: ln.Addr().String()}, nil
	})
	tr.setAddrTag("10.0.0.9:5555", exchangeTag{TaskID: 3, PivotIndex: 1})
	var checks atomic.Int64
	tr.SetEgressDial(func(context.Context, int64, string, int, string) (net.IP, bool, string) {
		checks.Add(1)
		return nil, false, "跳板监听地址不应按目标检查"
	})

	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Scheme: "http", Host: "target.example"},
		RemoteAddr: "10.0.0.9:5555",
	}
	conn, err := tr.dialUpstream(context.Background(), req, ln.Addr().String())
	if err != nil {
		t.Fatalf("跳板监听地址被拒绝：%v", err)
	}
	_ = conn.Close()
	if checks.Load() != 0 {
		t.Fatalf("跳板监听拨号被检查了 %d 次", checks.Load())
	}
}

// An unattributed direct dial must not be dialed unchecked.
func TestEgressDialRefusesUnattributedRequest(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressDial(func(context.Context, int64, string, int, string) (net.IP, bool, string) {
		return net.IPv4(127, 0, 0, 1), true, ""
	})
	if _, err := tr.dialUpstream(context.Background(), nil, "127.0.0.1:9"); err == nil {
		t.Fatal("无请求归属的拨号未被拒绝")
	}
}

// A redirect is a second request through the proxy. Its target must be resolved,
// checked and pinned like any other, not inherited from the first request.
func TestEgressDialChecksRedirectTarget(t *testing.T) {
	var targetPort int
	var finalHits atomic.Int64
	var redirectHost atomic.Value
	redirectHost.Store("redirect.egress.test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "http://"+redirectHost.Load().(string)+":"+strconv.Itoa(targetPort)+"/final", http.StatusFound)
			return
		}
		finalHits.Add(1)
		_, _ = io.WriteString(w, "final-body")
	}))
	defer srv.Close()
	_, targetPort = serverHostPort(t, srv.URL)

	tr, addr := startRecordingTraffic(t)
	var mu sync.Mutex
	seen := map[string]int{}
	var refuseSecond atomic.Bool
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		mu.Lock()
		seen[host]++
		mu.Unlock()
		if host == "blocked.egress.test" && refuseSecond.Load() {
			return nil, false, "重定向目标未授权"
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	client := pinnedNameClient(t, addr)
	first := "http://origin.egress.test:" + strconv.Itoa(targetPort) + "/start"
	resp, err := client.Get(first)
	if err != nil {
		t.Fatalf("重定向请求失败：%v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "final-body" {
		t.Fatalf("重定向结果 = %d %q", resp.StatusCode, body)
	}
	mu.Lock()
	originSeen, redirectSeen := seen["origin.egress.test"], seen["redirect.egress.test"]
	mu.Unlock()
	if originSeen != 1 || redirectSeen != 1 {
		t.Fatalf("拨号检查 origin=%d redirect=%d，期望各 1 次", originSeen, redirectSeen)
	}

	// Once the redirect target is refused, the client must see the refusal and
	// the target must receive no second request. A fresh name keeps the check on
	// a new dial: the earlier, already-authorized connection is pinned and may be
	// reused without another decision.
	refuseSecond.Store(true)
	redirectHost.Store("blocked.egress.test")
	finalHits.Store(0)
	resp, err = client.Get(first)
	if err != nil {
		t.Fatalf("重定向被拒绝时请求错误：%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("重定向目标被拒绝后状态 = %d，期望 502", resp.StatusCode)
	}
	if finalHits.Load() != 0 {
		t.Fatalf("被拒绝的重定向目标收到 %d 次请求", finalHits.Load())
	}
}

// Pinning the address must not cost the target's identity: the upstream proxy
// receives the authorized literal address while the TLS handshake still uses the
// original name and the request keeps its Host, so certificate and virtual host
// checks see the target, not the IP.
func TestUpstreamProxyPinsHTTPSHostAndSNI(t *testing.T) {
	var sni, hosted atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			sni.Store(r.TLS.ServerName)
		}
		hosted.Store(r.Host)
		_, _ = io.WriteString(w, "pinned-tls")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)
	targetHost := "tls.upstream.test"
	target := "https://" + targetHost + ":" + strconv.Itoa(targetPort) + "/secure"

	upstream, connects := startTunnelProxy(t)
	tr, addr := startRecordingTraffic(t)
	if err := tr.SetUpstreamProxy("http://" + upstream); err != nil {
		t.Fatalf("设置上游代理：%v", err)
	}
	var dials atomic.Int64
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		dials.Add(1)
		if host != targetHost || port != targetPort {
			return nil, false, fmt.Sprintf("目标不符：%s:%d", host, port)
		}
		if rawURL != "" {
			return nil, false, "CONNECT 不应携带请求 URL：" + rawURL
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	client := pinnedNameClient(t, addr)
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("经上游代理的 HTTPS 请求失败：%v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "pinned-tls" {
		t.Fatalf("响应 = %d %q", resp.StatusCode, body)
	}
	if got := waitTunnelTarget(t, connects); got != net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort)) {
		t.Fatalf("上游代理收到目标 %q，期望固定后的 IP:port", got)
	}
	if got, _ := sni.Load().(string); got != targetHost {
		t.Fatalf("目标 TLS SNI = %q，期望 %q", got, targetHost)
	}
	if got, _ := hosted.Load().(string); got != targetHost+":"+strconv.Itoa(targetPort) {
		t.Fatalf("目标收到 Host %q，期望原主机名", got)
	}
	if dials.Load() != 1 {
		t.Fatalf("目标拨号检查 %d 次，期望 1 次", dials.Load())
	}
}

// forcedSeparateClientAddon makes a flow request the library's separate
// per-request client, which would otherwise hand an upstream proxy the target
// name instead of the address the proxy decided on.
type forcedSeparateClientAddon struct{ mproxy.BaseAddon }

func (a *forcedSeparateClientAddon) Requestheaders(f *mproxy.Flow) { f.UseSeparateClient = true }

// Even when a flow asks for the separate per-request client, a configured
// upstream proxy must receive the authorized literal address: the target name
// alone would let the proxy resolve and reach an address the host never checked.
func TestUpstreamProxyPinsForcedSeparateClient(t *testing.T) {
	var hosted atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosted.Store(r.Host)
		_, _ = io.WriteString(w, "pinned-separate")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)
	targetHost := "forced.upstream.test"
	target := "http://" + targetHost + ":" + strconv.Itoa(targetPort) + "/forced"

	upstream, connects := startTunnelProxy(t)
	tr, addr := startRecordingTrafficWithAddons(t, &forcedSeparateClientAddon{})
	if err := tr.SetUpstreamProxy("http://" + upstream); err != nil {
		t.Fatalf("设置上游代理：%v", err)
	}
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		if host != targetHost || port != targetPort {
			return nil, false, fmt.Sprintf("目标不符：%s:%d", host, port)
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	client := pinnedNameClient(t, addr)
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("经上游代理请求失败：%v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "pinned-separate" {
		got := "(上游代理未收到目标)"
		select {
		case target := <-connects:
			got = target
		default:
		}
		t.Fatalf("响应 = %d %q，上游代理收到 %q", resp.StatusCode, body, got)
	}
	if got := waitTunnelTarget(t, connects); got != net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort)) {
		t.Fatalf("上游代理收到目标 %q，期望固定后的 IP:port", got)
	}
	if got, _ := hosted.Load().(string); got != targetHost+":"+strconv.Itoa(targetPort) {
		t.Fatalf("目标收到 Host %q，期望原主机名", got)
	}
}

// A target dial that reaches the per-dial hook while a global upstream proxy is
// configured means the request was routed around the pin. It must fail instead
// of connecting the target from the host.
func TestEgressDialRefusesUnpinnedDialBehindUpstream(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressDial(func(context.Context, int64, string, int, string) (net.IP, bool, string) {
		return net.IPv4(127, 0, 0, 1), true, ""
	})
	if err := tr.SetUpstreamProxy("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Scheme: "http", Host: "target.example"},
		RemoteAddr: "10.0.0.9:5000",
	}
	_, err := tr.dialUpstream(context.Background(), req, "target.example:80")
	if err == nil {
		t.Fatal("全局上游代理下的目标直连未被拒绝")
	}
	if !strings.Contains(err.Error(), "未经目标地址固定") {
		t.Fatalf("拒绝原因 = %v", err)
	}
}

// A SOCKS5 upstream is a different GetProxyConn branch, and it receives the
// address it must dial too: the target name would leave the resolution to the
// proxy.
func TestUpstreamSocks5ReceivesPinnedTargetAddress(t *testing.T) {
	var hosted atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosted.Store(r.Host)
		_, _ = io.WriteString(w, "via-socks-pinned")
	}))
	defer srv.Close()
	_, targetPort := serverHostPort(t, srv.URL)
	targetHost := "socks.upstream.test"
	target := "http://" + targetHost + ":" + strconv.Itoa(targetPort) + "/socks"

	socks := startTestSocks5(t, "op", "secret")
	tr, addr := startRecordingTraffic(t)
	if err := tr.SetUpstreamProxy(socks.URL()); err != nil {
		t.Fatalf("设置 SOCKS5 上游：%v", err)
	}
	tr.SetEgressDial(func(_ context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
		if host != targetHost || port != targetPort {
			return nil, false, fmt.Sprintf("目标不符：%s:%d", host, port)
		}
		return net.IPv4(127, 0, 0, 1), true, ""
	})

	client := pinnedNameClient(t, addr)
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("经 SOCKS5 上游请求失败：%v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "via-socks-pinned" {
		t.Fatalf("响应 = %d %q", resp.StatusCode, body)
	}
	dialed := socks.dialed()
	want := net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort))
	if dialed[want] != 1 || len(dialed) != 1 {
		t.Fatalf("SOCKS5 上游拨号目标 = %v，期望仅 %q", dialed, want)
	}
	if got, _ := hosted.Load().(string); got != targetHost+":"+strconv.Itoa(targetPort) {
		t.Fatalf("目标收到 Host %q，期望原主机名", got)
	}
}
