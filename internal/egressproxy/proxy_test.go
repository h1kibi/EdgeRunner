package egressproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeDialer struct {
	mu    sync.Mutex
	addrs []string
	fn    func(ctx context.Context, network, address string) (net.Conn, error)
}

func (d *fakeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	d.mu.Unlock()
	if d.fn != nil {
		return d.fn(ctx, network, address)
	}
	return nil, errors.New("no fake upstream")
}

func (d *fakeDialer) addresses() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func startTestProxy(t *testing.T, pol *Policy, dial Dialer, audit *AuditWriter) (*Proxy, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(ProxyOptions{
		Policy: pol, Listener: ln, Dialer: dial, Audit: audit,
		Resolver: resolverFor(map[string][]net.IP{
			"example.com": {net.ParseIP("203.0.113.10")},
		}, nil),
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	go func() { _ = proxy.Serve(context.Background()) }()
	t.Cleanup(func() { _ = proxy.Close(); proxy.Wait() })
	return proxy, ln.Addr().String()
}

func TestHTTPConnectDeniedAndAudited(t *testing.T) {
	pol, err := NewPolicy(PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	_, addr := startTestProxy(t, pol, &fakeDialer{}, NewAuditWriter(&audit))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT example.com:443?secret=abc HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, "403") {
		t.Fatalf("status line=%q err=%v", line, err)
	}
	deadline := time.Now().Add(time.Second)
	for audit.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := audit.String()
	if !strings.Contains(got, `"decision":"deny"`) || !strings.Contains(got, "example.com") {
		t.Fatalf("audit=%q", got)
	}
	if strings.Contains(got, "secret") || strings.Contains(got, "abc") {
		t.Fatalf("audit leaked request content: %q", got)
	}
}

func TestHTTPConnectAllowedPinsResolvedIP(t *testing.T) {
	pol, err := NewPolicy(PolicyConfig{
		AllowedDomains: []string{"example.com"},
		AllowedCIDRs:   []string{"203.0.113.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyConn, upstreamConn := net.Pipe()
	dial := &fakeDialer{fn: func(context.Context, string, string) (net.Conn, error) {
		return proxyConn, nil
	}}
	var audit bytes.Buffer
	_, addr := startTestProxy(t, pol, dial, NewAuditWriter(&audit))
	go func() {
		defer upstreamConn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(upstreamConn, buf); err == nil {
			_, _ = upstreamConn.Write([]byte("pong"))
		}
	}()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT response=%q err=%v", status, err)
	}
	// Consume the blank line.
	if line, err := br.ReadString('\n'); err != nil || strings.TrimSpace(line) != "" {
		t.Fatalf("CONNECT header end=%q err=%v", line, err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(br, reply); err != nil || string(reply) != "pong" {
		t.Fatalf("relay reply=%q err=%v", string(reply), err)
	}
	addrs := dial.addresses()
	if len(addrs) != 1 || addrs[0] != "203.0.113.10:443" {
		t.Fatalf("dialed addresses=%v", addrs)
	}
	if !strings.Contains(audit.String(), `"decision":"allow"`) || !strings.Contains(audit.String(), "203.0.113.10") {
		t.Fatalf("audit=%q", audit.String())
	}
}

func TestSOCKS5DeniedAndAllowed(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		pol, _ := NewPolicy(PolicyConfig{})
		_, addr := startTestProxy(t, pol, &fakeDialer{}, nil)
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		hello := make([]byte, 2)
		if _, err := io.ReadFull(conn, hello); err != nil || !bytes.Equal(hello, []byte{0x05, 0x00}) {
			t.Fatalf("greeting=%v err=%v", hello, err)
		}
		req := []byte{0x05, 0x01, 0x00, 0x03, 11}
		req = append(req, []byte("example.com")...)
		req = binary.BigEndian.AppendUint16(req, 443)
		_, _ = conn.Write(req)
		reply := make([]byte, 4)
		if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0x02 {
			t.Fatalf("denied reply=%v err=%v", reply, err)
		}
	})

	t.Run("allowed", func(t *testing.T) {
		pol, _ := NewPolicy(PolicyConfig{AllowedDomains: []string{"example.com"}, AllowedCIDRs: []string{"203.0.113.0/24"}})
		proxyConn, upstreamConn := net.Pipe()
		dial := &fakeDialer{fn: func(context.Context, string, string) (net.Conn, error) { return proxyConn, nil }}
		_, addr := startTestProxy(t, pol, dial, nil)
		go func() {
			defer upstreamConn.Close()
			buf := make([]byte, 4)
			if _, err := io.ReadFull(upstreamConn, buf); err == nil {
				_, _ = upstreamConn.Write([]byte("pong"))
			}
		}()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		hello := make([]byte, 2)
		if _, err := io.ReadFull(conn, hello); err != nil || !bytes.Equal(hello, []byte{0x05, 0x00}) {
			t.Fatalf("greeting=%v err=%v", hello, err)
		}
		req := []byte{0x05, 0x01, 0x00, 0x01, 203, 0, 113, 10}
		req = binary.BigEndian.AppendUint16(req, 443)
		_, _ = conn.Write(req)
		reply := make([]byte, 10)
		if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0x00 {
			t.Fatalf("allowed reply=%v err=%v", reply, err)
		}
		_, _ = conn.Write([]byte("ping"))
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "pong" {
			t.Fatalf("relay=%q err=%v", string(got), err)
		}
		if addrs := dial.addresses(); len(addrs) != 1 || addrs[0] != "203.0.113.10:443" {
			t.Fatalf("dialed=%v", addrs)
		}
	})
}

func startAuthTestProxy(t *testing.T, pol *Policy, dial Dialer, audit *AuditWriter, logf func(string, ...any), user, pass string) (*Proxy, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(ProxyOptions{
		Policy: pol, Listener: ln, Dialer: dial, Audit: audit,
		Resolver: resolverFor(map[string][]net.IP{
			"example.com": {net.ParseIP("203.0.113.10")},
		}, nil),
		AuthUser: user, AuthPass: pass, Logf: logf,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	go func() { _ = proxy.Serve(context.Background()) }()
	t.Cleanup(func() { _ = proxy.Close(); proxy.Wait() })
	return proxy, ln.Addr().String()
}

func basicProxyHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func socks5UserPassPacket(user, pass string) []byte {
	out := []byte{0x01, byte(len(user))}
	out = append(out, []byte(user)...)
	out = append(out, byte(len(pass)))
	out = append(out, []byte(pass)...)
	return out
}

func TestNewProxyAuthOptionsValidation(t *testing.T) {
	pol, err := NewPolicy(PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range []ProxyOptions{
		{Policy: pol, AuthUser: "only-user-secret"},
		{Policy: pol, AuthPass: "only-pass-secret"},
	} {
		_, err := NewProxy(opts)
		if err == nil {
			t.Fatal("partial proxy auth was accepted")
		}
		if strings.Contains(err.Error(), "only-user-secret") || strings.Contains(err.Error(), "only-pass-secret") {
			t.Fatalf("auth validation error leaked secret: %v", err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProxy(ProxyOptions{Policy: pol, Listener: ln, AuthUser: "user", AuthPass: "pass"})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	_ = p.Close()
}

func TestHTTPConnectProxyAuth(t *testing.T) {
	const user = "alice-egress-user"
	const pass = "s3cr3t-connect-pass"
	pol, err := NewPolicy(PolicyConfig{
		AllowedDomains: []string{"example.com"},
		AllowedCIDRs:   []string{"203.0.113.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	var logs bytes.Buffer
	proxyConn, upstreamConn := net.Pipe()
	dial := &fakeDialer{fn: func(context.Context, string, string) (net.Conn, error) {
		return proxyConn, nil
	}}
	_, addr := startAuthTestProxy(t, pol, dial, NewAuditWriter(&audit), func(format string, args ...any) {
		_, _ = logs.WriteString(format + "\n")
	}, user, pass)
	go func() {
		defer upstreamConn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(upstreamConn, buf); err == nil {
			_, _ = upstreamConn.Write([]byte("pong"))
		}
	}()

	for _, tc := range []struct {
		name   string
		header string
	}{
		{"missing", ""},
		{"wrong password", basicProxyHeader(user, "wrong-pass")},
		{"wrong user", basicProxyHeader("other-user", pass)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
			if tc.header != "" {
				req += "Proxy-Authorization: " + tc.header + "\r\n"
			}
			req += "\r\n"
			if _, err := io.WriteString(conn, req); err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(conn)
			text := string(raw)
			if !strings.Contains(text, "407") ||
				!strings.Contains(text, `Proxy-Authenticate: Basic realm="EdgeRunner Egress"`) {
				t.Fatalf("auth failure response = %q", text)
			}
		})
	}
	if addrs := dial.addresses(); len(addrs) != 0 {
		t.Fatalf("unauthorized CONNECT dialed upstream: %v", addrs)
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: " +
		basicProxyHeader(user, pass) + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT response=%q err=%v", status, err)
	}
	if line, err := br.ReadString('\n'); err != nil || strings.TrimSpace(line) != "" {
		t.Fatalf("CONNECT header end=%q err=%v", line, err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(br, reply); err != nil || string(reply) != "pong" {
		t.Fatalf("relay reply=%q err=%v", string(reply), err)
	}
	if addrs := dial.addresses(); len(addrs) != 1 || addrs[0] != "203.0.113.10:443" {
		t.Fatalf("dialed addresses=%v", addrs)
	}
	if !strings.Contains(audit.String(), `"decision":"allow"`) {
		t.Fatalf("audit=%q", audit.String())
	}
	if strings.Contains(audit.String(), user) || strings.Contains(audit.String(), pass) ||
		strings.Contains(logs.String(), user) || strings.Contains(logs.String(), pass) {
		t.Fatalf("credentials leaked audit=%q logs=%q", audit.String(), logs.String())
	}
}

func TestPlainHTTPProxyAuthAndHeaderStripped(t *testing.T) {
	const user = "plainser"
	const pass = "plainser-password"
	pol, err := NewPolicy(PolicyConfig{
		AllowedDomains: []string{"example.com"},
		AllowedCIDRs:   []string{"203.0.113.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	var logs bytes.Buffer
	proxyConn, upstreamConn := net.Pipe()
	dial := &fakeDialer{fn: func(context.Context, string, string) (net.Conn, error) {
		return proxyConn, nil
	}}
	_, addr := startAuthTestProxy(t, pol, dial, NewAuditWriter(&audit), func(format string, args ...any) {
		_, _ = logs.WriteString(format + "\n")
	}, user, pass)
	type upstreamSeen struct {
		err          error
		proxyAuth    string
		proxyConnHdr string
		path         string
		query        string
		host         string
	}
	seenCh := make(chan upstreamSeen, 1)
	go func() {
		defer upstreamConn.Close()
		req, err := http.ReadRequest(bufio.NewReader(upstreamConn))
		if err != nil {
			seenCh <- upstreamSeen{err: err}
			return
		}
		seenCh <- upstreamSeen{
			proxyAuth:    req.Header.Get("Proxy-Authorization"),
			proxyConnHdr: req.Header.Get("Proxy-Connection"),
			path:         req.URL.Path,
			query:        req.URL.RawQuery,
			host:         req.Host,
		}
		_, _ = io.WriteString(upstreamConn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	for _, tc := range []struct {
		name   string
		header string
	}{
		{"missing", ""},
		{"wrong", basicProxyHeader(user, "bad-pass")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			req := "GET http://example.com/probe?q=1 HTTP/1.1\r\nHost: example.com\r\n"
			if tc.header != "" {
				req += "Proxy-Authorization: " + tc.header + "\r\n"
			}
			req += "\r\n"
			if _, err := io.WriteString(conn, req); err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(conn)
			if !strings.Contains(string(raw), "407") ||
				!strings.Contains(string(raw), `Proxy-Authenticate: Basic realm="EdgeRunner Egress"`) {
				t.Fatalf("auth failure response = %q", string(raw))
			}
		})
	}
	if addrs := dial.addresses(); len(addrs) != 0 {
		t.Fatalf("unauthorized plain HTTP dialed upstream: %v", addrs)
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	req := "GET http://example.com/probe?q=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: " +
		basicProxyHeader(user, pass) + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("response status=%d body=%q err=%v", resp.StatusCode, string(body), err)
	}
	seen := <-seenCh
	if seen.err != nil {
		t.Fatal(seen.err)
	}
	if seen.proxyAuth != "" || seen.proxyConnHdr != "" {
		t.Fatalf("proxy headers forwarded upstream: %+v", seen)
	}
	if seen.path != "/probe" || seen.query != "q=1" || seen.host != "example.com" {
		t.Fatalf("upstream request = %+v", seen)
	}
	if addrs := dial.addresses(); len(addrs) != 1 || addrs[0] != "203.0.113.10:80" {
		t.Fatalf("dialed addresses=%v", addrs)
	}
	if strings.Contains(audit.String(), user) || strings.Contains(audit.String(), pass) ||
		strings.Contains(logs.String(), user) || strings.Contains(logs.String(), pass) {
		t.Fatalf("credentials leaked audit=%q logs=%q", audit.String(), logs.String())
	}
}

func TestSOCKS5ProxyAuth(t *testing.T) {
	const user = "socksuser"
	const pass = "socks-secret-pass"
	pol, err := NewPolicy(PolicyConfig{AllowedCIDRs: []string{"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	var logs bytes.Buffer
	proxyConn, upstreamConn := net.Pipe()
	dial := &fakeDialer{fn: func(context.Context, string, string) (net.Conn, error) {
		return proxyConn, nil
	}}
	_, addr := startAuthTestProxy(t, pol, dial, NewAuditWriter(&audit), func(format string, args ...any) {
		_, _ = logs.WriteString(format + "\n")
	}, user, pass)
	go func() {
		defer upstreamConn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(upstreamConn, buf); err == nil {
			_, _ = upstreamConn.Write([]byte("pong"))
		}
	}()

	t.Run("method not offered", func(t *testing.T) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		reply := make([]byte, 2)
		if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, []byte{0x05, 0xff}) {
			t.Fatalf("method reply=%v err=%v", reply, err)
		}
	})

	t.Run("wrong credentials", func(t *testing.T) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
		reply := make([]byte, 2)
		if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, []byte{0x05, 0x02}) {
			t.Fatalf("method selection=%v err=%v", reply, err)
		}
		_, _ = conn.Write(socks5UserPassPacket(user, "wrong-pass"))
		authReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, authReply); err != nil || !bytes.Equal(authReply, []byte{0x01, 0x01}) {
			t.Fatalf("auth failure reply=%v err=%v", authReply, err)
		}
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("connection stayed open after failed SOCKS5 auth")
		}
	})
	if addrs := dial.addresses(); len(addrs) != 0 {
		t.Fatalf("failed SOCKS5 auth dialed upstream: %v", addrs)
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, []byte{0x05, 0x02}) {
		t.Fatalf("method selection=%v err=%v", reply, err)
	}
	if _, err := conn.Write(socks5UserPassPacket(user, pass)); err != nil {
		t.Fatal(err)
	}
	authReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, authReply); err != nil || !bytes.Equal(authReply, []byte{0x01, 0x00}) {
		t.Fatalf("auth success reply=%v err=%v", authReply, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 203, 0, 113, 10}
	req = binary.BigEndian.AppendUint16(req, 443)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(conn, connectReply); err != nil || connectReply[1] != 0x00 {
		t.Fatalf("connect reply=%v err=%v", connectReply, err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "pong" {
		t.Fatalf("relay=%q err=%v", string(got), err)
	}
	if addrs := dial.addresses(); len(addrs) != 1 || addrs[0] != "203.0.113.10:443" {
		t.Fatalf("dialed=%v", addrs)
	}
	if !strings.Contains(audit.String(), `"decision":"allow"`) {
		t.Fatalf("audit=%q", audit.String())
	}
	if strings.Contains(audit.String(), user) || strings.Contains(audit.String(), pass) ||
		strings.Contains(logs.String(), user) || strings.Contains(logs.String(), pass) {
		t.Fatalf("credentials leaked audit=%q logs=%q", audit.String(), logs.String())
	}
}
