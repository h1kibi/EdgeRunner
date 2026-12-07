package pivot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/netprobe"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

type testSSHServer struct {
	t         *testing.T
	listener  net.Listener
	config    *ssh.ServerConfig
	rewrite   map[string]string
	mu        sync.Mutex
	dests     []string
	active    map[*ssh.ServerConn]struct{}
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newTestSSHServer(t *testing.T, password string, rewrite map[string]string) *testSSHServer {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == password {
				return nil, nil
			}
			return nil, errors.New("password rejected")
		},
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &testSSHServer{
		t:        t,
		listener: listener,
		config:   config,
		rewrite:  rewrite,
		active:   make(map[*ssh.ServerConn]struct{}),
		closed:   make(chan struct{}),
	}
	go server.serve()
	t.Cleanup(server.Close)
	return server
}

func (s *testSSHServer) Addr() string { return s.listener.Addr().String() }

func (s *testSSHServer) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

func (s *testSSHServer) AddPublicKey(key ssh.PublicKey) {
	original := s.config.PublicKeyCallback
	s.config.PublicKeyCallback = func(meta ssh.ConnMetadata, candidate ssh.PublicKey) (*ssh.Permissions, error) {
		if len(candidate.Marshal()) == len(key.Marshal()) && string(candidate.Marshal()) == string(key.Marshal()) {
			return nil, nil
		}
		if original != nil {
			return original(meta, candidate)
		}
		return nil, errors.New("public key rejected")
	}
}

func (s *testSSHServer) Destinations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.dests...)
}

func (s *testSSHServer) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.listener.Close()
		s.mu.Lock()
		for conn := range s.active {
			_ = conn.Close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
}

func (s *testSSHServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

func (s *testSSHServer) handle(conn net.Conn) {
	defer conn.Close()
	serverConn, chans, reqs, err := ssh.NewServerConn(conn, s.config)
	if err != nil {
		return
	}
	defer serverConn.Close()
	s.mu.Lock()
	s.active[serverConn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.active, serverConn)
		s.mu.Unlock()
	}()
	go func() {
		for request := range reqs {
			if request.WantReply {
				_ = request.Reply(true, nil)
			}
		}
	}()
	for newChannel := range chans {
		if newChannel.ChannelType() != "direct-tcpip" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		var payload struct {
			DestAddr   string
			DestPort   uint32
			OriginAddr string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
			_ = newChannel.Reject(ssh.ConnectionFailed, "bad payload")
			continue
		}
		dest := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
		s.mu.Lock()
		s.dests = append(s.dests, dest)
		s.mu.Unlock()
		target := dest
		if replacement, ok := s.rewrite[payload.DestAddr]; ok {
			target = replacement
		}
		upstream, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			_ = newChannel.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			_ = upstream.Close()
			continue
		}
		go ssh.DiscardRequests(requests)
		go func() {
			_, _ = io.Copy(channel, upstream)
			_ = channel.Close()
		}()
		go func() {
			_, _ = io.Copy(upstream, channel)
			_ = upstream.Close()
		}()
	}
}

func startEchoServer(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener
}

var testLoopbackAllow = db.AssetInterceptRule{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"}

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	manager := NewManager(Config{
		Guard:       egress.NewGuard(),
		AllowRules:  []db.AssetInterceptRule{testLoopbackAllow, {Action: "allow", Enabled: true, Kind: "exact_domain", Pattern: "internal.invalid"}},
		HostKeys:    NewHostKeyStore(""),
		IdleTimeout: time.Hour,
	})
	t.Cleanup(manager.Shutdown)
	return manager
}

func openSSHSession(t *testing.T, manager *Manager, name, addr string, port int, password string) *Session {
	t.Helper()
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: name,
		Mode: ModeSSH,
		Host: addr,
		Port: port,
		User: "artex",
	}, Auth{Password: password})
	if err != nil {
		t.Fatalf("open ssh session: %v", err)
	}
	return session
}

func dialProxy(t *testing.T, session *Session, target string) (net.Conn, error) {
	t.Helper()
	parsed, err := url.Parse(session.InternalProxyURL())
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	dialer, err := proxy.FromURL(parsed, proxy.Direct)
	if err != nil {
		t.Fatalf("proxy dialer: %v", err)
	}
	return dialer.Dial("tcp", target)
}

func TestSocksAuthRejectionAndURLs(t *testing.T) {
	echo := startEchoServer(t)
	sshServer := newTestSSHServer(t, "secret", nil)
	manager := newTestManager(t)
	session := openSSHSession(t, manager, "p1", "127.0.0.1", sshServer.Port(), "secret")

	if !strings.HasPrefix(session.InternalProxyURL(), "socks5://artex:") {
		t.Fatalf("internal url = %s", session.InternalProxyURL())
	}
	if !strings.HasPrefix(session.ExternalProxyURL(), "socks5h://artex:") {
		t.Fatalf("external url = %s", session.ExternalProxyURL())
	}

	raw, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", session.port))
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := raw.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(raw, reply); err != nil {
		t.Fatalf("read greeting reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0xFF {
		t.Fatalf("unauthenticated negotiation reply = %v", reply)
	}

	raw2, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", session.port))
	if err != nil {
		t.Fatalf("dial socks again: %v", err)
	}
	defer raw2.Close()
	_ = raw2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = raw2.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(raw2, reply); err != nil {
		t.Fatalf("read auth method: %v", err)
	}
	bad := []byte{0x01, 0x05}
	bad = append(bad, []byte("wrong")...)
	bad = append(bad, 0x03)
	bad = append(bad, []byte("bad")...)
	_, _ = raw2.Write(bad)
	authReply := make([]byte, 2)
	if _, err := io.ReadFull(raw2, authReply); err != nil {
		t.Fatalf("read auth reply: %v", err)
	}
	if authReply[0] != 0x01 || authReply[1] != 0x01 {
		t.Fatalf("bad password accepted: %v", authReply)
	}

	// 正确口令仍可建立连接，证明认证失败只影响当前连接。
	conn, err := dialProxy(t, session, echo.Addr().String())
	if err != nil {
		t.Fatalf("authenticated dial: %v", err)
	}
	_ = conn.Close()
	stats := session.Stats()
	if stats.RejectedAuth < 2 {
		t.Fatalf("rejected auth = %d", stats.RejectedAuth)
	}
}

func TestSSHDomainForwardingWithoutHostResolution(t *testing.T) {
	echo := startEchoServer(t)
	rewrite := map[string]string{"internal.invalid": echo.Addr().String()}
	sshServer := newTestSSHServer(t, "secret", rewrite)
	manager := newTestManager(t)
	session := openSSHSession(t, manager, "domain", "127.0.0.1", sshServer.Port(), "secret")

	conn, err := dialProxy(t, session, "internal.invalid:8080")
	if err != nil {
		t.Fatalf("domain dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	response := make([]byte, 4)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(response) != "ping" {
		t.Fatalf("echo = %q", response)
	}
	dests := sshServer.Destinations()
	if len(dests) == 0 || dests[0] != "internal.invalid:8080" {
		t.Fatalf("ssh destination = %v", dests)
	}
}

func TestSSHPrivateKeyAndMultiHop(t *testing.T) {
	echo := startEchoServer(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	sshServer := newTestSSHServer(t, "unused", nil)
	authorized, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("authorized key: %v", err)
	}
	sshServer.AddPublicKey(authorized)
	manager := newTestManager(t)
	managerClient := manager
	encoded, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})

	session, err := managerClient.OpenWithAuth(context.Background(), Spec{
		Name: "key-auth",
		Mode: ModeSSH,
		Host: "127.0.0.1",
		Port: sshServer.Port(),
		User: "artex",
	}, Auth{PrivateKey: pemKey})
	if err != nil {
		t.Fatalf("open with key: %v", err)
	}
	conn, err := dialProxy(t, session, echo.Addr().String())
	if err != nil {
		t.Fatalf("dial via key session: %v", err)
	}
	_ = conn.Close()

	second := newTestSSHServer(t, "second", nil)
	hop, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:     "second-hop",
		Mode:     ModeSSH,
		ViaPivot: "key-auth",
		Host:     "127.0.0.1",
		Port:     second.Port(),
		User:     "artex",
	}, Auth{Password: "second"})
	if err != nil {
		t.Fatalf("open chained session: %v", err)
	}
	conn2, err := dialProxy(t, hop, echo.Addr().String())
	if err != nil {
		t.Fatalf("dial via second hop: %v", err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn2.Write([]byte("hop"))
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn2, buf); err != nil {
		t.Fatalf("read second hop echo: %v", err)
	}
	if string(buf) != "hop" {
		t.Fatalf("second hop echo = %q", buf)
	}
	if !strings.Contains(strings.Join(second.Destinations(), ","), echo.Addr().String()) {
		t.Fatalf("second hop destinations = %v", second.Destinations())
	}
}

func TestSSHHostKeyPinning(t *testing.T) {
	sshServer := newTestSSHServer(t, "secret", nil)
	hostPort := fmt.Sprintf("127.0.0.1:%d", sshServer.Port())

	manager := newTestManager(t)
	session := openSSHSession(t, manager, "pin", "127.0.0.1", sshServer.Port(), "secret")
	_ = session
	pinned := manager.cfg.HostKeys.Pinned(hostPort)
	if pinned == "" {
		t.Fatal("host key was not pinned")
	}

	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("other key: %v", err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherKey)
	if err != nil {
		t.Fatalf("other signer: %v", err)
	}
	store := NewHostKeyStore("")
	if err := store.Verify(hostPort, otherSigner.PublicKey()); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	strict := NewManager(Config{Guard: egress.NewGuard(), HostKeys: store, IdleTimeout: time.Hour})
	t.Cleanup(strict.Shutdown)
	_, err = strict.OpenWithAuth(context.Background(), Spec{
		Name: "mismatch",
		Mode: ModeSSH,
		Host: "127.0.0.1",
		Port: sshServer.Port(),
		User: "artex",
	}, Auth{Password: "secret"})
	if err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("host key mismatch not rejected: %v", err)
	}
}

type bridgeTestServer struct {
	server *httptest.Server
	token  string
	header string
}

func newBridgeTestServer(t *testing.T, token string) *bridgeTestServer {
	t.Helper()
	header := BridgeHeaderName(token)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action, target, err := VerifyBridgeRequest(token, r.Header.Get(header), time.Now())
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch action {
		case "ping":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		case "oneshot":
			upstream, err := net.DialTimeout("tcp", target, 3*time.Second)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			payload, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				_ = upstream.Close()
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(payload) > 0 {
				_, _ = upstream.Write(payload)
			}
			if tcp, ok := upstream.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.Copy(w, upstream)
			_ = upstream.Close()
		case "connect":
			upstream, err := net.DialTimeout("tcp", target, 3*time.Second)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			if flusher != nil {
				flusher.Flush()
			}
			go func() {
				buffer := make([]byte, 4096)
				for {
					n, readErr := upstream.Read(buffer)
					if n > 0 {
						if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
							break
						}
						if flusher != nil {
							flusher.Flush()
						}
					}
					if readErr != nil {
						break
					}
				}
				_ = upstream.Close()
			}()
			_, _ = io.Copy(upstream, r.Body)
			if tcp, ok := upstream.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return &bridgeTestServer{server: httptest.NewServer(handler), token: token, header: header}
}

func TestHTTPBridgeTunnelAndAuth(t *testing.T) {
	echo := startEchoServer(t)
	token := "bridge-token-123456"
	bridge := newBridgeTestServer(t, token)
	defer bridge.server.Close()

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "bridge",
		Mode:        ModeHTTPBridge,
		BridgeURL:   bridge.server.URL,
		BridgeToken: token,
		BridgeLang:  "php",
	}, Auth{})
	if err != nil {
		t.Fatalf("open bridge: %v", err)
	}
	if session.Driver().MaxConcurrency() != 2 {
		t.Fatalf("php concurrency = %d", session.Driver().MaxConcurrency())
	}
	rt := newSessionRuntime(&scriptedDriver{max: 2}, "t", nil)
	if cap(rt.sem) != 2 {
		t.Fatalf("semaphore cap = %d", cap(rt.sem))
	}

	conn, err := dialProxy(t, session, echo.Addr().String())
	if err != nil {
		t.Fatalf("bridge dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("bridge"))
	buf := make([]byte, 6)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("bridge echo: %v", err)
	}
	if string(buf) != "bridge" {
		t.Fatalf("bridge echo = %q", buf)
	}
	caps := session.Driver().(CapabilityReporter).Capabilities()
	if caps.HealthStatus != HealthAlive || caps.SupportsStreaming == nil || !*caps.SupportsStreaming {
		t.Fatalf("streaming capabilities = %+v", caps)
	}

	request, _ := http.NewRequest(http.MethodPost, bridge.server.URL, strings.NewReader(""))
	request.Header.Set(bridge.header, SignBridgeRequest("wrong-token", time.Now().Add(time.Minute), "ping", ""))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("bad auth request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("bad auth status = %d", response.StatusCode)
	}

	if _, _, err := VerifyBridgeRequest(token, SignBridgeRequest(token, time.Now().Add(-time.Minute), "ping", ""), time.Now()); err == nil {
		t.Fatal("expired bridge header accepted")
	}
}

func TestGenerateBridgeTemplates(t *testing.T) {
	languages := []string{"php", "jsp", "aspx", "node", "python"}
	for _, lang := range languages {
		bridge, err := GenerateBridge(BridgeOptions{Lang: lang, Mode: BridgeModeFull})
		if err != nil {
			t.Fatalf("generate %s: %v", lang, err)
		}
		content := string(bridge.Content)
		if strings.Contains(content, "__BRIDGE_") {
			t.Fatalf("%s has unreplaced placeholder", lang)
		}
		lowerContent := strings.ReplaceAll(strings.ToLower(content), "artex_half_", "")
		if strings.Contains(lowerContent, "artex") {
			t.Fatalf("%s contains platform literal", lang)
		}
		if !strings.Contains(content, bridge.Token) {
			t.Fatalf("%s missing token", lang)
		}
		if !strings.Contains(content, bridge.HeaderName) {
			t.Fatalf("%s missing header name", lang)
		}
		if !strings.Contains(content, "404") {
			t.Fatalf("%s missing 404 response", lang)
		}
		if !strings.Contains(strings.ToLower(content), "hmac") {
			t.Fatalf("%s missing HMAC verification", lang)
		}
		if !strings.HasSuffix(bridge.FileName, bridgeExtensions[lang]) {
			t.Fatalf("%s file name has wrong suffix: %s", lang, bridge.FileName)
		}
	}
	if _, err := GenerateBridge(BridgeOptions{Lang: "perl"}); err == nil {
		t.Fatal("unsupported language accepted")
	}
	php, err := GenerateBridge(BridgeOptions{Lang: "php", Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatalf("generate php default mode: %v", err)
	}
	if php.Mode != BridgeModeFull || !strings.Contains(string(php.Content), BridgeModeFull) {
		t.Fatalf("default mode = %q", php.Mode)
	}
	half, err := GenerateBridge(BridgeOptions{Lang: "php", Mode: BridgeModeHalf, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatalf("generate half: %v", err)
	}
	for _, action := range []string{"half_down", "half_up", "half_close", "artex_half_"} {
		if !strings.Contains(string(half.Content), action) {
			t.Fatalf("half template missing %q", action)
		}
	}
	if _, err := GenerateBridge(BridgeOptions{Lang: "php", Mode: "classic"}); err == nil || !strings.Contains(err.Error(), "尚未实现") {
		t.Fatalf("classic mode was not rejected: %v", err)
	}
}

type scriptedDriver struct {
	mu           sync.Mutex
	max          int
	dialErr      error
	healthyErr   error
	healthyCalls int
}

func (d *scriptedDriver) DialContext(context.Context, string, string) (net.Conn, error) {
	d.mu.Lock()
	err := d.dialErr
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return nil, errors.New("no target")
}

func (d *scriptedDriver) Healthy(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.healthyCalls++
	return d.healthyErr
}

func (d *scriptedDriver) setHealthyErr(err error) {
	d.mu.Lock()
	d.healthyErr = err
	d.mu.Unlock()
}

func (d *scriptedDriver) healthyCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.healthyCalls
}

func (d *scriptedDriver) MaxConcurrency() int { return d.max }
func (d *scriptedDriver) Close() error        { return nil }

func TestDisconnectIsolation(t *testing.T) {
	tunnelErr := errors.New("transport closed")
	driver := &scriptedDriver{max: 4, dialErr: tunnelErr}
	degraded := make(chan Session, 1)
	manager := NewManager(Config{
		Guard:       egress.NewGuard(),
		AllowRules:  []db.AssetInterceptRule{testLoopbackAllow},
		HostKeys:    NewHostKeyStore(""),
		IdleTimeout: time.Hour,
		OnDegraded:  func(session Session) { degraded <- session },
	})
	t.Cleanup(manager.Shutdown)
	manager.SetDriverFactory(func(Spec) (Driver, error) { return driver, nil })
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "degrade",
		Mode: ModeSSH,
		Host: "127.0.0.1",
		Port: 22,
		User: "artex",
	}, Auth{Password: "x"})
	if err != nil {
		t.Fatalf("open scripted session: %v", err)
	}
	driver.setHealthyErr(errors.New("keepalive timeout"))
	for range DegradedFailureThreshold {
		conn, err := dialProxy(t, session, "127.0.0.1:9999")
		if err == nil {
			_ = conn.Close()
			t.Fatal("tunnel failure should reject connection")
		}
	}
	select {
	case <-degraded:
	case <-time.After(3 * time.Second):
		t.Fatal("OnDegraded was not called")
	}
	if driver.healthyCount() < 2 {
		t.Fatalf("healthy probe count = %d, want >= 2", driver.healthyCount())
	}
	stats := session.Stats()
	if !stats.Degraded || stats.ConsecutiveTunnelFailures < DegradedFailureThreshold {
		t.Fatalf("stats = %+v", stats)
	}

	healthyDriver := &scriptedDriver{max: 4, dialErr: tunnelErr, healthyErr: nil}
	degradedHealthy := make(chan Session, 1)
	managerHealthy := NewManager(Config{
		Guard:       egress.NewGuard(),
		AllowRules:  []db.AssetInterceptRule{testLoopbackAllow},
		HostKeys:    NewHostKeyStore(""),
		IdleTimeout: time.Hour,
		OnDegraded:  func(session Session) { degradedHealthy <- session },
	})
	t.Cleanup(managerHealthy.Shutdown)
	managerHealthy.SetDriverFactory(func(Spec) (Driver, error) { return healthyDriver, nil })
	healthySession, err := managerHealthy.OpenWithAuth(context.Background(), Spec{
		Name: "healthy-channel",
		Mode: ModeSSH,
		Host: "127.0.0.1",
		Port: 22,
		User: "artex",
	}, Auth{Password: "x"})
	if err != nil {
		t.Fatalf("open healthy-channel session: %v", err)
	}
	for range DegradedFailureThreshold {
		conn, err := dialProxy(t, healthySession, "127.0.0.1:9999")
		if err == nil {
			_ = conn.Close()
			t.Fatal("unreachable target should reject connection")
		}
	}
	if healthyDriver.healthyCount() < 2 {
		t.Fatalf("healthy channel probe count = %d, want >= 2", healthyDriver.healthyCount())
	}
	select {
	case s := <-degradedHealthy:
		t.Fatalf("OnDegraded should not fire when channel is healthy: %+v", s)
	default:
	}
	if healthyStats := healthySession.Stats(); healthyStats.Degraded || healthyStats.ConsecutiveTunnelFailures != 0 {
		t.Fatalf("healthy channel marked degraded: %+v", healthyStats)
	}

	refusal := &scriptedDriver{max: 4, dialErr: &connectionRefusedError{err: errors.New("refused")}}
	manager2 := NewManager(Config{Guard: egress.NewGuard(), HostKeys: NewHostKeyStore(""), IdleTimeout: time.Hour, AllowRules: []db.AssetInterceptRule{testLoopbackAllow}})
	t.Cleanup(manager2.Shutdown)
	manager2.SetDriverFactory(func(Spec) (Driver, error) { return refusal, nil })
	session2, err := manager2.OpenWithAuth(context.Background(), Spec{
		Name: "refused",
		Mode: ModeSSH,
		Host: "127.0.0.1",
		Port: 22,
		User: "artex",
	}, Auth{Password: "x"})
	if err != nil {
		t.Fatalf("open refused session: %v", err)
	}
	for range 5 {
		conn, err := dialProxy(t, session2, "127.0.0.1:9999")
		if err == nil {
			_ = conn.Close()
			t.Fatal("refused target should reject connection")
		}
	}
	if stats := session2.Stats(); stats.Degraded {
		t.Fatalf("target refusal marked degraded: %+v", stats)
	}
}

func TestPortForwardDriver(t *testing.T) {
	echo := startEchoServer(t)
	host, portText, _ := net.SplitHostPort(echo.Addr().String())
	port, _ := strconv.Atoi(portText)
	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "forward",
		Mode: ModePortForward,
		Host: host,
		Port: port,
	}, Auth{})
	if err != nil {
		t.Fatalf("open port forward: %v", err)
	}
	if session.Driver().MaxConcurrency() != 32 {
		t.Fatalf("port forward concurrency = %d", session.Driver().MaxConcurrency())
	}
	conn, err := dialProxy(t, session, echo.Addr().String())
	if err != nil {
		t.Fatalf("forward dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("fwd"))
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("forward echo: %v", err)
	}
	if string(buf) != "fwd" {
		t.Fatalf("forward echo = %q", buf)
	}
	if _, err := dialProxy(t, session, "127.0.0.1:1"); err == nil {
		t.Fatal("port forward accepted a different target")
	}
}

func TestManagerListAndClose(t *testing.T) {
	sshServer := newTestSSHServer(t, "secret", nil)
	manager := newTestManager(t)
	session := openSSHSession(t, manager, "one", "127.0.0.1", sshServer.Port(), "secret")
	_ = session
	list := manager.List()
	if len(list) != 1 || list[0].Name != "one" || list[0].Index != 1 {
		t.Fatalf("list = %+v", list)
	}
	stats, err := manager.Close("one")
	if err != nil {
		t.Fatalf("close: %v", err)
	}
	if stats.Targets == nil {
		t.Fatal("close stats missing target map")
	}
	if len(manager.List()) != 0 {
		t.Fatal("session still listed")
	}
	if _, err := manager.Close("one"); err == nil {
		t.Fatal("second close should fail")
	}
}

func TestSOCKSPolicyDenialAudited(t *testing.T) {
	echo := startEchoServer(t)
	addr := echo.Addr().(*net.TCPAddr)
	const privateNote = "audit-test-sensitive-rule-note"
	manager := NewManager(Config{TaskID: 17, BlockRules: []db.AssetInterceptRule{{
		ID: 31, Action: "block", Kind: "exact_ip", Pattern: addr.IP.String(), Note: privateNote, Enabled: true,
	}}})
	t.Cleanup(manager.Shutdown)
	session, err := manager.OpenWithAuth(t.Context(), Spec{
		Name: "policy-denial", Mode: ModePortForward, Host: addr.IP.String(), Port: addr.Port,
	}, Auth{})
	if err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(t.TempDir(), "egress.log"))
	if err != nil {
		t.Fatal(err)
	}
	previous := log.Writer()
	log.SetOutput(logFile)
	t.Cleanup(func() {
		log.SetOutput(previous)
		_ = logFile.Close()
	})

	conn, err := dialProxy(t, session, addr.String())
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "connection not allowed by ruleset") {
		t.Fatalf("expected SOCKS5 policy denial, got %v", err)
	}
	if got := session.Stats().Denied; got != 1 {
		t.Fatalf("denied = %d, want 1", got)
	}
	data, err := os.ReadFile(logFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	line := string(data)
	for _, field := range []string{"task_id=17 ", "session_id=1 ", "request_id=1 ", "reply=0x02 ", "reason=block_rule ", "rule_id=31"} {
		if !strings.Contains(line, field) {
			t.Errorf("audit missing %q", field)
		}
	}
	if strings.Contains(line, privateNote) || strings.Contains(line, session.token) || strings.Contains(line, addr.String()) {
		t.Fatal("audit includes sensitive rule text, session token or raw target")
	}
}

// newBufferingProxy emulates a reverse proxy that waits for the whole request
// body before forwarding: a chunked streaming handshake never reaches the
// bridge, while a Content-Length request does.
func newBufferingProxy(t *testing.T, upstream string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), r.Method, upstream+r.URL.RequestURI(), bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		for key, values := range r.Header {
			for _, value := range values {
				request.Header.Add(key, value)
			}
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		for key, values := range response.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		buffer := make([]byte, 32*1024)
		for {
			n, readErr := response.Body.Read(buffer)
			if n > 0 {
				if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
					break
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if readErr != nil {
				break
			}
		}
	}))
}

func TestHTTPBridgeStreamingFailsBoundedBehindBufferingProxy(t *testing.T) {
	echo := startEchoServer(t)
	token := "buffered-token-123456"
	bridge := newBridgeTestServer(t, token)
	defer bridge.server.Close()
	proxy := newBufferingProxy(t, bridge.server.URL)
	defer proxy.Close()

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "buffered",
		Mode:        ModeHTTPBridge,
		BridgeURL:   proxy.URL,
		BridgeToken: token,
		BridgeLang:  "php",
	}, Auth{})
	if err != nil {
		t.Fatalf("open bridge: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	conn, err := session.Driver().DialContext(ctx, "tcp", echo.Addr().String())
	if err == nil {
		_ = conn.Close()
		t.Fatal("streaming handshake unexpectedly succeeded behind a buffering proxy")
	}
	if ctx.Err() == nil {
		t.Fatalf("streaming handshake did not honor the caller deadline: %v", err)
	}
}

func TestHTTPBridgeOneshotSurvivesBufferingProxy(t *testing.T) {
	echo := startEchoServer(t)
	token := "oneshot-token-123456"
	bridge := newBridgeTestServer(t, token)
	defer bridge.server.Close()
	proxy := newBufferingProxy(t, bridge.server.URL)
	defer proxy.Close()

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "oneshot",
		Mode:        ModeHTTPBridge,
		BridgeURL:   proxy.URL,
		BridgeToken: token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeOneshot,
	}, Auth{})
	if err != nil {
		t.Fatalf("open bridge: %v", err)
	}
	if session.TransportMode != BridgeModeOneshot {
		t.Fatalf("transport mode = %q", session.TransportMode)
	}
	conn, err := session.Driver().DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("oneshot dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("oneshot")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	buf := make([]byte, len("oneshot"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "oneshot" {
		t.Fatalf("echo = %q", buf)
	}
}

func startPHPBridgeServer(t *testing.T, content []byte) string {
	t.Helper()
	if _, err := exec.LookPath("php"); err != nil {
		t.Skip("php unavailable")
	}
	dir := t.TempDir()
	name := "bridge.php"
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
		t.Fatalf("write bridge: %v", err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "php", "-S", addr, "-t", dir)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start php: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, dialErr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return "http://" + addr + "/" + name
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("php bridge did not start on %s", addr)
	return ""
}

func TestHTTPBridgeRealPHPOneshotBehindBufferingProxy(t *testing.T) {
	bridge, err := GenerateBridge(BridgeOptions{Lang: "php", Mode: BridgeModeOneshot})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	url := startPHPBridgeServer(t, bridge.Content)
	proxy := newBufferingProxy(t, strings.TrimSuffix(url, "/bridge.php"))
	defer proxy.Close()
	echo := startEchoServer(t)

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "php-oneshot",
		Mode:        ModeHTTPBridge,
		BridgeURL:   url,
		BridgeToken: bridge.Token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeOneshot,
	}, Auth{})
	if err != nil {
		t.Fatalf("open bridge: %v", err)
	}
	conn, err := session.Driver().DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("php-oneshot")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	buf := make([]byte, len("php-oneshot"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "php-oneshot" {
		t.Fatalf("echo = %q", buf)
	}
	if err := session.Driver().Healthy(context.Background()); err != nil {
		t.Fatalf("healthy: %v", err)
	}
	caps := session.Driver().(CapabilityReporter).Capabilities()
	if caps.HealthStatus != HealthAlive || caps.SupportsStreaming == nil || *caps.SupportsStreaming {
		t.Fatalf("oneshot capabilities = %+v", caps)
	}

	// The same buffering proxy breaks the streaming mode, and the failure must be
	// bounded by the caller's deadline rather than hanging on the proxy.
	streaming, err := GenerateBridge(BridgeOptions{Lang: "php", Mode: BridgeModeFull})
	if err != nil {
		t.Fatalf("generate streaming: %v", err)
	}
	streamURL := startPHPBridgeServer(t, streaming.Content)
	streamSession, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "php-streaming",
		Mode:        ModeHTTPBridge,
		BridgeURL:   streamURL,
		BridgeToken: streaming.Token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeFull,
	}, Auth{})
	if err != nil {
		t.Fatalf("open streaming bridge: %v", err)
	}
	if err := streamSession.Driver().Healthy(context.Background()); err != nil {
		t.Fatalf("streaming healthy: %v", err)
	}
	caps = streamSession.Driver().(CapabilityReporter).Capabilities()
	if caps.HealthStatus != HealthCapabilityUnverified || caps.SupportsStreaming != nil {
		t.Fatalf("streaming capabilities before tunnel = %+v", caps)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	badConn, err := streamSession.Driver().DialContext(ctx, "tcp", echo.Addr().String())
	if err == nil {
		_ = badConn.Close()
		t.Fatal("streaming handshake unexpectedly succeeded through the buffering proxy")
	}
	if ctx.Err() == nil {
		t.Fatalf("streaming handshake returned before the deadline: %v", err)
	}
}

func TestHTTPBridgeRemovedModesAndLanguageGuards(t *testing.T) {
	if _, err := newHTTPBridgeDriver(context.Background(), Spec{
		Mode:        ModeHTTPBridge,
		BridgeURL:   "http://127.0.0.1:1/bridge.php",
		BridgeToken: "removed-mode-token-12345",
		BridgeLang:  "php",
		BridgeMode:  "classic",
	}, nil); err == nil || !strings.Contains(err.Error(), "尚未实现") {
		t.Fatalf("classic mode was not rejected: %v", err)
	}

	half, err := newHTTPBridgeDriver(context.Background(), Spec{
		Mode:        ModeHTTPBridge,
		BridgeURL:   "http://127.0.0.1:1/bridge.php",
		BridgeToken: "half-token-12345",
		BridgeLang:  "php",
		BridgeMode:  BridgeModeHalf,
	}, nil)
	if err != nil || half.mode != BridgeModeHalf {
		t.Fatalf("half driver = %+v, %v", half, err)
	}
	_ = half.Close()

	if _, err := newHTTPBridgeDriver(context.Background(), Spec{
		Mode:        ModeHTTPBridge,
		BridgeURL:   "http://127.0.0.1:1/bridge.jsp",
		BridgeToken: "oneshot-token-12345",
		BridgeLang:  "jsp",
		BridgeMode:  BridgeModeOneshot,
	}, nil); err == nil {
		t.Fatal("oneshot must be rejected for non-php templates")
	}
	if _, err := newHTTPBridgeDriver(context.Background(), Spec{
		Mode:        ModeHTTPBridge,
		BridgeURL:   "http://127.0.0.1:1/bridge.jsp",
		BridgeToken: "half-token-12345",
		BridgeLang:  "jsp",
		BridgeMode:  BridgeModeHalf,
	}, nil); err == nil {
		t.Fatal("half must be rejected for non-php templates")
	}
}

func TestVerifyTunnelReachableTarget(t *testing.T) {
	echo := startEchoServer(t)
	token := "verify-token-123456"
	bridge := newBridgeTestServer(t, token)
	defer bridge.server.Close()

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "verify",
		Mode:        ModeHTTPBridge,
		BridgeURL:   bridge.server.URL,
		BridgeToken: token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeOneshot,
	}, Auth{})
	if err != nil {
		t.Fatalf("open bridge: %v", err)
	}
	if err := VerifyTunnel(context.Background(), session, echo.Addr().String(), 3*time.Second); err != nil {
		t.Fatalf("verify reachable target: %v", err)
	}
	caps := session.Driver().(CapabilityReporter).Capabilities()
	if caps.HealthStatus != HealthAlive || caps.SupportsStreaming == nil || *caps.SupportsStreaming {
		t.Fatalf("oneshot capabilities = %+v", caps)
	}
	if session.HealthStatus != HealthAlive || session.SupportsStreaming == nil ||
		*session.SupportsStreaming || session.HealthDetail == "" {
		t.Fatalf("session capability snapshot was not updated: %+v", session)
	}
	list := manager.List()
	if len(list) != 1 || list[0].HealthStatus != HealthAlive ||
		list[0].SupportsStreaming == nil || *list[0].SupportsStreaming {
		t.Fatalf("pivot list did not report verified capabilities: %+v", list)
	}
}

type blockingVerifyDriver struct {
	mu    sync.Mutex
	conns []net.Conn
}

func (d *blockingVerifyDriver) DialContext(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	d.mu.Lock()
	d.conns = append(d.conns, server)
	d.mu.Unlock()
	return client, nil
}

func (d *blockingVerifyDriver) Healthy(context.Context) error { return nil }
func (d *blockingVerifyDriver) MaxConcurrency() int           { return 1 }
func (d *blockingVerifyDriver) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, conn := range d.conns {
		_ = conn.Close()
	}
	d.conns = nil
	return nil
}

func TestVerifyTunnelTimesOutOnSilentTunnel(t *testing.T) {
	driver := &blockingVerifyDriver{}
	manager := NewManager(Config{Guard: egress.NewGuard(), HostKeys: NewHostKeyStore(""), IdleTimeout: time.Hour})
	t.Cleanup(manager.Shutdown)
	manager.SetDriverFactory(func(Spec) (Driver, error) { return driver, nil })
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "silent", Mode: ModeSSH, Host: "127.0.0.1", Port: 22, User: "artex",
	}, Auth{Password: "x"})
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	start := time.Now()
	err = VerifyTunnel(context.Background(), session, "10.255.255.1:80", 250*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("silent tunnel verified")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("verification exceeded its timeout: %s", elapsed)
	}
}

func TestHTTPBridgeMarkVerifiedCapabilities(t *testing.T) {
	full, err := newHTTPBridgeDriver(context.Background(), Spec{
		Mode: ModeHTTPBridge, BridgeURL: "http://127.0.0.1:1/bridge.php",
		BridgeToken: "full-verify-token-12345", BridgeLang: "php", BridgeMode: BridgeModeFull,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	full.MarkVerified(true)
	caps := full.Capabilities()
	if caps.HealthStatus != HealthAlive || caps.SupportsStreaming == nil || !*caps.SupportsStreaming {
		t.Fatalf("full capabilities = %+v", caps)
	}

	oneshot, err := newHTTPBridgeDriver(context.Background(), Spec{
		Mode: ModeHTTPBridge, BridgeURL: "http://127.0.0.1:1/bridge.php",
		BridgeToken: "oneshot-verify-token-12345", BridgeLang: "php", BridgeMode: BridgeModeOneshot,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer oneshot.Close()
	oneshot.MarkVerified(false)
	caps = oneshot.Capabilities()
	if caps.HealthStatus != HealthAlive || caps.SupportsStreaming == nil || *caps.SupportsStreaming {
		t.Fatalf("oneshot capabilities = %+v", caps)
	}
}

type closeEvent struct {
	name   string
	epoch  int64
	reason string
}

func TestCloseReportsOnClosed(t *testing.T) {
	addr := startEchoServer(t).Addr().(*net.TCPAddr)
	ledgerErr := errors.New("ledger unavailable")
	var events []closeEvent
	manager := NewManager(Config{
		IdleTimeout: time.Hour,
		OnClosed: func(name string, epoch int64, reason string) error {
			events = append(events, closeEvent{name, epoch, reason})
			if reason == "manual" {
				return ledgerErr
			}
			return nil
		},
	})
	t.Cleanup(manager.Shutdown)
	open := func(name string) *Session {
		t.Helper()
		s, err := manager.OpenWithAuth(t.Context(), Spec{Name: name, Mode: ModePortForward, Host: addr.IP.String(), Port: addr.Port}, Auth{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	one := open("one")
	if _, err := manager.Close(one.Name); !errors.Is(err, ledgerErr) {
		t.Fatalf("manual close did not report ledger failure: %v", err)
	}
	if _, ok := manager.Get(one.Name); ok {
		t.Fatal("ledger failure kept the closed session registered")
	}
	two := open("two")
	manager.CloseAll()
	three := open("three")
	manager.Shutdown()
	want := [...]closeEvent{
		{one.Name, one.StartedAt.UnixNano(), "manual"},
		{two.Name, two.StartedAt.UnixNano(), "task_suspended"},
		{three.Name, three.StartedAt.UnixNano(), "shutdown"},
	}
	if len(events) != len(want) {
		t.Fatalf("close events = %+v, want %+v", events, want)
	}
	for i, event := range want {
		if events[i] != event {
			t.Fatalf("close event = %+v, want %+v", events[i], event)
		}
	}
}

func TestReapIdleReportsOnClosed(t *testing.T) {
	addr := startEchoServer(t).Addr().(*net.TCPAddr)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	events := make(chan closeEvent, 1)
	manager := NewManager(Config{
		IdleTimeout: time.Minute,
		Now:         func() time.Time { return time.Unix(0, clock.Load()) },
		OnClosed: func(name string, epoch int64, reason string) error {
			events <- closeEvent{name, epoch, reason}
			return nil
		},
	})
	t.Cleanup(manager.Shutdown)
	session, err := manager.OpenWithAuth(t.Context(), Spec{Name: "idle", Mode: ModePortForward, Host: addr.IP.String(), Port: addr.Port}, Auth{})
	if err != nil {
		t.Fatal(err)
	}
	clock.Store(session.rt.lastUsed() + int64(2*time.Minute))
	manager.reapIdle()
	select {
	case event := <-events:
		if want := (closeEvent{session.Name, session.StartedAt.UnixNano(), CloseReasonIdleTimeout}); event != want {
			t.Fatalf("idle revocation = %+v, want %+v", event, want)
		}
	default:
		t.Fatal("idle reaper did not report revocation")
	}
	if _, ok := manager.Get(session.Name); ok {
		t.Fatal("idle session still registered")
	}
}

func TestHTTPBridgeProbeBatchObjectStates(t *testing.T) {
	var requestBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requestBody = string(body)
		if r.Header.Get(BridgeHeaderName("secret")) == "" {
			t.Error("probe request missing bridge header")
		}
		_, _ = io.WriteString(w, `{"22":"open","80":"closed","443":"timeout"}`)
	}))
	defer server.Close()
	driver := &httpBridgeDriver{
		url:    server.URL,
		token:  "secret",
		header: BridgeHeaderName("secret"),
		client: server.Client(),
	}
	states, err := driver.ProbeBatch(context.Background(), "198.51.100.10", []int{22, 80, 443})
	if err != nil {
		t.Fatalf("probe batch: %v", err)
	}
	if requestBody != "22,80,443" {
		t.Fatalf("request body = %q", requestBody)
	}
	want := map[int]string{22: netprobe.StateOpen, 80: netprobe.StateClosed, 443: netprobe.StateTimeout}
	if len(states) != len(want) {
		t.Fatalf("states = %+v", states)
	}
	for _, state := range states {
		if state.State != want[state.Port] {
			t.Fatalf("port %d state = %q, want %q", state.Port, state.State, want[state.Port])
		}
	}
}

func TestHTTPBridgeProbeBatchRejectsMissingObjectState(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"22":"open","443":"timeout"}`)
	}))
	defer server.Close()
	driver := &httpBridgeDriver{
		url:    server.URL,
		token:  "secret",
		header: BridgeHeaderName("secret"),
		client: server.Client(),
	}
	if _, err := driver.ProbeBatch(context.Background(), "198.51.100.10", []int{22, 80, 443}); err == nil {
		t.Fatal("missing port state was silently treated as closed")
	}
}

func TestHTTPBridgeProbeBatchLegacyArray(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `[22,443]`)
	}))
	defer server.Close()
	driver := &httpBridgeDriver{
		url:    server.URL,
		token:  "secret",
		header: BridgeHeaderName("secret"),
		client: server.Client(),
	}
	states, err := driver.ProbeBatch(context.Background(), "198.51.100.10", []int{22, 80, 443})
	if err != nil {
		t.Fatalf("probe batch: %v", err)
	}
	want := map[int]string{22: netprobe.StateOpen, 80: netprobe.StateClosed, 443: netprobe.StateOpen}
	if len(states) != len(want) {
		t.Fatalf("states = %+v", states)
	}
	for _, state := range states {
		if state.State != want[state.Port] {
			t.Fatalf("port %d state = %q, want %q", state.Port, state.State, want[state.Port])
		}
	}
}
