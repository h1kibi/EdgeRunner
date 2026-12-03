package pivot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type halfRefConn struct {
	up     net.Conn
	upCh   chan []byte
	downCh chan []byte
	eofCh  chan struct{}
	done   chan struct{}
	eof    sync.Once
	finish sync.Once
}

type halfRefServer struct {
	server *httptest.Server
	token  string
	header string

	mu    sync.Mutex
	conns map[string]*halfRefConn
}

func newHalfRefServer(t *testing.T, token string) *halfRefServer {
	t.Helper()
	s := &halfRefServer{token: token, header: BridgeHeaderName(token), conns: map[string]*halfRefConn{}}
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.server.Close)
	return s
}

func splitHalfTarget(target string) (hostport, connID string, ok bool) {
	index := -1
	for i := range len(target) {
		if target[i] == '\n' {
			index = i
			break
		}
	}
	if index <= 0 {
		return "", "", false
	}
	hostport, connID = target[:index], target[index+1:]
	if connID == "" {
		return "", "", false
	}
	for _, r := range connID {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return "", "", false
		}
	}
	return hostport, connID, true
}

func (s *halfRefServer) handle(w http.ResponseWriter, r *http.Request) {
	action, target, err := VerifyBridgeRequest(s.token, r.Header.Get(s.header), time.Now())
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch action {
	case "ping":
		_, _ = io.WriteString(w, `{"ok":true,"streaming":true}`)
	case "half_down":
		s.down(w, r, target)
	case "half_up":
		s.up(w, r, target)
	case "half_close":
		s.closeStream(w, target)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *halfRefServer) state(connID string) *halfRefConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[connID]
}

func (s *halfRefServer) down(w http.ResponseWriter, r *http.Request, target string) {
	hostport, connID, ok := splitHalfTarget(target)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if s.state(connID) != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	upstream, err := net.DialTimeout("tcp", hostport, 2*time.Second)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	conn := &halfRefConn{
		up: upstream, upCh: make(chan []byte, 16), downCh: make(chan []byte, 16),
		eofCh: make(chan struct{}), done: make(chan struct{}),
	}
	s.mu.Lock()
	s.conns[connID] = conn
	s.mu.Unlock()
	defer func() {
		conn.finish.Do(func() { close(conn.done) })
		s.mu.Lock()
		delete(s.conns, connID)
		s.mu.Unlock()
		_ = upstream.Close()
	}()
	go func() {
		defer close(conn.downCh)
		buffer := make([]byte, 65536)
		for {
			n, readErr := upstream.Read(buffer)
			if n > 0 {
				chunk := append([]byte(nil), buffer[:n]...)
				select {
				case conn.downCh <- chunk:
				case <-conn.done:
					return
				}
			}
			if readErr != nil {
				return
			}
		}
	}()

	header := w.Header()
	header.Set("Content-Type", "application/octet-stream")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Encoding", "identity")
	header.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	eofCh := conn.eofCh
	for {
		select {
		case chunk := <-conn.upCh:
			if _, writeErr := upstream.Write(chunk); writeErr != nil {
				return
			}
		case chunk, open := <-conn.downCh:
			if !open {
				return
			}
			if _, writeErr := w.Write(chunk); writeErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		case <-eofCh:
			if tcp, ok := upstream.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
			eofCh = nil
		case <-r.Context().Done():
			return
		}
	}
}

func (s *halfRefServer) up(w http.ResponseWriter, r *http.Request, target string) {
	_, connID, ok := splitHalfTarget(target)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	conn := s.state(connID)
	if conn == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	payload, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case conn.upCh <- payload:
	case <-conn.done:
		w.WriteHeader(http.StatusNotFound)
		return
	case <-r.Context().Done():
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]int{"accepted": len(payload)})
}

func (s *halfRefServer) closeStream(w http.ResponseWriter, target string) {
	_, connID, ok := splitHalfTarget(target)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	conn := s.state(connID)
	if conn == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	conn.eof.Do(func() { close(conn.eofCh) })
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"closed":true}`)
}

func readHalfBytes(t *testing.T, conn net.Conn, length int) []byte {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buffer := make([]byte, length)
	if _, err := io.ReadFull(conn, buffer); err != nil {
		t.Fatalf("read %d bytes: %v", length, err)
	}
	return buffer
}

func TestHTTPBridgeHalfTwoWayDeadlineAndClose(t *testing.T) {
	echo := startEchoServer(t)
	token := "half-token-123456"
	bridge := newHalfRefServer(t, token)

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "half",
		Mode:        ModeHTTPBridge,
		BridgeURL:   bridge.server.URL,
		BridgeToken: token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeHalf,
	}, Auth{})
	if err != nil {
		t.Fatalf("open half bridge: %v", err)
	}
	if err := VerifyTunnel(context.Background(), session, echo.Addr().String(), 3*time.Second); err != nil {
		t.Fatalf("verify half tunnel: %v", err)
	}
	caps := session.Driver().(CapabilityReporter).Capabilities()
	if caps.HealthStatus != HealthAlive || caps.SupportsStreaming == nil || !*caps.SupportsStreaming {
		t.Fatalf("half capabilities = %+v", caps)
	}
	conn, err := session.Driver().DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("half dial: %v", err)
	}
	first := []byte("first-round")
	if _, err := conn.Write(first); err != nil {
		t.Fatalf("write first: %v", err)
	}
	if got := readHalfBytes(t, conn, len(first)); !bytes.Equal(got, first) {
		t.Fatalf("first echo = %q", got)
	}
	second := []byte("second-round")
	if _, err := conn.Write(second); err != nil {
		t.Fatalf("write second: %v", err)
	}
	if got := readHalfBytes(t, conn, len(second)); !bytes.Equal(got, second) {
		t.Fatalf("second echo = %q", got)
	}

	// A read deadline on a fresh connection cancels the down request and reports
	// the standard deadline error.
	deadlineConn, err := session.Driver().DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("half dial deadline: %v", err)
	}
	if err := deadlineConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := deadlineConn.Read(one[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline read error = %v", err)
	}
	if err := deadlineConn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := deadlineConn.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}

	closeWriter, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("half connection does not implement CloseWrite")
	}
	if err := closeWriter.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("read after close write: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

// bridgeActionFromHeaders finds the signed action in whichever header carries
// it, so the test proxy can keep the long half_down request on its own worker.
func bridgeActionFromHeaders(r *http.Request) string {
	for _, values := range r.Header {
		for _, value := range values {
			parts := strings.Split(value, ".")
			if len(parts) != 4 {
				continue
			}
			switch parts[1] {
			case "half_down", "half_up", "half_close", "ping":
				return parts[1]
			}
		}
	}
	return ""
}

// newRoundRobinBridgeProxy keeps the long half_down request on worker 0 and
// distributes short half_up/half_close requests across the other workers, the
// way a PHP-FPM pool with several children behaves.
func newRoundRobinBridgeProxy(t *testing.T, upstreams []string) *httptest.Server {
	t.Helper()
	if len(upstreams) < 2 {
		t.Fatal("half bridge proxy needs at least two workers")
	}
	upstreams = append([]string(nil), upstreams...)
	var next atomic.Uint64
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetURL := upstreams[0]
		if bridgeActionFromHeaders(r) != "half_down" {
			pool := upstreams[1:]
			targetURL = pool[int(next.Add(1)-1)%len(pool)]
		}
		base, err := url.Parse(targetURL)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		target := base.Scheme + "://" + base.Host + r.URL.RequestURI()
		request, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		request.ContentLength = r.ContentLength
		for key, values := range r.Header {
			for _, value := range values {
				request.Header.Add(key, value)
			}
		}
		response, err := client.Do(request)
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

func TestHTTPBridgeRealPHPHalfMultiWorker(t *testing.T) {
	if _, err := exec.LookPath("php"); err != nil {
		t.Skip("php unavailable")
	}
	bridge, err := GenerateBridge(BridgeOptions{Lang: "php", Mode: BridgeModeHalf})
	if err != nil {
		t.Fatalf("generate half: %v", err)
	}
	var workers []string
	for range 3 {
		workers = append(workers, startPHPBridgeServer(t, bridge.Content))
	}
	proxy := newRoundRobinBridgeProxy(t, workers)
	defer proxy.Close()

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "php-half",
		Mode:        ModeHTTPBridge,
		BridgeURL:   proxy.URL + "/bridge.php",
		BridgeToken: bridge.Token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeHalf,
	}, Auth{})
	if err != nil {
		t.Fatalf("open php half: %v", err)
	}
	echo := startEchoServer(t)
	conn, err := session.Driver().DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("php half dial: %v", err)
	}
	defer conn.Close()
	payload := []byte("php-half-roundtrip")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("php half write: %v", err)
	}
	if got := readHalfBytes(t, conn, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("php half echo = %q", got)
	}
}

func TestHTTPBridgeHalfSurvivesBufferingProxy(t *testing.T) {
	echo := startEchoServer(t)
	token := "half-proxy-token-123456"
	bridge := newHalfRefServer(t, token)
	proxy := newBufferingProxy(t, bridge.server.URL)
	defer proxy.Close()

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "half-proxy",
		Mode:        ModeHTTPBridge,
		BridgeURL:   proxy.URL,
		BridgeToken: token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeHalf,
	}, Auth{})
	if err != nil {
		t.Fatalf("open half bridge: %v", err)
	}
	conn, err := session.Driver().DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("half dial through proxy: %v", err)
	}
	defer conn.Close()
	payload := bytes.Repeat([]byte("h"), 8192)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write through proxy: %v", err)
	}
	if got := readHalfBytes(t, conn, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("proxy roundtrip mismatch: got %d bytes", len(got))
	}
}

// A long half session must keep draining the upstream spool: once consumed bytes
// are truncated, a transfer larger than the 4 MiB queue cap still completes.
func TestHTTPBridgeRealPHPHalfSpoolDrains(t *testing.T) {
	if _, err := exec.LookPath("php"); err != nil {
		t.Skip("php unavailable")
	}
	bridge, err := GenerateBridge(BridgeOptions{Lang: "php", Mode: BridgeModeHalf})
	if err != nil {
		t.Fatalf("generate half: %v", err)
	}
	var workers []string
	for range 3 {
		workers = append(workers, startPHPBridgeServer(t, bridge.Content))
	}
	proxy := newRoundRobinBridgeProxy(t, workers)
	defer proxy.Close()

	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name:        "php-half-drain",
		Mode:        ModeHTTPBridge,
		BridgeURL:   proxy.URL + "/bridge.php",
		BridgeToken: bridge.Token,
		BridgeLang:  "php",
		BridgeMode:  BridgeModeHalf,
	}, Auth{})
	if err != nil {
		t.Fatalf("open php half: %v", err)
	}
	echo := startEchoServer(t)
	conn, err := session.Driver().DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("php half dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("z"), 4*1024*1024+64*1024)
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read %d bytes: %v", len(payload), err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write %d bytes: %v", len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("large half roundtrip mismatch")
	}
}
