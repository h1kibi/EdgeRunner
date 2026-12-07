package netprobe

import (
	"context"
	"fmt"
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

var testLoopbackRules = []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"}}

type testDriver struct {
	max    int
	delay  time.Duration
	active atomic.Int64
	peak   atomic.Int64
}

func (d *testDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	current := d.active.Add(1)
	for {
		observed := d.peak.Load()
		if current <= observed || d.peak.CompareAndSwap(observed, current) {
			break
		}
	}
	defer d.active.Add(-1)
	if d.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(d.delay):
		}
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, addr)
}

func (d *testDriver) MaxConcurrency() int { return d.max }

func TestMurmur3KnownVectors(t *testing.T) {
	if got := murmur3_32(nil, 0); got != 0 {
		t.Fatalf("empty hash = %d", got)
	}
	if got := int32(murmur3_32([]byte("foo"), 0)); got != -156908512 {
		t.Fatalf("foo hash = %d", got)
	}
	if got := int32(murmur3_32([]byte("hello"), 0)); got != 613153351 {
		t.Fatalf("hello hash = %d", got)
	}
}

func TestFaviconMMH3(t *testing.T) {
	first := FaviconMMH3([]byte("icon-bytes"))
	second := FaviconMMH3([]byte("icon-bytes"))
	if first == "" || first != second {
		t.Fatalf("favicon hash = %q / %q", first, second)
	}
	if FaviconMMH3([]byte("other")) == first {
		t.Fatal("different favicon bodies share a hash")
	}
}

func TestNetContext(t *testing.T) {
	info, err := NetContext("127.0.0.1:9")
	if err != nil {
		t.Fatalf("net context: %v", err)
	}
	if info.Hostname == "" || info.OS == "" {
		t.Fatalf("basic info = %+v", info)
	}
	if len(info.Interfaces) == 0 {
		t.Fatal("no interfaces enumerated")
	}
	if info.HostEnv != "host" && info.HostEnv != "container" {
		t.Fatalf("host env = %s", info.HostEnv)
	}
	foundLoopback := false
	for _, value := range info.Loopback {
		if value == "127.0.0.1" || value == "::1" {
			foundLoopback = true
		}
	}
	if !foundLoopback {
		t.Fatalf("loopback addresses = %v", info.Loopback)
	}
	if info.RouteSourceIP == "" {
		t.Fatalf("route source missing: %+v", info)
	}
}

func TestProbeTLSHTTPAndFavicon(t *testing.T) {
	favicon := []byte{0x00, 0x01, 0x02, 0x7f, 0x40}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(favicon)
			return
		}
		w.Header().Set("Server", "probe-test")
		_, _ = w.Write([]byte("<html><head><title>Probe &amp; Title</title></head><body>ok</body></html>"))
	}))
	defer server.Close()
	target, portText, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	port, _ := strconv.Atoi(portText)

	driver := &testDriver{max: 8}
	results, err := Probe(context.Background(), Request{
		Targets:    []string{target},
		Ports:      portText,
		TLS:        true,
		HTTPProbe:  true,
		Timeout:    3 * time.Second,
		Driver:     driver,
		Guard:      egress.NewGuard(),
		AllowRules: testLoopbackRules,
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d", len(results))
	}
	result := results[0]
	if !result.Open || result.Port != port {
		t.Fatalf("open result = %+v", result)
	}
	if result.State != StateOpen {
		t.Fatalf("state = %q, want %q", result.State, StateOpen)
	}
	if result.HTTPStatus != http.StatusOK {
		t.Fatalf("http status = %d error=%s", result.HTTPStatus, result.Error)
	}
	if result.HTTPTitle != "Probe & Title" {
		t.Fatalf("title = %q", result.HTTPTitle)
	}
	if result.Server != "probe-test" {
		t.Fatalf("server = %q", result.Server)
	}
	if result.TLSSubject == "" {
		t.Fatal("tls subject missing")
	}
	if len(result.TLSSANs) == 0 {
		t.Fatal("tls SAN list missing")
	}
	wantSANs := server.Certificate().DNSNames
	for _, want := range wantSANs {
		found := false
		for _, got := range result.TLSSANs {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("SAN %q missing from %v", want, result.TLSSANs)
		}
	}
	if result.FaviconMMH3 != FaviconMMH3(favicon) {
		t.Fatalf("favicon hash = %q", result.FaviconMMH3)
	}
}

func TestProbeBanner(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("SSH-2.0-TestBanner\r\n"))
		_ = conn.Close()
	}()
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	results, err := Probe(context.Background(), Request{
		Targets:    []string{"127.0.0.1"},
		Ports:      portText,
		Timeout:    2 * time.Second,
		Driver:     &testDriver{max: 4},
		Guard:      egress.NewGuard(),
		AllowRules: testLoopbackRules,
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !results[0].Open || !strings.Contains(results[0].Banner, "SSH-2.0-TestBanner") {
		t.Fatalf("banner = %q open=%v", results[0].Banner, results[0].Open)
	}
}

func TestProbeConcurrencyClamp(t *testing.T) {
	driver := &testDriver{max: 2, delay: 20 * time.Millisecond}
	results, err := Probe(context.Background(), Request{
		Targets:     []string{"127.0.0.1"},
		Ports:       "9100-9120",
		Concurrency: 64,
		Timeout:     500 * time.Millisecond,
		Driver:      driver,
		Guard:       egress.NewGuard(),
		AllowRules:  testLoopbackRules,
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(results) != 21 {
		t.Fatalf("results = %d", len(results))
	}
	if driver.peak.Load() > 2 {
		t.Fatalf("observed concurrency %d exceeds driver cap", driver.peak.Load())
	}
	if driver.peak.Load() == 0 {
		t.Fatal("driver was never dialed")
	}
}

func TestProbeLimits(t *testing.T) {
	driver := &testDriver{max: 8}
	guard := egress.NewGuard()
	// A single private host may use the normal per-target port limit.
	results65, err := Probe(context.Background(), Request{
		Targets: []string{"127.0.0.1"},
		Ports:   "1-65",
		Driver:  driver,
		Guard:   guard,
	})
	if err != nil {
		t.Fatalf("single-host private probe hit the multi-host cap: %v", err)
	}
	if len(results65) != 65 {
		t.Fatalf("single-host results = %d want 65", len(results65))
	}

	// Multiple private hosts still obey the bounded discovery ceiling.
	_, err = Probe(context.Background(), Request{
		Targets: []string{"10.0.0.1", "10.0.0.2"},
		Ports:   "1-65",
		Driver:  driver,
		Guard:   guard,
	})
	if err == nil || !strings.Contains(err.Error(), "64") {
		t.Fatalf("multi-host private port cap error = %v", err)
	}

	var hosts []string
	for i := 1; i <= 200; i++ {
		hosts = append(hosts, fmt.Sprintf("192.0.2.%d", i))
	}
	_, err = Probe(context.Background(), Request{
		Targets: hosts,
		Ports:   "1-600",
		Driver:  driver,
		Guard:   guard,
	})
	if err == nil || !strings.Contains(err.Error(), "拨号次数") {
		t.Fatalf("dial budget error = %v", err)
	}

	results, err := Probe(context.Background(), Request{
		Targets: []string{"127.0.0.1"},
		Ports:   "1-3",
		Guard:   guard,
	})
	if err != nil {
		t.Fatalf("direct probe returned request error: %v", err)
	}
	if len(results) == 0 || !strings.Contains(results[0].Error, "出站检查拒绝") {
		t.Fatalf("direct loopback should be denied: %+v", results)
	}
}

type batchRecordingDriver struct {
	states     map[int]string
	batchCalls int
	dials      map[string]int
}

func (d *batchRecordingDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.dials == nil {
		d.dials = map[string]int{}
	}
	d.dials[addr]++
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, addr)
}

func (d *batchRecordingDriver) MaxConcurrency() int { return 8 }

func (d *batchRecordingDriver) ProbeBatch(_ context.Context, _ string, ports []int) ([]BatchPortState, error) {
	d.batchCalls++
	out := make([]BatchPortState, 0, len(ports))
	for _, port := range ports {
		if state, ok := d.states[port]; ok {
			out = append(out, BatchPortState{Port: port, State: state})
		}
	}
	return out, nil
}

func TestProbeTwoPhaseFingerprintsOnlyOpenPorts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "phase-two")
		_, _ = w.Write([]byte("<html><head><title>Phase Two</title></head></html>"))
	}))
	defer server.Close()
	_, portText, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	openPort, _ := strconv.Atoi(portText)

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPortText, _ := net.SplitHostPort(probe.Addr().String())
	closedPort, _ := strconv.Atoi(closedPortText)
	_ = probe.Close()

	driver := &batchRecordingDriver{states: map[int]string{openPort: StateOpen, closedPort: StateClosed}}
	results, err := Probe(context.Background(), Request{
		Targets:    []string{"127.0.0.1"},
		Ports:      fmt.Sprintf("%d,%d", openPort, closedPort),
		HTTPProbe:  true,
		Timeout:    2 * time.Second,
		Driver:     driver,
		Guard:      egress.NewGuard(),
		AllowRules: testLoopbackRules,
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if driver.batchCalls != 1 {
		t.Fatalf("batch calls = %d", driver.batchCalls)
	}
	closedAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(closedPort))
	if driver.dials[closedAddr] != 0 {
		t.Fatalf("closed port was dialed during fingerprint phase: %v", driver.dials)
	}
	if driver.dials[net.JoinHostPort("127.0.0.1", strconv.Itoa(openPort))] < 1 {
		t.Fatalf("open port was not fingerprinted: %v", driver.dials)
	}
	for _, r := range results {
		if r.Port == closedPort && r.Open {
			t.Fatalf("closed port reported open: %+v", r)
		}
		if r.Port == openPort {
			if !r.Open || r.HTTPTitle != "Phase Two" || r.Server != "phase-two" {
				t.Fatalf("open port fingerprint = %+v", r)
			}
		}
	}
}

func TestProbeMarksPolicyDeniedPorts(t *testing.T) {
	guard := egress.NewGuard()
	driver := &batchRecordingDriver{states: map[int]string{}}
	batch, err := Probe(context.Background(), Request{
		Targets: []string{"10.0.0.5"},
		Ports:   "80,443",
		Driver:  driver,
		Guard:   guard,
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(batch) != 2 {
		t.Fatalf("results = %d, want 2", len(batch))
	}
	for _, r := range batch {
		if !r.Denied || r.Open || !strings.Contains(r.Error, "出站检查拒绝") {
			t.Fatalf("denied result not marked: %+v", r)
		}
		if r.State != StateDeniedByPolicy {
			t.Fatalf("denied state = %q, want %q", r.State, StateDeniedByPolicy)
		}
	}
	if driver.batchCalls != 0 {
		t.Fatalf("batch probe ran despite every port being denied: %d calls", driver.batchCalls)
	}

	single, err := Probe(context.Background(), Request{
		Targets: []string{"10.0.0.5"},
		Ports:   "8080",
		Driver:  driver,
		Guard:   guard,
	})
	if err != nil {
		t.Fatalf("single probe: %v", err)
	}
	if len(single) != 1 || !single[0].Denied || single[0].Open {
		t.Fatalf("single denied result not marked: %+v", single)
	}
	if len(driver.dials) != 0 {
		t.Fatalf("denied port reached the driver: %v", driver.dials)
	}
}

// A refused loopback port is a definite "closed"; a packet that is silently
// dropped (an unroutable TEST-NET address with a short deadline) is "timeout".
// The distinction keeps a policy block, a closed port and a dead host from
// collapsing into the same result.
func TestProbeStatesClassifyClosedAndTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()

	closed, err := Probe(context.Background(), Request{
		Targets:    []string{"127.0.0.1"},
		Ports:      strconv.Itoa(addr.Port),
		Timeout:    time.Second,
		Driver:     &testDriver{max: 2},
		Guard:      egress.NewGuard(),
		AllowRules: testLoopbackRules,
	})
	if err != nil {
		t.Fatalf("closed probe: %v", err)
	}
	if len(closed) != 1 || closed[0].State != StateClosed || closed[0].Open {
		t.Fatalf("closed result = %+v", closed)
	}

	timeout, err := Probe(context.Background(), Request{
		Targets: []string{"192.0.2.1"},
		Ports:   "81",
		Timeout: 150 * time.Millisecond,
		Driver:  &testDriver{max: 1},
		Guard:   egress.NewGuard(),
	})
	if err != nil {
		t.Fatalf("timeout probe: %v", err)
	}
	if len(timeout) != 1 || timeout[0].Open {
		t.Fatalf("timeout result = %+v", timeout)
	}
	if timeout[0].State != StateTimeout && timeout[0].State != StateClosed {
		t.Fatalf("unexpected timeout classification: %+v", timeout[0])
	}
}

func TestProbeBatchReportsPortStates(t *testing.T) {
	driver := &batchRecordingDriver{states: map[int]string{
		22:   StateOpen,
		80:   StateClosed,
		443:  StateTimeout,
		8080: StateClosed,
	}}
	results, err := Probe(context.Background(), Request{
		Targets: []string{"198.51.100.10"},
		Ports:   "22,80,443,8080",
		Driver:  driver,
		Guard:   egress.NewGuard(),
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if driver.batchCalls != 1 {
		t.Fatalf("batch calls = %d, want 1", driver.batchCalls)
	}
	byPort := make(map[int]Result, len(results))
	for _, result := range results {
		byPort[result.Port] = result
	}
	want := map[int]string{
		22:   StateOpen,
		80:   StateClosed,
		443:  StateTimeout,
		8080: StateClosed,
	}
	for port, state := range want {
		result, ok := byPort[port]
		if !ok {
			t.Fatalf("missing result for port %d", port)
		}
		if result.State != state {
			t.Fatalf("port %d state = %q, want %q", port, result.State, state)
		}
		if result.Open != (state == StateOpen) {
			t.Fatalf("port %d open = %v, state %q", port, result.Open, state)
		}
	}
}

func TestProbeBatchFallsBackWhenAStateIsMissing(t *testing.T) {
	driver := &batchRecordingDriver{states: map[int]string{
		22: StateOpen,
	}}
	p := &prober{req: Request{Guard: egress.NewGuard()}, timeout: time.Millisecond}
	if _, ok := p.probeBatch(context.Background(), []string{"198.51.100.10"}, []int{22, 80}, driver); ok {
		t.Fatal("incomplete batch response was accepted")
	}
	if len(driver.dials) != 0 {
		t.Fatalf("fallback unexpectedly dialed during probeBatch: %v", driver.dials)
	}
}

func TestProbeBatchMixedStatesAndDeniedHost(t *testing.T) {
	driver := &batchRecordingDriver{states: map[int]string{
		22:  StateOpen,
		80:  StateClosed,
		443: StateTimeout,
	}}
	results, err := Probe(context.Background(), Request{
		Targets: []string{"198.51.100.10", "10.0.0.5"},
		Ports:   "22,80,443",
		Driver:  driver,
		Guard:   egress.NewGuard(),
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if driver.batchCalls != 1 {
		t.Fatalf("batch calls = %d, want 1 for the authorized host", driver.batchCalls)
	}
	want := map[int]string{22: StateOpen, 80: StateClosed, 443: StateTimeout}
	for _, result := range results {
		if result.Target == "10.0.0.5" {
			if !result.Denied || result.State != StateDeniedByPolicy || result.Error == "" {
				t.Fatalf("denied host result = %+v", result)
			}
			continue
		}
		if result.State != want[result.Port] {
			t.Fatalf("authorized host port %d state = %q, want %q", result.Port, result.State, want[result.Port])
		}
	}
}
