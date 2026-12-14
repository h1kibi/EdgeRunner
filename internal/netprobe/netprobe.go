// Package netprobe 提供本机网络环境枚举与有界 TCP/TLS/HTTP 探测。
package netprobe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

const (
	// MaxHosts 是单轮探测展开后的地址上限。
	MaxHosts = 256
	// MaxPorts 是单轮探测的端口上限。
	MaxPorts = 1024
	// MaxPrivatePorts 是私网自动发现时的端口上限。
	MaxPrivatePorts = 64
	// MaxDials 是单轮探测实际拨号次数上限。
	MaxDials = 100000
	// DefaultConcurrency 是未指定并发时的默认值。
	DefaultConcurrency = 128
	// DefaultBannerBytes 是横幅读取的默认字节数。
	DefaultBannerBytes = 256
	// MaxBannerBytes 是横幅读取的字节上限。
	MaxBannerBytes = 4096

	defaultTimeout = 3 * time.Second
	maxHTTPBody    = 1 << 20
)

// Driver 描述探测所用的拨号通道。
type Driver interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	MaxConcurrency() int
}

// BatchPortState 是批量探测返回的单个端口状态。
type BatchPortState struct {
	Port  int    `json:"port"`
	State string `json:"state"`
}

// BatchProber 是桥接模板批量探测扩展，为每个请求端口返回显式状态。
type BatchProber interface {
	ProbeBatch(ctx context.Context, host string, ports []int) ([]BatchPortState, error)
}

// Request 保存一次探测的输入。
type Request struct {
	Targets     []string
	Ports       string
	Concurrency int
	Timeout     time.Duration
	TimeoutMS   int
	BannerBytes int
	HTTPProbe   bool
	TLS         bool

	Driver Driver
	Guard  *egress.Guard

	TaskID             int64
	BlockRules         []db.AssetInterceptRule
	AllowRules         []db.AssetInterceptRule
	AutoPivotScope     bool
	PivotCloudMetadata bool
	AllowBoundedProbe  bool
}

// 端口探测状态。denied_by_policy 表示出站策略拒绝，探测并未执行。
const (
	StateOpen           = "open"
	StateClosed         = "closed"
	StateTimeout        = "timeout"
	StateDeniedByPolicy = "denied_by_policy"
)

// Result 是单个目标与端口的结构化探测结果。
type Result struct {
	Target      string   `json:"target"`
	Port        int      `json:"port"`
	State       string   `json:"state"`
	Open        bool     `json:"open"`
	Denied      bool     `json:"denied,omitempty"`
	ConnectMS   int64    `json:"connect_ms,omitempty"`
	Banner      string   `json:"banner,omitempty"`
	Protocol    string   `json:"protocol,omitempty"`
	TLSSubject  string   `json:"tls_subject,omitempty"`
	TLSSANs     []string `json:"tls_sans,omitempty"`
	HTTPStatus  int      `json:"http_status,omitempty"`
	HTTPTitle   string   `json:"http_title,omitempty"`
	Server      string   `json:"server,omitempty"`
	FaviconMMH3 string   `json:"favicon_mmh3,omitempty"`
	Error       string   `json:"error,omitempty"`
}

var (
	titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	tagPattern   = regexp.MustCompile(`(?s)<[^>]*>`)
)

// Probe 执行有界探测。私网自动发现时端口上限为 64，地址上限为 256。
func Probe(ctx context.Context, req Request) ([]Result, error) {
	hosts, privateScope, err := expandTargets(req.Targets)
	if err != nil {
		return nil, err
	}
	ports, err := parsePorts(req.Ports)
	if err != nil {
		return nil, err
	}
	// The 64-port ceiling exists for subnet discovery across many hosts. A single
	// host can still be swept within the normal per-target limit.
	if privateScope && len(hosts) > 1 && len(ports) > MaxPrivatePorts {
		return nil, fmt.Errorf("私网多主机发现最多探测 %d 个端口，实际 %d", MaxPrivatePorts, len(ports))
	}
	if len(ports) == 0 {
		return nil, errors.New("探测端口列表为空")
	}
	if len(ports) > MaxPorts {
		return nil, fmt.Errorf("探测端口最多 %d 个，实际 %d", MaxPorts, len(ports))
	}
	if int64(len(hosts))*int64(len(ports)) > MaxDials {
		return nil, fmt.Errorf("拨号次数超过上限 %d", MaxDials)
	}
	if req.Guard == nil {
		return nil, errors.New("探测缺少出站保护实例")
	}

	timeout := req.Timeout
	if timeout <= 0 && req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	bannerBytes := req.BannerBytes
	if bannerBytes <= 0 {
		bannerBytes = DefaultBannerBytes
	}
	if bannerBytes > MaxBannerBytes {
		bannerBytes = MaxBannerBytes
	}
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	if req.Driver != nil && req.Driver.MaxConcurrency() > 0 && concurrency > req.Driver.MaxConcurrency() {
		concurrency = req.Driver.MaxConcurrency()
	}
	if concurrency > len(hosts)*len(ports) {
		concurrency = len(hosts) * len(ports)
	}
	if concurrency < 1 {
		concurrency = 1
	}

	p := &prober{
		req:        req,
		timeout:    timeout,
		bannerSize: bannerBytes,
	}

	if batch, ok := req.Driver.(BatchProber); ok && len(ports) > 1 {
		if results, ok := p.probeBatch(ctx, hosts, ports, batch); ok {
			if !req.HTTPProbe && !req.TLS {
				return results, nil
			}
			// Two-phase: the batch already found the open ports; only those get a
			// second dial for HTTP/TLS fingerprints, never the closed ones.
			return p.fingerprintOpen(ctx, results), nil
		}
	}

	jobs := make(chan job)
	results := make([]Result, len(hosts)*len(ports))
	var wg sync.WaitGroup
	workers := concurrency
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				results[item.index] = p.probeOne(ctx, item.host, item.port)
			}
		}()
	}
	position := 0
	for _, host := range hosts {
		for _, port := range ports {
			select {
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return results, ctx.Err()
			case jobs <- job{host: host, port: port, index: position}:
				position++
			}
		}
	}
	close(jobs)
	wg.Wait()
	return results, nil
}

type job struct {
	host  string
	port  int
	index int
}

type prober struct {
	req        Request
	timeout    time.Duration
	bannerSize int
	dials      atomic.Int64
}

// fingerprintOpen re-dials only the ports the batch reported open so HTTP/TLS
// fingerprinting never pays for closed ports.
func (p *prober) fingerprintOpen(ctx context.Context, results []Result) []Result {
	out := make([]Result, len(results))
	for i, r := range results {
		if !r.Open || ctx.Err() != nil {
			out[i] = r
			continue
		}
		probed := p.probeOne(ctx, r.Target, r.Port)
		probed.Open = true // the batch proved reachability; keep it even if the second dial raced
		probed.State = StateOpen
		out[i] = probed
	}
	return out
}

func (p *prober) probeBatch(ctx context.Context, hosts []string, ports []int, batch BatchProber) ([]Result, bool) {
	results := make([]Result, 0, len(hosts)*len(ports))
	for _, host := range hosts {
		states := make(map[int]string, len(ports))
		denied := make(map[int]string)
		allowed := make([]int, 0, len(ports))
		for _, port := range ports {
			if err := p.checkGuard(ctx, host, port); err != nil {
				denied[port] = err.Error()
				continue
			}
			allowed = append(allowed, port)
		}
		for start := 0; start < len(allowed); start += 32 {
			end := start + 32
			if end > len(allowed) {
				end = len(allowed)
			}
			chunk := allowed[start:end]
			if p.dials.Add(int64(len(chunk))) > MaxDials {
				p.dials.Add(-int64(len(chunk)))
				return nil, false
			}
			batchStates, err := batch.ProbeBatch(ctx, host, chunk)
			if err != nil {
				return nil, false
			}
			for _, item := range batchStates {
				switch item.State {
				case StateOpen, StateClosed, StateTimeout:
					states[item.Port] = item.State
				default:
					return nil, false
				}
			}
			for _, port := range chunk {
				if _, ok := states[port]; !ok {
					return nil, false
				}
			}
		}
		for _, port := range ports {
			result := Result{Target: host, Port: port, State: StateClosed}
			switch states[port] {
			case StateOpen:
				result.Open = true
				result.State = StateOpen
			case StateTimeout:
				result.State = StateTimeout
			}
			if reason, ok := denied[port]; ok {
				result.Denied = true
				result.State = StateDeniedByPolicy
				result.Error = reason
			}
			results = append(results, result)
		}
	}
	return results, true
}

func (p *prober) probeOne(ctx context.Context, host string, port int) Result {
	result := Result{Target: host, Port: port, State: StateClosed}
	if err := p.checkGuard(ctx, host, port); err != nil {
		result.Denied = true
		result.State = StateDeniedByPolicy
		result.Error = err.Error()
		return result
	}
	dialCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	start := time.Now()
	conn, err := p.dial(dialCtx, host, port)
	if err != nil {
		result.State = classifyDialState(err)
		result.Error = err.Error()
		return result
	}
	result.Open = true
	result.State = StateOpen
	result.ConnectMS = time.Since(start).Milliseconds()
	if protocol, banner, ok := identifyWindowsService(conn, port, p.timeout); ok {
		result.Protocol = protocol
		result.Banner = banner
	} else {
		result.Banner = readBanner(conn, p.bannerSize, p.timeout)
	}
	_ = conn.Close()

	tlsOK := false
	if p.req.TLS {
		subject, sans, tlsConn, tlsErr := p.tlsProbe(ctx, host, port)
		if tlsErr == nil {
			tlsOK = true
			result.TLSSubject = subject
			result.TLSSANs = sans
			if p.req.HTTPProbe {
				status, title, server, _ := readHTTPResponse(tlsConn, host, p.timeout)
				result.HTTPStatus = status
				result.HTTPTitle = title
				result.Server = server
			}
			_ = tlsConn.Close()
		}
	}
	if p.req.HTTPProbe && result.HTTPStatus == 0 {
		status, title, server, err := p.fetchHTTP(ctx, host, port, tlsOK, "/", "")
		if err == nil {
			result.HTTPStatus = status
			result.HTTPTitle = title
			result.Server = server
		}
	}
	if p.req.HTTPProbe && result.HTTPStatus > 0 {
		if body, err := p.fetchBody(ctx, host, port, tlsOK, "/favicon.ico"); err == nil && len(body) > 0 {
			result.FaviconMMH3 = FaviconMMH3(body)
		}
	}
	return result
}

// guardRequest builds the policy input shared by the pre-dial check and the
// address check that runs just before the socket is opened.
func (p *prober) guardRequest(host string, port int) egress.CheckRequest {
	mode := egress.ModeDirect
	// A custom dialer means a pivot when the probe belongs to a task or carries
	// an explicit allow rule. A bare task-less probe uses direct policy, which
	// keeps private targets fail-closed instead of treating them as authorized.
	if p.req.Driver != nil && (p.req.TaskID > 0 || len(p.req.AllowRules) > 0) {
		mode = egress.ModePivot
	}
	return egress.CheckRequest{
		Mode:               mode,
		TaskID:             p.req.TaskID,
		Host:               host,
		Port:               port,
		BlockRules:         p.req.BlockRules,
		AllowRules:         p.req.AllowRules,
		AutoPivotScope:     p.req.AutoPivotScope,
		PivotCloudMetadata: p.req.PivotCloudMetadata,
		AllowBoundedProbe:  p.req.AllowBoundedProbe,
	}
}

func (p *prober) checkGuard(ctx context.Context, host string, port int) error {
	// Direct probes resolve locally and are checked against those addresses. A
	// pivot-side name would be resolved by the remote endpoint, so ResolveAndCheck
	// refuses it instead of reporting an address policy that was never evaluated.
	decision, _ := p.req.Guard.ResolveAndCheck(ctx, p.guardRequest(host, port))
	if !decision.Allowed {
		return fmt.Errorf("出站检查拒绝：%s", decision.Reason)
	}
	paced, err := p.req.Guard.Wait(ctx, p.req.TaskID)
	if err != nil {
		return err
	}
	if paced {
		decision, _ = p.req.Guard.ResolveAndCheck(ctx, p.guardRequest(host, port))
		if !decision.Allowed {
			return fmt.Errorf("限速等待后出站复核拒绝：%s", decision.Reason)
		}
	}
	return nil
}

// classifyDialState distinguishes a refused port (closed) from a silent/dropped
// packet (timeout). Any other dial failure is reported as closed: the port did
// not accept a connection, and the concrete error stays in Result.Error.
func classifyDialState(err error) string {
	if err == nil {
		return StateOpen
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StateTimeout
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded") {
		return StateTimeout
	}
	return StateClosed
}

func (p *prober) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	if err := p.checkGuard(ctx, host, port); err != nil {
		return nil, err
	}
	if p.dials.Add(1) > MaxDials {
		return nil, fmt.Errorf("拨号次数超过上限 %d", MaxDials)
	}
	portText := strconv.Itoa(port)
	if p.req.Driver != nil {
		// The pre-dial check already refused a name that the remote would resolve.
		// A name that passed the direct check is resolved here too, so the tunnel
		// receives the checked address instead of resolving it remotely.
		if _, literal := egress.NormalizeIP(host); literal {
			return p.req.Driver.DialContext(ctx, "tcp", net.JoinHostPort(host, portText))
		}
		ips, err := p.req.Guard.ResolveHost(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := p.req.Driver.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), portText))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("目标 %s 没有可拨号地址", host)
		}
		return nil, lastErr
	}
	// Resolve once, check the exact addresses, then dial those addresses. A
	// second DNS answer after the policy check cannot redirect the socket.
	ips, err := p.req.Guard.ResolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	req := p.guardRequest(host, port)
	req.Mode = egress.ModeDirect
	req.ResolvedIPs = ips
	decision, checked := p.req.Guard.ResolveAndCheck(ctx, req)
	if !decision.Allowed {
		return nil, fmt.Errorf("出站检查拒绝：%s", decision.Reason)
	}
	if len(checked) == 0 {
		checked = ips
	}
	var lastErr error
	for _, ip := range checked {
		var dialer net.Dialer
		conn, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), portText))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("目标 %s 没有可拨号地址", host)
	}
	return nil, lastErr
}

func (p *prober) tlsProbe(ctx context.Context, host string, port int) (string, []string, *tls.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	raw, err := p.dial(dialCtx, host, port)
	if err != nil {
		return "", nil, nil, err
	}
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err := conn.HandshakeContext(dialCtx); err != nil {
		_ = raw.Close()
		return "", nil, nil, err
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = conn.Close()
		return "", nil, nil, errors.New("TLS 对端未提供证书")
	}
	cert := state.PeerCertificates[0]
	sans := append([]string(nil), cert.DNSNames...)
	return cert.Subject.String(), sans, conn, nil
}

func (p *prober) fetchHTTP(ctx context.Context, host string, port int, useTLS bool, path, method string) (int, string, string, error) {
	body, status, header, err := p.fetch(ctx, host, port, useTLS, path, method)
	if err != nil {
		return 0, "", "", err
	}
	title := extractTitle(body)
	server := ""
	if header != nil {
		server = header.Get("Server")
	}
	return status, title, server, nil
}

func (p *prober) fetchBody(ctx context.Context, host string, port int, useTLS bool, path string) ([]byte, error) {
	body, _, _, err := p.fetch(ctx, host, port, useTLS, path, http.MethodGet)
	return body, err
}

func (p *prober) fetch(ctx context.Context, host string, port int, useTLS bool, path, method string) ([]byte, int, http.Header, error) {
	if method == "" {
		method = http.MethodGet
	}
	dialCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	raw, err := p.dial(dialCtx, host, port)
	if err != nil {
		return nil, 0, nil, err
	}
	defer raw.Close()
	conn := raw
	if useTLS {
		tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			return nil, 0, nil, err
		}
		conn = tlsConn
	}
	request := method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	_ = conn.SetDeadline(time.Now().Add(p.timeout))
	if _, err := io.WriteString(conn, request); err != nil {
		return nil, 0, nil, err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		return nil, 0, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxHTTPBody))
	if err != nil {
		return body, response.StatusCode, response.Header, err
	}
	return body, response.StatusCode, response.Header, nil
}

func readBanner(conn net.Conn, limit int, timeout time.Duration) string {
	if limit <= 0 {
		return ""
	}
	deadline := time.Now().Add(timeout)
	if deadline.Sub(time.Now()) > time.Second {
		deadline = time.Now().Add(time.Second)
	}
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, limit)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	return sanitizeBanner(buf[:n])
}

func sanitizeBanner(data []byte) string {
	var builder strings.Builder
	for _, b := range data {
		switch {
		case b == '\n' || b == '\r' || b == '\t':
			builder.WriteByte(b)
		case b >= 0x20 && b < 0x7f:
			builder.WriteByte(b)
		default:
			builder.WriteByte('.')
		}
	}
	return strings.TrimSpace(builder.String())
}

// identifyWindowsService recognizes RDP (3389) and the MSRPC endpoint mapper
// (135) through their real handshake, not a guessed port label. Both exchanges
// run on the already-authorized connection from probeOne; no extra dial is made.
func identifyWindowsService(conn net.Conn, port int, timeout time.Duration) (string, string, bool) {
	switch port {
	case 3389:
		return identifyRDPService(conn, timeout)
	case 135:
		return identifyMSRPCService(conn, timeout)
	}
	return "", "", false
}

// rdpNegotiationRequest is an X.224 Connection Request with an RDP Negotiation
// Request for TLS/standard RDP security. The response proves the peer speaks
// TPKT/X.224 RDP; it does not authenticate or start a session.
func identifyRDPService(conn net.Conn, timeout time.Duration) (string, string, bool) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	request := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT: version3, length19
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 Connection Request
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP Negotiation Request
	}
	if _, err := conn.Write(request); err != nil {
		return "", "", false
	}
	body, err := readTPKT(conn, MaxBannerBytes)
	if err != nil || len(body) < 2 || body[1] != 0xd0 { //0xd0 = X.224 Connection Confirm
		return "", "", false
	}
	banner := sanitizeBanner(body)
	if banner == "" {
		banner = fmt.Sprintf("RDP TPKT协商响应（%d字节）", len(body))
	}
	return "rdp", banner, true
}

// identifyMSRPCService performs the COTP connect plus a DCE/RPC bind for the
// endpoint-mapper interface. A bind_ack proves the port is the MSRPC endpoint
// mapper used by WMI/DCOM; no WMI query or activation is attempted.
func identifyMSRPCService(conn net.Conn, timeout time.Duration) (string, string, bool) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	cotpRequest := []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00}
	if _, err := conn.Write(cotpRequest); err != nil {
		return "", "", false
	}
	cotp, err := readTPKT(conn, MaxBannerBytes)
	if err != nil || len(cotp) < 2 || cotp[1] != 0xd0 { //0xd0 = COTP Connection Confirm
		return "", "", false
	}
	if _, err := conn.Write(dceEndpointMapperBind()); err != nil {
		return "", "", false
	}
	bind, err := readTPKT(conn, MaxBannerBytes)
	if err != nil || len(bind) < 3 || bind[0] != 5 {
		return "", "", false
	}
	//0x0c = bind_ack,0x0d = bind_nak. A bind_nak still proves DCE/RPC.
	if bind[2] != 0x0c && bind[2] != 0x0d {
		return "", "", false
	}
	banner := sanitizeBanner(bind)
	if banner == "" {
		banner = fmt.Sprintf("DCE/RPC endpoint mapper bind响应（%d字节）", len(bind))
	}
	return "wmi", banner, true
}

// readTPKT reads one TPKT frame and returns its payload (the bytes after the
// four-byte TPKT header).
func readTPKT(conn net.Conn, limit int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 0x03 {
		return nil, fmt.Errorf("not a TPKT frame")
	}
	length := int(header[2])<<8 | int(header[3])
	if length < 4 || length > limit {
		return nil, fmt.Errorf("invalid TPKT length %d", length)
	}
	body := make([]byte, length-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

// dceEndpointMapperBind builds a DCE/RPC bind for the endpoint mapper interface
// (e1af8308-5d1f-11c9-91a4-08002b14a0fa v3.0) with the NDR32 transfer syntax.
func dceEndpointMapperBind() []byte {
	abstractSyntax := []byte{
		0x08, 0x83, 0xaf, 0xe1, // data1
		0x1f, 0x5d, // data2
		0xc9, 0x11, // data3
		0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa, // data4
		0x03, 0x00, 0x00, 0x00, // version3.0
	}
	transferSyntax := []byte{
		0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
		0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
		0x02, 0x00, 0x00, 0x00, // NDR32 version2.0
	}
	const headerLen, bindBodyLen, contextItemLen = 16, 12, 44
	total := headerLen + bindBodyLen + contextItemLen
	pdu := make([]byte, total)
	pdu[0] = 5    // version
	pdu[1] = 0    // minor version
	pdu[2] = 0x0b // bind
	pdu[3] = 0x03 // first + last fragment
	pdu[4] = 0x10 // little-endian data representation
	pdu[8] = byte(total)
	pdu[9] = byte(total >> 8)
	pdu[10] = 0 // auth length
	pdu[11] = 0
	pdu[12] = 1 // call id =1
	body := pdu[headerLen:]
	body[0], body[1] = 0xb8, 0x10 // max xmit fragment4280
	body[2], body[3] = 0xb8, 0x10 // max recv fragment4280
	body[8] = 1                   // one presentation context
	context := pdu[headerLen+bindBodyLen:]
	context[2], context[3] = 1, 0 // one transfer syntax
	copy(context[4:], abstractSyntax)
	copy(context[4+len(abstractSyntax):], transferSyntax)
	tpkt := make([]byte, 4+total)
	tpkt[0] = 3
	tpkt[2] = byte(len(tpkt) >> 8)
	tpkt[3] = byte(len(tpkt))
	copy(tpkt[4:], pdu)
	return tpkt
}

func readHTTPResponse(conn net.Conn, host string, timeout time.Duration) (int, string, string, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	request := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		return 0, "", "", err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, "", "", err
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, maxHTTPBody))
	return response.StatusCode, extractTitle(body), response.Header.Get("Server"), nil
}

func extractTitle(body []byte) string {
	match := titlePattern.FindSubmatch(body)
	if len(match) < 2 {
		return ""
	}
	text := html.UnescapeString(string(match[1]))
	text = tagPattern.ReplaceAllString(text, " ")
	return strings.Join(strings.Fields(text), " ")
}

// FaviconMMH3 按 Shodan 口径计算图标的 MurmurHash3 值。
func FaviconMMH3(body []byte) string {
	encoded := base64.StdEncoding.EncodeToString(body)
	var builder strings.Builder
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		builder.WriteString(encoded[i:end])
		builder.WriteByte('\n')
	}
	hash := murmur3_32([]byte(builder.String()), 0)
	return strconv.FormatInt(int64(int32(hash)), 10)
}

func expandTargets(targets []string) ([]string, bool, error) {
	if len(targets) == 0 {
		return nil, false, errors.New("探测目标为空")
	}
	out := make([]string, 0, len(targets))
	private := false
	for _, raw := range targets {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(value); err == nil {
			ips, err := expandCIDR(network, MaxHosts-len(out))
			if err != nil {
				return nil, false, err
			}
			for _, ip := range ips {
				parsed := net.ParseIP(ip)
				if egress.IsPrivateOrSharedIP(parsed) || parsed.IsLoopback() {
					private = true
				}
				out = append(out, ip)
			}
			continue
		}
		if ip := net.ParseIP(value); ip != nil {
			if egress.IsPrivateOrSharedIP(ip) || ip.IsLoopback() {
				private = true
			}
			out = append(out, ip.String())
			continue
		}
		out = append(out, value)
	}
	seen := make(map[string]struct{}, len(out))
	unique := out[:0]
	for _, host := range out {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}
	if len(unique) == 0 {
		return nil, false, errors.New("探测目标为空")
	}
	if len(unique) > MaxHosts {
		return nil, false, fmt.Errorf("探测地址最多 %d 个，实际 %d", MaxHosts, len(unique))
	}
	return unique, private, nil
}

func expandCIDR(network *net.IPNet, budget int) ([]string, error) {
	ones, bits := network.Mask.Size()
	if bits == 32 && ones < 24 {
		return nil, fmt.Errorf("IPv4 网段 %s 过大，请改用 /24 及更小的网段", network.String())
	}
	if bits == 128 && ones < 120 {
		return nil, fmt.Errorf("IPv6 网段 %s 过大，请改用 /120 及更小的网段", network.String())
	}
	var out []string
	ip := append(net.IP(nil), network.IP...)
	for network.Contains(ip) {
		if len(out) >= budget {
			return nil, fmt.Errorf("网段展开超过地址上限 %d", MaxHosts)
		}
		out = append(out, ip.String())
		incrementIP(ip)
	}
	return out, nil
}

func incrementIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}

// ParsePorts 暴露端口表达式解析，供需要在调用 Probe 前分片的大范围单主机探测使用。
func ParsePorts(spec string) ([]int, error) {
	return parsePorts(spec)
}

func parsePorts(spec string) ([]int, error) {
	value := strings.TrimSpace(spec)
	if value == "" {
		return nil, errors.New("端口列表为空")
	}
	seen := make(map[int]struct{})
	var ports []int
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, errStart := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, errEnd := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if errStart != nil || errEnd != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("端口范围无效：%s", part)
			}
			for port := start; port <= end; port++ {
				if _, ok := seen[port]; ok {
					continue
				}
				seen[port] = struct{}{}
				ports = append(ports, port)
			}
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("端口无效：%s", part)
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil, errors.New("端口列表为空")
	}
	return ports, nil
}

// InterfaceInfo 描述一块本机网卡。
type InterfaceInfo struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MTU       int      `json:"mtu"`
	Flags     string   `json:"flags"`
	Up        bool     `json:"up"`
	Loopback  bool     `json:"loopback"`
	Virtual   bool     `json:"virtual"`
	MAC       string   `json:"mac,omitempty"`
	Addresses []string `json:"addresses"`
	CIDRs     []string `json:"cidrs"`
}

// NetContextInfo 是本机网络环境快照。
type NetContextInfo struct {
	Hostname       string          `json:"hostname"`
	OS             string          `json:"os"`
	Container      string          `json:"container"`
	HostEnv        string          `json:"host_env"`
	Interfaces     []InterfaceInfo `json:"interfaces"`
	Loopback       []string        `json:"loopback"`
	Virtual        []string        `json:"virtual"`
	RouteSourceIP  string          `json:"route_source_ip,omitempty"`
	RouteInterface string          `json:"route_interface,omitempty"`
	TargetHint     string          `json:"target_hint,omitempty"`
}

var virtualPrefixes = []string{
	"docker", "veth", "br-", "virbr", "vmnet", "vboxnet", "vethernet",
	"tun", "tap", "utun", "wg", "zt", "tailscale", "flannel", "cni",
	"lxc", "lxd", "podman", "hyper-v", "loopback",
}

func isVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range virtualPrefixes {
		if strings.HasPrefix(lower, prefix) || strings.Contains(lower, prefix) {
			return true
		}
	}
	return false
}

// NetContext 枚举本机网卡、地址、容器形态与到 targetHint 的路由源地址。
func NetContext(targetHint string) (NetContextInfo, error) {
	info := NetContextInfo{OS: runtime.GOOS, TargetHint: targetHint}
	info.Hostname, _ = os.Hostname()
	info.Container = detectContainer()
	if info.Container == "none" {
		info.HostEnv = "host"
	} else {
		info.HostEnv = "container"
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return info, fmt.Errorf("枚举网卡失败：%w", err)
	}
	for _, item := range interfaces {
		entry := InterfaceInfo{
			Name:     item.Name,
			Index:    item.Index,
			MTU:      item.MTU,
			Flags:    item.Flags.String(),
			Up:       item.Flags&net.FlagUp != 0,
			Loopback: item.Flags&net.FlagLoopback != 0,
			Virtual:  isVirtualInterface(item.Name),
			MAC:      item.HardwareAddr.String(),
		}
		addrs, err := item.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			switch value := addr.(type) {
			case *net.IPNet:
				entry.Addresses = append(entry.Addresses, value.IP.String())
				entry.CIDRs = append(entry.CIDRs, value.String())
				if value.IP.IsLoopback() {
					info.Loopback = append(info.Loopback, value.IP.String())
				}
			case *net.IPAddr:
				entry.Addresses = append(entry.Addresses, value.IP.String())
				if value.IP.IsLoopback() {
					info.Loopback = append(info.Loopback, value.IP.String())
				}
			}
		}
		if entry.Loopback || entry.Virtual {
			info.Virtual = append(info.Virtual, item.Name)
		}
		info.Interfaces = append(info.Interfaces, entry)
	}
	sourceIP, sourceInterface := routeSource(targetHint)
	info.RouteSourceIP = sourceIP
	info.RouteInterface = sourceInterface
	sort.Strings(info.Loopback)
	sort.Strings(info.Virtual)
	return info, nil
}

func detectContainer() string {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return "kubernetes"
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if content, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		text := string(content)
		switch {
		case strings.Contains(text, "kubepods"):
			return "kubernetes"
		case strings.Contains(text, "docker") || strings.Contains(text, "containerd"):
			return "docker"
		}
	}
	return "none"
}

func routeSource(targetHint string) (string, string) {
	target := strings.TrimSpace(targetHint)
	if target != "" {
		if host, port := egress.ExtractHostPort(target); host != "" {
			if port == 0 {
				port = 9
			}
			target = net.JoinHostPort(host, strconv.Itoa(port))
		}
	}
	if target == "" {
		target = "1.1.1.1:53"
	}
	conn, err := net.DialTimeout("udp", target, 2*time.Second)
	if err != nil {
		return "", ""
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local.IP == nil {
		return "", ""
	}
	sourceIP := local.IP.String()
	return sourceIP, interfaceForIP(local.IP)
}

func interfaceForIP(ip net.IP) string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, item := range interfaces {
		addrs, err := item.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if network, ok := addr.(*net.IPNet); ok && network.IP.Equal(ip) {
				return item.Name
			}
		}
	}
	return ""
}
