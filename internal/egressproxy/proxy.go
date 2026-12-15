package egressproxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProxyOptions configures a standalone default-deny egress proxy. Policy is
// required. Resolver, Dialer, Audit and Clock are injectable for tests; Listener
// lets callers bind an ephemeral address before Serve.
type ProxyOptions struct {
	Policy   *Policy
	Resolver ResolveFunc
	Dialer   Dialer
	Audit    *AuditWriter
	Clock    func() time.Time
	Listener net.Listener
	// AuthUser and AuthPass enable optional proxy authentication. They must
	// both be empty or both be non-empty.
	AuthUser string
	AuthPass string
	// Logf is optional; it must never receive secret values.
	Logf func(format string, args ...any)
}

// Proxy is a small HTTP CONNECT / plain HTTP / SOCKS5 proxy enforcing Policy.
// It never resolves a destination more than once: after Policy.CheckHost the
// connection is dialed only to the pinned IP addresses.
type Proxy struct {
	policy   *Policy
	resolver ResolveFunc
	dialer   Dialer
	audit    *AuditWriter
	clock    func() time.Time
	logf     func(string, ...any)
	listener net.Listener

	authRequired bool
	authUserHash [sha256.Size]byte
	authPassHash [sha256.Size]byte

	closeOnce sync.Once
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
}

// NewProxy validates options and returns a proxy ready to Serve.
func NewProxy(opts ProxyOptions) (*Proxy, error) {
	if opts.Policy == nil {
		return nil, errors.New("egress proxy requires a policy")
	}
	if (opts.AuthUser == "") != (opts.AuthPass == "") {
		return nil, errors.New("egress proxy authentication requires both user and password")
	}
	p := &Proxy{
		policy: opts.Policy, resolver: opts.Resolver, dialer: opts.Dialer,
		audit: opts.Audit, clock: opts.Clock, logf: opts.Logf,
		listener: opts.Listener, conns: map[net.Conn]struct{}{},
	}
	if opts.AuthUser != "" {
		p.authRequired = true
		p.authUserHash = sha256.Sum256([]byte(opts.AuthUser))
		p.authPassHash = sha256.Sum256([]byte(opts.AuthPass))
	}
	if p.resolver == nil {
		p.resolver = SystemResolver
	}
	if p.dialer == nil {
		p.dialer = &net.Dialer{Timeout: 10 * time.Second}
	}
	if p.clock == nil {
		p.clock = time.Now
	}
	if p.listener == nil {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		p.listener = ln
	}
	return p, nil
}

// Addr returns the bound listener address.
func (p *Proxy) Addr() net.Addr {
	if p == nil || p.listener == nil {
		return nil
	}
	return p.listener.Addr()
}

// Serve accepts connections until ctx is canceled or Close is called.
func (p *Proxy) Serve(ctx context.Context) error {
	if p == nil || p.listener == nil {
		return errors.New("proxy not initialized")
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = p.Close()
		case <-done:
		}
	}()
	defer close(done)
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				p.wg.Wait()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				p.wg.Wait()
				return nil
			}
			return err
		}
		p.mu.Lock()
		p.conns[conn] = struct{}{}
		p.mu.Unlock()
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer func() {
				p.mu.Lock()
				delete(p.conns, conn)
				p.mu.Unlock()
				_ = conn.Close()
			}()
			p.handleConn(ctx, conn)
		}()
	}
}

// Close stops accepting and closes active client connections.
func (p *Proxy) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.closeOnce.Do(func() {
		if p.listener != nil {
			err = p.listener.Close()
		}
		p.mu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
	})
	return err
}

// Wait waits for in-flight connection handlers (call after Close).
func (p *Proxy) Wait() { p.wg.Wait() }

func (p *Proxy) logLine(format string, args ...any) {
	if p.logf != nil {
		p.logf(format, args...)
	}
}

func (p *Proxy) record(op string, dec Decision) error {
	if p.audit == nil {
		return nil
	}
	if err := p.audit.Write(eventFromDecision(p.clock, op, dec)); err != nil {
		p.logLine("[egressproxy] audit write failed: %v", err)
		return err
	}
	return nil
}

func (p *Proxy) dialPinned(ctx context.Context, dec Decision) (net.Conn, error) {
	if !dec.Allowed || len(dec.PinnedIPs) == 0 {
		return nil, errors.New("destination not allowed")
	}
	var lastErr error
	for _, ip := range dec.PinnedIPs {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(dec.Port))
		conn, err := p.dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no pinned destination")
	}
	return nil, lastErr
}

func (p *Proxy) check(ctx context.Context, host string, port int) (Decision, error) {
	dec, err := p.policy.CheckHost(ctx, p.resolver, host, port)
	if err != nil && dec.Reason == "" {
		dec.Host, dec.Port = host, port
		dec.Reason = "check_error"
		dec.Rule = "validation"
		dec.Match = err.Error()
	}
	return dec, err
}

func (p *Proxy) handleConn(ctx context.Context, client net.Conn) {
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
	}
	br := bufio.NewReaderSize(client, 16<<10)
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	if first[0] == 0x05 {
		_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
		p.handleSOCKS5(ctx, client, br)
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	p.handleHTTP(ctx, client, br)
}

func (p *Proxy) handleHTTP(ctx context.Context, client net.Conn, br *bufio.Reader) {
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		writeHTTPError(client, http.StatusBadRequest, "bad proxy request")
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		p.handleCONNECT(ctx, client, br, req)
		return
	}
	p.handlePlainHTTP(ctx, client, br, req)
}

func writeHTTPError(w io.Writer, status int, message string) {
	body := message + "\n"
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

func writeProxyAuthRequired(w io.Writer) {
	const body = "proxy authentication required\n"
	_, _ = fmt.Fprintf(w, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"EdgeRunner Egress\"\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
}

func parseProxyBasicAuth(header string) (user, pass string, ok bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", "", false
	}
	scheme, encoded, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" || strings.ContainsAny(encoded, " \t") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", "", false
	}
	user, pass, found = strings.Cut(string(raw), ":")
	if !found {
		return "", "", false
	}
	return user, pass, true
}

func (p *Proxy) checkCredentials(user, pass string) bool {
	if !p.authRequired {
		return true
	}
	userHash := sha256.Sum256([]byte(user))
	passHash := sha256.Sum256([]byte(pass))
	userOK := subtle.ConstantTimeCompare(userHash[:], p.authUserHash[:])
	passOK := subtle.ConstantTimeCompare(passHash[:], p.authPassHash[:])
	return userOK&passOK == 1
}

func (p *Proxy) authorizeHTTP(req *http.Request, client net.Conn) bool {
	if !p.authRequired {
		return true
	}
	user, pass, ok := parseProxyBasicAuth(req.Header.Get("Proxy-Authorization"))
	if !ok || !p.checkCredentials(user, pass) {
		writeProxyAuthRequired(client)
		return false
	}
	return true
}

func (p *Proxy) handleCONNECT(ctx context.Context, client net.Conn, br *bufio.Reader, req *http.Request) {
	if !p.authorizeHTTP(req, client) {
		return
	}
	host, port, err := ParseTarget(req.Host, 443)
	if err != nil {
		writeHTTPError(client, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	dec, err := p.check(ctx, host, port)
	if err != nil || !dec.Allowed {
		_ = p.record(OperationHTTPConnect, dec)
		writeHTTPError(client, http.StatusForbidden, "destination denied")
		return
	}
	if err := p.record(OperationHTTPConnect, dec); err != nil {
		writeHTTPError(client, http.StatusServiceUnavailable, "audit unavailable")
		return
	}
	upstream, err := p.dialPinned(ctx, dec)
	if err != nil {
		writeHTTPError(client, http.StatusBadGateway, "upstream dial failed")
		return
	}
	defer upstream.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	relay(client, br, upstream, nil)
}

func (p *Proxy) handlePlainHTTP(ctx context.Context, client net.Conn, br *bufio.Reader, req *http.Request) {
	if !p.authorizeHTTP(req, client) {
		return
	}
	if req.URL == nil || !req.URL.IsAbs() {
		// A relative request through a proxy has no authoritative target; do not
		// guess from Host and accidentally broaden access.
		writeHTTPError(client, http.StatusBadRequest, "absolute URL required")
		return
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		writeHTTPError(client, http.StatusBadRequest, "unsupported scheme")
		return
	}
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	host, port, err := ParseTarget(req.URL.Host, defaultPort)
	if err != nil {
		writeHTTPError(client, http.StatusBadRequest, "invalid target")
		return
	}
	dec, err := p.check(ctx, host, port)
	if err != nil || !dec.Allowed {
		_ = p.record(OperationHTTPRequest, dec)
		writeHTTPError(client, http.StatusForbidden, "destination denied")
		return
	}
	if err := p.record(OperationHTTPRequest, dec); err != nil {
		writeHTTPError(client, http.StatusServiceUnavailable, "audit unavailable")
		return
	}
	upstream, err := p.dialPinned(ctx, dec)
	if err != nil {
		writeHTTPError(client, http.StatusBadGateway, "upstream dial failed")
		return
	}
	defer upstream.Close()

	// Strip proxy-only hop headers and write origin-form to the upstream.
	if strings.TrimSpace(req.Host) == "" {
		req.Host = req.URL.Host
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if req.URL.User != nil {
		req.URL.User = nil
	}
	req.URL.Scheme = ""
	req.URL.Host = ""
	if err := req.Write(upstream); err != nil {
		writeHTTPError(client, http.StatusBadGateway, "upstream write failed")
		return
	}
	ubr := bufio.NewReaderSize(upstream, 16<<10)
	resp, err := http.ReadResponse(ubr, req)
	if err != nil {
		writeHTTPError(client, http.StatusBadGateway, "upstream response invalid")
		return
	}
	defer resp.Body.Close()
	if err := resp.Write(client); err != nil {
		return
	}
}

func readSOCKSAddress(r *bufio.Reader) (host string, port int, err error) {
	atyp, err := r.ReadByte()
	if err != nil {
		return "", 0, err
	}
	var ip net.IP
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		ip = net.IP(buf)
	case 0x03:
		l, err := r.ReadByte()
		if err != nil {
			return "", 0, err
		}
		if l == 0 {
			return "", 0, errors.New("empty domain")
		}
		buf := make([]byte, int(l))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		ip = net.IP(buf)
	default:
		return "", 0, errors.New("unsupported address type")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	port = int(binary.BigEndian.Uint16(portBuf[:]))
	if port < 1 || port > 65535 {
		return "", 0, errors.New("invalid port")
	}
	if ip != nil {
		host = ip.String()
	}
	return host, port, nil
}

func writeSOCKSReply(w io.Writer, code byte, ip net.IP) {
	if ip == nil {
		ip = net.IPv4zero
	}
	addr := ip.To4()
	atyp := byte(0x01)
	if addr == nil {
		addr = ip.To16()
		atyp = 0x04
	}
	if addr == nil {
		addr = make([]byte, 4)
		atyp = 0x01
	}
	_, _ = w.Write([]byte{0x05, code, 0x00, atyp})
	_, _ = w.Write(addr)
	_, _ = w.Write([]byte{0x00, 0x00})
}

func (p *Proxy) handleSOCKS5Auth(client net.Conn, br *bufio.Reader) bool {
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 0x01 {
		return false
	}
	user := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, user); err != nil {
		return false
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(br, plen); err != nil {
		return false
	}
	pass := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(br, pass); err != nil {
		return false
	}
	ok := p.checkCredentials(string(user), string(pass))
	status := byte(0x01)
	if ok {
		status = 0x00
	}
	if _, err := client.Write([]byte{0x01, status}); err != nil {
		return false
	}
	return ok
}

func (p *Proxy) handleSOCKS5(ctx context.Context, client net.Conn, br *bufio.Reader) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 0x05 {
		return
	}
	if head[1] == 0 {
		_, _ = client.Write([]byte{0x05, 0xff})
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if p.authRequired {
		supportsUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				supportsUserPass = true
				break
			}
		}
		if !supportsUserPass {
			_, _ = client.Write([]byte{0x05, 0xff})
			return
		}
		if _, err := client.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if !p.handleSOCKS5Auth(client, br) {
			return
		}
	} else {
		noAuth := false
		for _, m := range methods {
			if m == 0x00 {
				noAuth = true
				break
			}
		}
		if !noAuth {
			_, _ = client.Write([]byte{0x05, 0xff})
			return
		}
		if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}
	reqHead := make([]byte, 3)
	if _, err := io.ReadFull(br, reqHead); err != nil {
		return
	}
	if reqHead[0] != 0x05 {
		return
	}
	if reqHead[1] != 0x01 {
		writeSOCKSReply(client, 0x07, nil)
		return
	}
	host, port, err := readSOCKSAddress(br)
	if err != nil {
		writeSOCKSReply(client, 0x08, nil)
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	dec, err := p.check(ctx, host, port)
	if err != nil || !dec.Allowed {
		_ = p.record(OperationSOCKSConnect, dec)
		writeSOCKSReply(client, 0x02, nil)
		return
	}
	if err := p.record(OperationSOCKSConnect, dec); err != nil {
		writeSOCKSReply(client, 0x01, nil)
		return
	}
	upstream, err := p.dialPinned(ctx, dec)
	if err != nil {
		writeSOCKSReply(client, 0x05, nil)
		return
	}
	defer upstream.Close()
	writeSOCKSReply(client, 0x00, nil)
	relay(client, br, upstream, nil)
}

func relay(a net.Conn, aReader io.Reader, b net.Conn, bReader io.Reader) {
	if bReader == nil {
		bReader = b
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, aReader)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, bReader)
		if tc, ok := a.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}
