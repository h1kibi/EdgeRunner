package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

type Options struct {
	Debug             int
	Addr              string
	StreamLargeBodies int64 // 当请求或响应体大于此字节时，转为 stream 模式
	SslInsecure       bool
	CaRootPath        string
	NewCaFunc         func() (cert.CA, error) //创建 Ca 的函数
	Upstream          string
	LogFilePath       string // Path to write logs to file
	// DialUpstream, when set, opens every upstream TCP connection this proxy makes
	// itself: the direct dial in getUpstreamConn and the separate per-request HTTP
	// client. req is the inbound request that caused the dial (nil when the caller
	// did not carry one). The hook must dial addr itself or return an error; it is
	// the only point where a policy layer can inspect the address actually being
	// connected before the TCP handshake.
	DialUpstream func(ctx context.Context, req *http.Request, addr string) (net.Conn, error)
	// PinUpstream, when set, may replace the target address sent to an upstream
	// proxy. The proxy resolves whatever name it receives, so a caller that must
	// control the actual address resolves and authorizes it first and returns the
	// literal address here. ok=false leaves the request unchanged. It runs for
	// proxy-routed connections only, never for direct dials.
	PinUpstream func(ctx context.Context, req *http.Request, addr string) (pinned string, ok bool, err error)
	// MustTunnel, when set, keeps a request on the per-connection upstream path
	// (getUpstreamConn, and therefore PinUpstream) even when the flow asked for
	// the separate per-request client. That client hands an upstream proxy the
	// target hostname — as a CONNECT address or as the absolute request URI — and
	// the proxy resolves it outside this process's policy. A caller that pins
	// addresses answers true here whenever its requests go through an upstream
	// proxy.
	MustTunnel func(req *http.Request) bool
	// DisableRequestKeepAlives turns off idle-connection reuse in the separate
	// per-request HTTP client. Without it, a pooled connection established under
	// one policy can serve later requests after a rule or DNS change without
	// another dial-time decision. Connections are not retained after a response;
	// the request does not carry Connection: close, so the client connection is
	// unaffected.
	DisableRequestKeepAlives bool
}

type Proxy struct {
	Opts    *Options
	Version string
	Addons  []Addon

	entry            *entry
	attacker         *attacker
	webSocketHandler *webSocketHandler
	shouldIntercept  func(req *http.Request) bool              // req is received by proxy.server
	upstreamProxy    func(req *http.Request) (*url.URL, error) // req is received by proxy.server, not client request
	authProxy        func(res http.ResponseWriter, req *http.Request) (bool, error)
}

// proxy.server req context key
var proxyReqCtxKey = new(struct{})

func NewProxy(opts *Options) (*Proxy, error) {
	if opts.StreamLargeBodies <= 0 {
		opts.StreamLargeBodies = 1024 * 1024 * 5 // default: 5mb
	}

	proxy := &Proxy{
		Opts:    opts,
		Version: "1.9.2",
		Addons:  make([]Addon, 0),
	}

	proxy.entry = newEntry(proxy)

	attacker, err := newAttacker(proxy)
	if err != nil {
		return nil, err
	}
	proxy.attacker = attacker

	proxy.webSocketHandler = newWebSocketHandler(proxy)

	return proxy, nil
}

func (proxy *Proxy) AddAddon(addon Addon) {
	proxy.Addons = append(proxy.Addons, addon)
}

func (proxy *Proxy) Start() error {
	go func() {
		if err := proxy.attacker.start(); err != nil {
			log.Error(err)
		}
	}()
	return proxy.entry.start()
}

func (proxy *Proxy) Close() error {
	return proxy.entry.close()
}

func (proxy *Proxy) Shutdown(ctx context.Context) error {
	return proxy.entry.shutdown(ctx)
}

func (proxy *Proxy) GetCertificate() x509.Certificate {
	return *proxy.attacker.ca.GetRootCA()
}

func (proxy *Proxy) GetCertificateByCN(commonName string) (*tls.Certificate, error) {
	return proxy.attacker.ca.GetCert(commonName)
}

func (proxy *Proxy) SetShouldInterceptRule(rule func(req *http.Request) bool) {
	proxy.shouldIntercept = rule
}

func (proxy *Proxy) SetUpstreamProxy(fn func(req *http.Request) (*url.URL, error)) {
	proxy.upstreamProxy = fn
}

func (proxy *Proxy) realUpstreamProxy() func(*http.Request) (*url.URL, error) {
	return func(cReq *http.Request) (*url.URL, error) {
		req := cReq.Context().Value(proxyReqCtxKey).(*http.Request)
		return proxy.getUpstreamProxyUrl(req)
	}
}

func (proxy *Proxy) getUpstreamProxyUrl(req *http.Request) (*url.URL, error) {
	if proxy.upstreamProxy != nil {
		return proxy.upstreamProxy(req)
	}
	if len(proxy.Opts.Upstream) > 0 {
		return url.Parse(proxy.Opts.Upstream)
	}
	cReq := &http.Request{URL: &url.URL{Scheme: "https", Host: req.Host}}
	return http.ProxyFromEnvironment(cReq)
}

func (proxy *Proxy) getUpstreamConn(ctx context.Context, req *http.Request) (net.Conn, error) {
	proxyUrl, err := proxy.getUpstreamProxyUrl(req)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	address := helper.CanonicalAddr(req.URL)
	if proxyUrl != nil {
		if proxy.Opts.PinUpstream != nil && req != nil {
			pinned, ok, pinErr := proxy.Opts.PinUpstream(ctx, req, address)
			if pinErr != nil {
				return nil, pinErr
			}
			if ok && pinned != "" {
				address = pinned
			}
			conn, err = helper.GetProxyConn(ctx, proxyUrl, address, proxy.Opts.SslInsecure)
			if err == nil {
				conn = &pinnedTargetConn{Conn: conn, target: address}
			}
			return conn, err
		}
		conn, err = helper.GetProxyConn(ctx, proxyUrl, address, proxy.Opts.SslInsecure)
	} else {
		conn, err = proxy.dialDirect(ctx, req, address)
	}
	return conn, err
}

// pinnedTargetConn records the address handed to an upstream proxy, which is not
// the proxy endpoint the socket's RemoteAddr reports. A policy layer revalidating
// a reused tunnel needs the target address, not the proxy's.
type pinnedTargetConn struct {
	net.Conn
	target string
}

func (c *pinnedTargetConn) PinnedTarget() string { return c.target }
func (c *pinnedTargetConn) Unwrap() net.Conn     { return c.Conn }

// dialDirect opens the target-side TCP connection. The installed hook receives
// the inbound request so a policy layer can attribute the dial; without a hook
// this is the library's original direct dial.
func (proxy *Proxy) dialDirect(ctx context.Context, req *http.Request, addr string) (net.Conn, error) {
	if proxy.Opts.DialUpstream == nil {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	return proxy.Opts.DialUpstream(ctx, req, addr)
}

// dialDirectFromContext is dialDirect for the standard http.Transport, which
// only hands the dial its context. The proxy stores the inbound request in that
// context (proxyReqCtxKey), and http.Transport preserves context values while
// cancelling the dial, so the hook still sees the request that caused it.
func (proxy *Proxy) dialDirectFromContext(ctx context.Context, _, addr string) (net.Conn, error) {
	var req *http.Request
	if value := ctx.Value(proxyReqCtxKey); value != nil {
		if inbound, ok := value.(*http.Request); ok {
			req = inbound
		}
	}
	return proxy.dialDirect(ctx, req, addr)
}

func (proxy *Proxy) SetAuthProxy(fn func(res http.ResponseWriter, req *http.Request) (bool, error)) {
	proxy.authProxy = fn
}
