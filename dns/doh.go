package dns

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
	D "github.com/miekg/dns"
	"golang.org/x/exp/slices"
)

// Values to configure HTTP and HTTP/2 transport.
const (
	// transportDefaultIdleConnTimeout is the default timeout for idle
	// connections in HTTP transport.
	transportDefaultIdleConnTimeout = 5 * time.Minute

	dialTimeout       = 5 * time.Second
	dohBackoffInitial = 200 * time.Millisecond
	dohBackoffMax     = 2 * time.Second
)

var DefaultHTTPVersions = []C.HTTPVersion{C.HTTPVersion11, C.HTTPVersion2}
var errDoHBackoff = errors.New("DNS over HTTPS upstream is backing off")

type dohClientInit struct {
	done   chan struct{}
	cancel context.CancelFunc
}

type dohTransportError struct{ error }

func (e dohTransportError) Unwrap() error { return e.error }

type dohResponseError struct{ error }

func (e dohResponseError) Unwrap() error { return e.error }

// dnsOverHTTPS is a struct that implements the Upstream interface for the
// DNS-over-HTTPS protocol.
type dnsOverHTTPS struct {
	// The Client's Transport typically has internal state (cached TCP
	// connections), so Clients should be reused instead of created as
	// needed. Clients are safe for concurrent use by multiple goroutines.
	client       *http.Client
	clientCancel context.CancelFunc
	initializing *dohClientInit
	clientMu     sync.Mutex
	generation   uint64
	backoff      time.Duration
	retryAt      time.Time

	// quicConfig is the QUIC configuration that is used if HTTP/3 is enabled
	// for this upstream.
	quicConfig      *quic.Config
	quicConfigGuard sync.Mutex

	url          *url.URL
	httpVersions []C.HTTPVersion
	dialer       interface {
		DialContext(context.Context, string, string) (net.Conn, error)
		ListenPacket(context.Context, string, string) (net.PacketConn, error)
	}
	addr           string
	skipCertVerify bool
	nameCertVerify string
}

// type check
var _ dnsClient = (*dnsOverHTTPS)(nil)

// newDoH returns the DNS-over-HTTPS Upstream.
func newDoHClient(urlString string, r resolver.Resolver, preferH3 bool, params map[string]string, proxyAdapter C.ProxyAdapter, proxyName string) dnsClient {
	u, _ := url.Parse(urlString)
	httpVersions := DefaultHTTPVersions
	if preferH3 {
		httpVersions = append(httpVersions, C.HTTPVersion3)
	}

	if params["h3"] == "true" {
		httpVersions = []C.HTTPVersion{C.HTTPVersion3}
	}

	doh := &dnsOverHTTPS{
		url:    u,
		addr:   u.String(),
		dialer: newDNSDialer(r, proxyAdapter, proxyName),
		quicConfig: &quic.Config{
			KeepAlivePeriod: QUICKeepAlivePeriod,
			TokenStore:      newQUICTokenStore(),
		},
		httpVersions: httpVersions,
	}

	if params["skip-cert-verify"] == "true" {
		doh.skipCertVerify = true
	}
	doh.nameCertVerify = params["name-cert-verify"]

	runtime.SetFinalizer(doh, (*dnsOverHTTPS).Close)

	return doh
}

// Address implements the Upstream interface for *dnsOverHTTPS.
func (doh *dnsOverHTTPS) Address() string {
	return doh.addr
}

func (doh *dnsOverHTTPS) ExchangeContext(ctx context.Context, m *D.Msg) (msg *D.Msg, err error) {
	network := resolver.CurrentNetwork()
	if network.State == resolver.NetworkStateOffline {
		return nil, resolver.ErrNetworkOffline
	}
	ctx, cancel := network.Bind(ctx)
	defer cancel()
	// Quote from https://www.rfc-editor.org/rfc/rfc8484.html:
	// In order to maximize HTTP cache friendliness, DoH clients using media
	// formats that include the ID field from the DNS message header, such
	// as "application/dns-message", SHOULD use a DNS ID of 0 in every DNS
	// request.
	m = m.Copy()
	id := m.Id
	m.Id = 0
	defer func() {
		// Restore the original ID to not break compatibility with proxies.
		m.Id = id
		if msg != nil {
			msg.Id = id
		}
	}()

	client, isCached, err := doh.getClient(ctx, network, false)
	if err != nil {
		return nil, fmt.Errorf("failed to init http client: %w", err)
	}

	for attempt := 0; ; attempt++ {
		msg, err = doh.exchangeHTTPS(ctx, client, m)
		var responseErr dohResponseError
		responseFailure := errors.As(err, &responseErr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			if ctxErr == context.DeadlineExceeded && err != nil {
				if responseFailure {
					doh.recordClientFailure(client, network)
				} else {
					doh.resetClient(ctx, client, network, err)
				}
			}
			if !errors.Is(err, ctxErr) {
				err = errors.Join(ctxErr, err)
			}
			return nil, err
		}
		if network.Context.Err() != nil {
			return nil, errors.Join(context.Canceled, err)
		}
		if err == nil {
			doh.clientMu.Lock()
			if doh.client == client && network.Context.Err() == nil {
				doh.clearBackoff()
			}
			doh.clientMu.Unlock()
			return msg, nil
		}

		if errors.Is(err, context.Canceled) || errors.Is(err, resolver.ErrNetworkOffline) {
			return msg, err
		}
		var transportErr dohTransportError
		connectionFailure := errors.As(err, &transportErr)
		if responseFailure || (connectionFailure && errors.Is(err, context.DeadlineExceeded)) {
			doh.recordClientFailure(client, network)
			return msg, err
		}
		if !connectionFailure {
			return msg, err
		}
		retry := doh.resetClient(ctx, client, network, err)
		if !retry || attempt >= 2 || (!isCached && !errors.Is(err, quic.Err0RTTRejected)) {
			return msg, err
		}
		next, _, resetErr := doh.getClient(ctx, network, true)
		if resetErr != nil {
			return nil, fmt.Errorf("%w (resetting http client: %w)", err, resetErr)
		}
		client = next
	}
}

// Close implements the Upstream interface for *dnsOverHTTPS.
func (doh *dnsOverHTTPS) Close() (err error) {
	runtime.SetFinalizer(doh, nil)
	return doh.resetConnection()
}

func (doh *dnsOverHTTPS) ResetConnection() {
	_ = doh.resetConnection()
}

func (doh *dnsOverHTTPS) resetConnection() error {
	doh.clientMu.Lock()
	client := doh.detachClient()
	doh.clearBackoff()
	doh.clientMu.Unlock()
	return doh.closeClient(client)
}

// detachClient is called under clientMu. Cancel dials before releasing the lock.
func (doh *dnsOverHTTPS) detachClient() *http.Client {
	if doh.initializing != nil {
		doh.initializing.cancel()
		doh.initializing = nil
	}
	if doh.clientCancel != nil {
		doh.clientCancel()
		doh.clientCancel = nil
	}
	client := doh.client
	doh.client = nil
	return client
}

// closeClient cleans up resources used by client if necessary.
func (doh *dnsOverHTTPS) closeClient(client *http.Client) (err error) {
	if client == nil {
		return nil
	}
	client.CloseIdleConnections()

	if tr, ok := client.Transport.(*http.Transport); ok { // HTTP/2 may leak due to keep-alive connections.
		tr.CloseHttp2Connections()
	}

	if isHTTP3(client) { // HTTP/3 may leak due to keep-alive connections.
		return client.Transport.(io.Closer).Close()
	}

	return nil
}

// exchangeHTTPS sends the DNS query to a DoH resolver using the specified
// http.Client instance.
func (doh *dnsOverHTTPS) exchangeHTTPS(ctx context.Context, client *http.Client, req *D.Msg) (resp *D.Msg, err error) {
	buf, err := req.Pack()
	if err != nil {
		return nil, fmt.Errorf("packing message: %w", err)
	}

	// It appears, that GET requests are more memory-efficient with Golang
	// implementation of HTTP/2.
	method := http.MethodGet
	if isHTTP3(client) {
		// If we're using HTTP/3, use http3.MethodGet0RTT to force using 0-RTT.
		method = http3.MethodGet0RTT
	}

	requestUrl := *doh.url // don't modify origin url
	requestUrl.RawQuery = fmt.Sprintf("dns=%s", base64.RawURLEncoding.EncodeToString(buf))
	httpReq, err := http.NewRequestWithContext(ctx, method, requestUrl.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("creating http request to %s: %w", doh.url, err)
	}

	httpReq.Header.Set("Accept", "application/dns-message")
	httpReq.Header.Set("User-Agent", "")
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, dohTransportError{fmt.Errorf("requesting %s: %w", doh.url, err)}
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		return nil,
			dohResponseError{fmt.Errorf(
				"expected status %d, got %d from %s",
				http.StatusOK,
				httpResp.StatusCode,
				doh.url,
			)}
	}
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, dohTransportError{fmt.Errorf("reading %s: %w", doh.url, err)}
	}

	resp = &D.Msg{}
	err = resp.Unpack(body)
	if err != nil {
		return nil, dohResponseError{fmt.Errorf(
			"unpacking response from %s: body is %s: %w",
			doh.url,
			body,
			err,
		)}
	}

	if resp.Id != req.Id {
		err = dohResponseError{D.ErrId}
	}

	return resp, err
}

func (doh *dnsOverHTTPS) clearBackoff() {
	doh.backoff = 0
	doh.retryAt = time.Time{}
}

func (doh *dnsOverHTTPS) recordFailure() {
	doh.backoff *= 2
	if doh.backoff == 0 {
		doh.backoff = dohBackoffInitial
	} else if doh.backoff > dohBackoffMax {
		doh.backoff = dohBackoffMax
	}
	doh.retryAt = time.Now().Add(doh.backoff)
}

func (doh *dnsOverHTTPS) recordClientFailure(client *http.Client, network resolver.NetworkSnapshot) {
	doh.clientMu.Lock()
	defer doh.clientMu.Unlock()
	if doh.client == client && network.Context.Err() == nil {
		doh.recordFailure()
	}
}

// resetClient retires only the instance that failed in this network generation.
// A timed-out request can retire the client but cannot retry. A live request
// may retry after the first failure or QUIC 0-RTT rejection.
func (doh *dnsOverHTTPS) resetClient(ctx context.Context, failed *http.Client, network resolver.NetworkSnapshot, resetErr error) bool {
	if errors.Is(resetErr, context.Canceled) || errors.Is(resetErr, resolver.ErrNetworkOffline) {
		return false
	}
	var client *http.Client
	var retry bool
	network.IfCurrent(func() {
		doh.clientMu.Lock()
		defer doh.clientMu.Unlock()
		ctxErr := ctx.Err()
		if ctxErr == context.Canceled || network.Context.Err() != nil || network.Generation != doh.generation || doh.client != failed {
			return
		}
		if ctxErr == nil {
			zeroRTTRejected := errors.Is(resetErr, quic.Err0RTTRejected)
			retry = doh.backoff == 0 || zeroRTTRejected
			if zeroRTTRejected {
				doh.resetQUICConfig()
			}
		}
		doh.recordFailure()
		client = doh.detachClient()
	})
	if err := doh.closeClient(client); err != nil {
		log.Warnln("warning: failed to close the old http client: %v", err)
	}
	return retry
}

// getQUICConfig returns the QUIC config in a thread-safe manner.  Note, that
// this method returns a pointer, it is forbidden to change its properties.
func (doh *dnsOverHTTPS) getQUICConfig() (c *quic.Config) {
	doh.quicConfigGuard.Lock()
	defer doh.quicConfigGuard.Unlock()

	return doh.quicConfig
}

// resetQUICConfig Re-create the token store to make sure we're not trying to
// use invalid for 0-RTT.
func (doh *dnsOverHTTPS) resetQUICConfig() {
	doh.quicConfigGuard.Lock()
	defer doh.quicConfigGuard.Unlock()

	doh.quicConfig = doh.quicConfig.Clone()
	doh.quicConfig.TokenStore = newQUICTokenStore()
}

// getClient gets or lazily initializes an HTTP client (and transport) that will
// be used for this DoH resolver.
func (doh *dnsOverHTTPS) getClient(ctx context.Context, network resolver.NetworkSnapshot, retry bool) (*http.Client, bool, error) {
	for {
		doh.clientMu.Lock()
		if err := ctx.Err(); err != nil {
			doh.clientMu.Unlock()
			return nil, false, err
		}
		if err := network.Context.Err(); err != nil {
			doh.clientMu.Unlock()
			return nil, false, err
		}
		if doh.generation != network.Generation {
			old := doh.detachClient()
			doh.generation = network.Generation
			doh.clearBackoff()
			doh.clientMu.Unlock()
			_ = doh.closeClient(old)
			continue
		}
		if !retry && time.Now().Before(doh.retryAt) {
			doh.clientMu.Unlock()
			return nil, false, errDoHBackoff
		}
		if doh.client != nil {
			client := doh.client
			doh.clientMu.Unlock()
			return client, true, nil
		}
		if pending := doh.initializing; pending != nil {
			doh.clientMu.Unlock()
			select {
			case <-pending.done:
				continue
			case <-ctx.Done():
				return nil, false, ctx.Err()
			}
		}
		buildCtx, cancelBuild := context.WithTimeout(ctx, dialTimeout)
		pending := &dohClientInit{done: make(chan struct{}), cancel: cancelBuild}
		doh.initializing = pending
		doh.clientMu.Unlock()

		transportCtx, cancelTransport := context.WithCancel(network.Context)
		client, err := doh.createClient(buildCtx, transportCtx)
		doh.clientMu.Lock()
		valid := doh.initializing == pending
		if valid {
			doh.initializing = nil
			if ctx.Err() == nil && network.Context.Err() == nil {
				if err == nil {
					doh.client = client
					doh.clientCancel = cancelTransport
				} else {
					doh.recordFailure()
				}
			} else {
				valid = false
			}
		}
		close(pending.done)
		doh.clientMu.Unlock()
		cancelBuild()
		if valid && err == nil {
			return client, false, nil
		}
		cancelTransport()
		_ = doh.closeClient(client)
		if !valid {
			return nil, false, context.Canceled
		}
		return nil, false, err
	}
}

// createClient creates a new *http.Client instance.  The HTTP protocol version
// will depend on whether HTTP3 is allowed and provided by this upstream.  Note,
// that we'll attempt to establish a QUIC connection when creating the client in
// order to check whether HTTP3 is supported.
func (doh *dnsOverHTTPS) createClient(ctx, transportCtx context.Context) (*http.Client, error) {
	transport, err := doh.createTransport(ctx, transportCtx)
	if err != nil {
		return nil, fmt.Errorf("[%s] initializing http transport: %w", doh.url.String(), err)
	}

	return &http.Client{
		Transport: transport,
		Timeout:   DefaultTimeout,
		Jar:       nil,
	}, nil
}

// createTransport initializes an HTTP transport that will be used specifically
// for this DoH resolver.  This HTTP transport ensures that the HTTP requests
// will be sent exactly to the IP address got from the bootstrap resolver. Note,
// that this function will first attempt to establish a QUIC connection (if
// HTTP3 is enabled in the upstream options).  If this attempt is successful,
// it returns an HTTP3 transport, otherwise it returns the H1/H2 transport.
func (doh *dnsOverHTTPS) createTransport(ctx, transportCtx context.Context) (t http.RoundTripper, err error) {
	// http.Transport dials in a context detached from the request, so a dial
	// that the query has given up on must still end on its own.
	dial := func(ctx context.Context, network, addr string, config *tls.Config) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		stop := contextutils.AfterFunc(transportCtx, cancel)
		defer stop()
		if err := transportCtx.Err(); err != nil {
			return nil, err
		}
		if config != nil {
			return doh.tlsDial(dialCtx, network, addr, config)
		}
		return doh.dialer.DialContext(dialCtx, network, addr)
	}
	transport := &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx, network, addr, nil)
		},
		IdleConnTimeout: transportDefaultIdleConnTimeout,
	}

	if doh.url.Scheme == "http" {
		return transport, nil
	}

	tlsConfig, err := ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			InsecureSkipVerify:     doh.skipCertVerify,
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: false,
		},
		NameCertVerify: doh.nameCertVerify,
	})
	if err != nil {
		return nil, err
	}
	var nextProtos []string
	for _, v := range doh.supportedHTTPVersions() {
		nextProtos = append(nextProtos, string(v))
	}
	tlsConfig.NextProtos = nextProtos
	transport.TLSClientConfig = tlsConfig

	if slices.Contains(doh.httpVersions, C.HTTPVersion3) {
		// First, we attempt to create an HTTP3 transport.  If the probe QUIC
		// connection is established successfully, we'll be using HTTP3 for this
		// upstream.
		transportH3, err := doh.createTransportH3(ctx, transportCtx, tlsConfig)
		if err == nil {
			log.Debugln("[%s] using HTTP/3 for this upstream: QUIC was faster", doh.url.String())
			return transportH3, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	log.Debugln("[%s] using HTTP/2 for this upstream: %v", doh.url.String(), err)

	if !doh.supportsHTTP() {
		return nil, errors.New("HTTP1/1 and HTTP2 are not supported by this upstream")
	}

	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(ctx, network, addr, tlsConfig)
	}
	// Enable HTTP/2 with the custom TLS dialer.
	transport.ForceAttemptHTTP2 = true

	// Enable HTTP/2 pings on idle connections.
	transport.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: 30 * time.Second,
		PingTimeout:     5 * time.Second,
	}

	return transport, nil
}

// http3Transport is a wrapper over *http3.Transport that tries to optimize
// its behavior.  The main thing that it does is trying to force use a single
// connection to a host instead of creating a new one all the time.  It also
// helps mitigate race issues with quic-go.
type http3Transport struct {
	baseTransport *http3.Transport

	closed bool
	mu     sync.RWMutex
}

// type check
var _ http.RoundTripper = (*http3Transport)(nil)

// RoundTrip implements the http.RoundTripper interface for *http3Transport.
func (h *http3Transport) RoundTrip(req *http.Request) (resp *http.Response, err error) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if h.closed {
		return nil, net.ErrClosed
	}

	// Try to use cached connection to the target host if it's available.
	resp, err = h.baseTransport.RoundTripOpt(req, http3.RoundTripOpt{OnlyCachedConn: true})

	if errors.Is(err, http3.ErrNoCachedConn) {
		// If there are no cached connection, trigger creating a new one.
		resp, err = h.baseTransport.RoundTrip(req)
	}

	return resp, err
}

// type check
var _ io.Closer = (*http3Transport)(nil)

// Close implements the io.Closer interface for *http3Transport.
func (h *http3Transport) Close() (err error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.closed = true

	return h.baseTransport.Close()
}

func (h *http3Transport) CloseIdleConnections() {
	h.mu.RLock()
	defer h.mu.RUnlock()

	h.baseTransport.CloseIdleConnections()
}

// createTransportH3 tries to create an HTTP/3 transport for this upstream.
// We should be able to fall back to H1/H2 in case if HTTP/3 is unavailable or
// if it is too slow.  In order to do that, this method will run two probes
// in parallel (one for TLS, the other one for QUIC) and if QUIC is faster it
// will create the *http3.Transport instance.
func (doh *dnsOverHTTPS) createTransportH3(
	ctx, transportCtx context.Context,
	tlsConfig *tls.Config,
) (roundTripper http.RoundTripper, err error) {
	if !doh.supportsH3() {
		return nil, errors.New("HTTP3 support is not enabled")
	}

	addr, err := doh.probeH3(ctx, tlsConfig)
	if err != nil {
		return nil, err
	}

	rt := &http3.Transport{
		Dial: func(
			ctx context.Context,

			// Ignore the address and always connect to the one that we got
			// from the bootstrapper.
			_ string,
			tlsCfg *tls.Config,
			cfg *quic.Config,
		) (c *quic.Conn, err error) {
			ctx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()
			stop := contextutils.AfterFunc(transportCtx, cancel)
			defer stop()
			if err := transportCtx.Err(); err != nil {
				return nil, err
			}
			return doh.dialQuic(ctx, addr, tlsCfg, cfg)
		},
		DisableCompression: true,
		TLSClientConfig:    tlsConfig,
		QUICConfig:         doh.getQUICConfig(),
	}

	return &http3Transport{baseTransport: rt}, nil
}

func (doh *dnsOverHTTPS) dialQuic(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	ip, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	portInt, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	udpAddr := net.UDPAddr{
		IP:   net.ParseIP(ip),
		Port: portInt,
	}
	packetConn, err := doh.dialer.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	transport := quic.Transport{Conn: packetConn}
	transport.SetCreatedConn(true) // auto close conn
	transport.SetSingleUse(true)   // auto close transport
	tlsCfg = tlsCfg.Clone()
	if host, _, err := net.SplitHostPort(doh.url.Host); err == nil {
		tlsCfg.ServerName = host
	} else {
		// It's ok if net.SplitHostPort returns an error - it could be a hostname/IP address without a port.
		tlsCfg.ServerName = doh.url.Host
	}
	quicConn, err := transport.DialEarly(ctx, &udpAddr, tlsCfg, cfg)
	if err != nil {
		_ = packetConn.Close()
		return nil, err
	}
	return quicConn, nil
}

// probeH3 runs a test to check whether QUIC is faster than TLS for this
// upstream.  If the test is successful it will return the address that we
// should use to establish the QUIC connections.
func (doh *dnsOverHTTPS) probeH3(
	ctx context.Context,
	tlsConfig *tls.Config,
) (addr string, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// We're using bootstrapped address instead of what's passed to the function
	// it does not create an actual connection, but it helps us determine
	// what IP is actually reachable (when there are v4/v6 addresses).
	rawConn, err := doh.dialer.DialContext(ctx, "udp", doh.url.Host)
	if err != nil {
		return "", fmt.Errorf("failed to dial: %w", err)
	}
	addr = rawConn.RemoteAddr().String()
	// It's never actually used.
	_ = rawConn.Close()

	// Avoid spending time on probing if this upstream only supports HTTP/3.
	if doh.supportsH3() && !doh.supportsHTTP() {
		return addr, nil
	}

	// Use a new *tls.Config with empty session cache for probe connections.
	// Surprisingly, this is really important since otherwise it invalidates
	// the existing cache.
	// TODO(ameshkov): figure out why the sessions cache invalidates here.
	probeTLSCfg := tlsConfig.Clone()
	probeTLSCfg.ClientSessionCache = nil

	// Do not expose probe connections to the callbacks that are passed to
	// the bootstrap options to avoid side-effects.
	// TODO(ameshkov): consider exposing, somehow mark that this is a probe.
	probeTLSCfg.VerifyPeerCertificate = nil
	probeTLSCfg.VerifyConnection = nil

	// Run probeQUIC and probeTLS in parallel and see which one is faster.
	chQuic := make(chan error, 1)
	chTLS := make(chan error, 1)
	go doh.probeQUIC(ctx, addr, probeTLSCfg, chQuic)
	go doh.probeTLS(ctx, probeTLSCfg, chTLS)

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case quicErr := <-chQuic:
		if quicErr != nil {
			// QUIC failed, return error since HTTP3 was not preferred.
			return "", quicErr
		}

		// Return immediately, QUIC was faster.
		return addr, quicErr
	case tlsErr := <-chTLS:
		if tlsErr != nil {
			// Return immediately, TLS failed.
			log.Debugln("probing TLS: %v", tlsErr)
			return addr, nil
		}

		return "", errors.New("TLS was faster than QUIC, prefer it")
	}
}

// probeQUIC attempts to establish a QUIC connection to the specified address.
// We run probeQUIC and probeTLS in parallel and see which one is faster.
func (doh *dnsOverHTTPS) probeQUIC(ctx context.Context, addr string, tlsConfig *tls.Config, ch chan error) {
	startTime := time.Now()
	conn, err := doh.dialQuic(ctx, addr, tlsConfig, doh.getQUICConfig())
	if err != nil {
		ch <- fmt.Errorf("opening QUIC connection to %s: %w", doh.Address(), err)
		return
	}

	// Ignore the error since there's no way we can use it for anything useful.
	_ = conn.CloseWithError(QUICCodeNoError, "")

	ch <- nil

	elapsed := time.Now().Sub(startTime)
	log.Debugln("elapsed on establishing a QUIC connection: %s", elapsed)
}

// probeTLS attempts to establish a TLS connection to the specified address. We
// run probeQUIC and probeTLS in parallel and see which one is faster.
func (doh *dnsOverHTTPS) probeTLS(ctx context.Context, tlsConfig *tls.Config, ch chan error) {
	startTime := time.Now()

	conn, err := doh.tlsDial(ctx, "tcp", doh.url.Host, tlsConfig)
	if err != nil {
		ch <- fmt.Errorf("opening TLS connection: %w", err)
		return
	}

	// Ignore the error since there's no way we can use it for anything useful.
	_ = conn.Close()

	ch <- nil

	elapsed := time.Now().Sub(startTime)
	log.Debugln("elapsed on establishing a TLS connection: %s", elapsed)
}

// supportsH3 returns true if HTTP/3 is supported by this upstream.
func (doh *dnsOverHTTPS) supportsH3() (ok bool) {
	for _, v := range doh.supportedHTTPVersions() {
		if v == C.HTTPVersion3 {
			return true
		}
	}

	return false
}

// supportsHTTP returns true if HTTP/1.1 or HTTP2 is supported by this upstream.
func (doh *dnsOverHTTPS) supportsHTTP() (ok bool) {
	for _, v := range doh.supportedHTTPVersions() {
		if v == C.HTTPVersion11 || v == C.HTTPVersion2 {
			return true
		}
	}

	return false
}

// supportedHTTPVersions returns the list of supported HTTP versions.
func (doh *dnsOverHTTPS) supportedHTTPVersions() (v []C.HTTPVersion) {
	v = doh.httpVersions
	if v == nil {
		v = DefaultHTTPVersions
	}

	return v
}

// isHTTP3 checks if the *http.Client is an HTTP/3 client.
func isHTTP3(client *http.Client) (ok bool) {
	_, ok = client.Transport.(*http3Transport)

	return ok
}

// tlsDial uses the same context for the TCP dial and TLS handshake.
func (doh *dnsOverHTTPS) tlsDial(ctx context.Context, network, addr string, config *tls.Config) (net.Conn, error) {
	config = config.Clone()
	if config.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("TLS server address: %w", err)
		}
		config.ServerName = host
	}
	rawConn, err := doh.dialer.DialContext(ctx, network, addr)
	if err != nil {
		if rawConn != nil {
			_ = rawConn.Close()
		}
		return nil, err
	}

	conn := tls.Client(rawConn, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("TLS handshake with %s: %w", addr, err)
	}

	return conn, nil
}
