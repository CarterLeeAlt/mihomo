package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/quic-go"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type resilienceUpstream struct {
	exchange func(context.Context, *D.Msg) (*D.Msg, error)
}

func (c *resilienceUpstream) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	return c.exchange(ctx, m)
}

func (*resilienceUpstream) Address() string  { return "resilience-test" }
func (*resilienceUpstream) ResetConnection() {}

func resilienceContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func receiveResilience[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatal("timed out waiting for test event")
		var zero T
		return zero
	}
}

func setTestNetwork(t *testing.T, state resolver.NetworkState) {
	t.Helper()
	previous := resolver.CurrentNetwork().State
	t.Cleanup(func() { resolver.ApplyNetworkState(previous) })
	resolver.ApplyNetworkState(state)
}

func resilienceQuery(name string) *D.Msg { return new(D.Msg).SetQuestion(name, D.TypeA) }

func resilienceAnswer(query *D.Msg, address string) *D.Msg {
	msg := new(D.Msg).SetReply(query)
	msg.Answer = []D.RR{&D.A{
		Hdr: D.RR_Header{Name: query.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
		A:   net.ParseIP(address),
	}}
	return msg
}

type resilienceRoundTripper struct {
	roundTrip func(*http.Request) (*http.Response, error)
	closed    atomic.Int32
}

func (r *resilienceRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return r.roundTrip(req)
}

func (r *resilienceRoundTripper) CloseIdleConnections() { r.closed.Add(1) }

func TestResolverResetsAllTransportInstancesOnce(t *testing.T) {
	upstream := func(name string) NameServer { return NameServer{Net: "https", Addr: "https://" + name + "/dns-query"} }
	shared := upstream("shared.test")
	wrapped := shared
	wrapped.Params = map[string]string{"disable-ipv6": "true", "ecs": "192.0.2.0/24"}
	r := NewResolver(Config{
		Main:               []NameServer{shared},
		Fallback:           []NameServer{upstream("fallback.test")},
		Default:            []NameServer{upstream("bootstrap.test")},
		ProxyServer:        []NameServer{upstream("proxy.test")},
		DirectServer:       []NameServer{upstream("direct.test")},
		DirectFollowPolicy: true,
		Policy: []Policy{
			{Domain: "shared.test", NameServers: []NameServer{wrapped}},
			{Domain: "policy.test", NameServers: []NameServer{upstream("policy.test")}},
		},
		ProxyServerPolicy: []Policy{{Domain: "proxy-policy.test", NameServers: []NameServer{upstream("proxy-policy.test")}}},
	})
	policyClient := r.matchPolicy(resilienceQuery("shared.test."))[0]
	require.IsType(t, clientWithDisableTypes{}, policyClient)
	require.Same(t, r.main[0], unwrapClient(policyClient))
	require.Len(t, r.transports.clients, 7)
	var transports []*resilienceRoundTripper
	for _, client := range r.transports.clients {
		transport := new(resilienceRoundTripper)
		client.(*dnsOverHTTPS).client = &http.Client{Transport: transport}
		transports = append(transports, transport)
	}
	r.ResetConnection()
	for _, transport := range transports {
		require.EqualValues(t, 1, transport.closed.Load())
	}
}

func TestResolverNetworkGenerationIsolatesPendingDNSAndPreservesFakeIP(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	ctx := resilienceContext(t)
	pool, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.18.0.0/24"), Size: 8})
	require.NoError(t, err)
	enhancer := NewEnhancer(EnhancerConfig{EnhancedMode: C.DNSFakeIP, FakeIPPool: pool})
	const host = "generation.test"
	fakeAddress := pool.Lookup(host)
	query := resilienceQuery(host + ".")
	oldStarted, oldCanceled, releaseOld := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	defer close(releaseOld)
	var queries atomic.Int32
	r := NewResolverFromClient(&resilienceUpstream{exchange: func(queryCtx context.Context, m *D.Msg) (*D.Msg, error) {
		if queries.Add(1) == 1 {
			close(oldStarted)
			<-queryCtx.Done()
			close(oldCanceled)
			select {
			case <-releaseOld:
			case <-ctx.Done():
			}
			return resilienceAnswer(m, "192.0.2.1"), nil
		}
		return resilienceAnswer(m, "192.0.2.2"), nil
	}})
	oldNetwork := resolver.CurrentNetwork()
	oldResult := make(chan error, 1)
	go func() {
		_, err := r.ExchangeContext(ctx, query)
		oldResult <- err
	}()
	receiveResilience(t, ctx, oldStarted)
	oldKey := strconv.FormatUint(oldNetwork.Generation, 10) + ":" + query.Question[0].String()
	oldWork := r.group.DoChan(oldKey, func() (*D.Msg, error) { return nil, errors.New("old work missing") })
	var observedGeneration uint64
	unregister := resolver.OnNetworkGenerationChange(func(generation uint64) { observedGeneration = generation })
	defer unregister()
	resolver.ApplyNetworkState(resolver.NetworkStateAvailable)
	require.Equal(t, oldNetwork.Generation+1, observedGeneration)
	receiveResilience(t, ctx, oldCanceled)
	require.ErrorIs(t, receiveResilience(t, ctx, oldResult), context.Canceled)
	newResult, err := r.ExchangeContext(ctx, query)
	require.NoError(t, err)
	require.Equal(t, "192.0.2.2", msgToIP(newResult)[0].String())
	// Let the old upstream complete after the new answer has already been cached.
	releaseOld <- struct{}{}
	require.ErrorIs(t, receiveResilience(t, ctx, oldWork).Err, context.Canceled)
	cached, err := r.ExchangeContext(ctx, query)
	require.NoError(t, err)
	require.Equal(t, "192.0.2.2", msgToIP(cached)[0].String())
	require.EqualValues(t, 2, queries.Load())
	reverse, ok := enhancer.FindHostByIP(fakeAddress)
	require.True(t, ok)
	require.Equal(t, host, reverse)
}

func TestOfflineDNSKeepsCacheAndHostsWithoutDialing(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	ctx := resilienceContext(t)
	query := resilienceQuery("cached.test.")
	var dials atomic.Int32
	upstream := &resilienceUpstream{exchange: func(_ context.Context, query *D.Msg) (*D.Msg, error) {
		dials.Add(1)
		return resilienceAnswer(query, "192.0.2.3"), nil
	}}
	r := NewResolverFromClient(upstream)
	_, err := r.ExchangeContext(ctx, query)
	require.NoError(t, err)
	r.cache.SetWithExpire(query.Question[0].String(), resilienceAnswer(query, "192.0.2.3"), time.Now().Add(-time.Second))
	resolver.ApplyNetworkState(resolver.NetworkStateOffline)
	msg, err := r.ExchangeContext(ctx, query)
	require.NoError(t, err)
	require.EqualValues(t, 1, msg.Answer[0].Header().Ttl)
	_, err = r.ExchangeContext(ctx, resilienceQuery("cache-miss.test."))
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	_, err = r.LookupIP(ctx, "cache-miss.test")
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)

	hosts := trie.New[resolver.HostValue]()
	hostIP := netip.MustParseAddr("192.0.2.4")
	require.NoError(t, hosts.Insert("local.test", resolver.HostValue{IPs: []netip.Addr{hostIP}}))
	previousHosts := resolver.DefaultHosts
	t.Cleanup(func() { resolver.DefaultHosts = previousHosts })
	resolver.DefaultHosts = resolver.NewHosts(hosts)
	addresses, err := resolver.LookupIPv4WithResolver(ctx, "local.test", r)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{hostIP}, addresses)
	system := newSystemClient()
	system.defaultNS = []dnsClient{upstream}
	_, err = system.ExchangeContext(ctx, query)
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	require.EqualValues(t, 1, dials.Load())
}

func TestBackgroundDNSRetriesStopAtNetworkChange(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	ctx := resilienceContext(t)
	query := resilienceQuery("retry.test.")
	started, canceled := make(chan struct{}), make(chan struct{})
	failed := errors.New("upstream DNS failure")
	var calls atomic.Int32
	r := NewResolverFromClient(&resilienceUpstream{exchange: func(queryCtx context.Context, _ *D.Msg) (*D.Msg, error) {
		if calls.Add(1) == 2 {
			close(started)
			<-queryCtx.Done()
			close(canceled)
		}
		return nil, failed
	}})
	_, err := r.ExchangeContext(ctx, query)
	require.ErrorIs(t, err, failed)
	receiveResilience(t, ctx, started)
	resolver.ApplyNetworkState(resolver.NetworkStateOffline)
	receiveResilience(t, ctx, canceled)
	_, err = r.ExchangeContext(ctx, query)
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	require.EqualValues(t, 2, calls.Load())
}

func TestDoTDoesNotReturnOldConnectionToPool(t *testing.T) {
	ctx := resilienceContext(t)
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close(); _ = serverConn.Close() })
	require.NoError(t, serverConn.SetDeadline(time.Now().Add(3*time.Second)))
	dot := new(dnsOverTLS)
	dot.connections.PushBack(clientConn)
	result := make(chan error, 1)
	go func() {
		_, err := dot.ExchangeContext(ctx, resilienceQuery("pool.test."))
		result <- err
	}()
	server := &D.Conn{Conn: serverConn}
	query, err := server.ReadMsg()
	require.NoError(t, err)
	dot.ResetConnection()
	require.NoError(t, server.WriteMsg(resilienceAnswer(query, "192.0.2.5")))
	require.NoError(t, receiveResilience(t, ctx, result))
	require.Zero(t, dot.connections.Len())
	_, err = server.ReadMsg()
	require.ErrorIs(t, err, io.EOF)
}

type resilienceDoHDialer struct {
	dial func(context.Context, string, string) (net.Conn, error)
}

func (d resilienceDoHDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.dial(ctx, network, addr)
}

func (resilienceDoHDialer) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, errors.New("unexpected QUIC dial")
}

func testDoH(dialer resilienceDoHDialer) *dnsOverHTTPS {
	return &dnsOverHTTPS{
		url:        &url.URL{Scheme: "http", Host: "doh.test:80", Path: "/dns-query"},
		dialer:     dialer,
		generation: resolver.NetworkGeneration(),
	}
}

func TestDoHConcurrentConnectionFailureRebuildsOnlyOnce(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	ctx := resilienceContext(t)
	const concurrency = 100
	started, results := make(chan struct{}, concurrency), make(chan error, concurrency)
	failed := errors.New("connection failed")
	release := make(chan struct{})
	var dials atomic.Int32
	doh := testDoH(resilienceDoHDialer{dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, failed
	}})
	t.Cleanup(doh.ResetConnection)
	transport := &resilienceRoundTripper{roundTrip: func(req *http.Request) (*http.Response, error) {
		started <- struct{}{}
		select {
		case <-release:
			return nil, failed
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}}
	doh.client = &http.Client{Transport: transport}
	query := resilienceQuery("concurrent.test.")
	for i := 0; i < concurrency; i++ {
		go func() {
			_, err := doh.ExchangeContext(ctx, query)
			results <- err
		}()
	}
	for i := 0; i < concurrency; i++ {
		receiveResilience(t, ctx, started)
	}
	close(release)
	for i := 0; i < concurrency; i++ {
		require.ErrorIs(t, receiveResilience(t, ctx, results), failed)
	}
	require.EqualValues(t, 1, transport.closed.Load())
	require.EqualValues(t, 1, dials.Load())
	require.Equal(t, 2*dohBackoffInitial, doh.backoff)
	resolver.ApplyNetworkState(resolver.NetworkStateAvailable)
	_, _, err := doh.getClient(ctx, resolver.CurrentNetwork(), false)
	require.NoError(t, err)
	require.Zero(t, doh.backoff)
}

func TestDoHKeepsTransportOnCancellationAndResponseErrors(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	var dials atomic.Int32
	doh := testDoH(resilienceDoHDialer{dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected dial")
	}})
	t.Cleanup(doh.ResetConnection)
	query := resilienceQuery("http.test.")
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "HTTP 500", status: 500},
		{name: "invalid DNS", status: 200, body: "bad"},
		{name: "wrong DNS ID", status: 200, body: "\x00\x01" + strings.Repeat("\x00", 10)},
	} {
		t.Run(test.name, func(t *testing.T) {
			doh.ResetConnection()
			calls := 0
			transport := &resilienceRoundTripper{roundTrip: func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body))}, nil
			}}
			client := &http.Client{Transport: transport}
			doh.client = client
			_, err := doh.ExchangeContext(context.Background(), query)
			require.Error(t, err)
			_, err = doh.ExchangeContext(context.Background(), query)
			require.ErrorIs(t, err, errDoHBackoff)
			canceled, cancel := context.WithCancel(context.Background())
			cancel()
			_, err = doh.ExchangeContext(canceled, query)
			require.ErrorIs(t, err, context.Canceled)
			expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer cancel()
			_, err = doh.ExchangeContext(expired, query)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Equal(t, 1, calls)
			require.Zero(t, transport.closed.Load())
			require.Same(t, client, doh.client)
		})
	}
	resolver.ApplyNetworkState(resolver.NetworkStateOffline)
	client := doh.client
	_, err := doh.ExchangeContext(context.Background(), query)
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	require.Same(t, client, doh.client)
	require.Zero(t, dials.Load())
}

func TestDoHSuccessClearsBackoffWithoutReplacingClient(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	ctx := resilienceContext(t)
	doh := testDoH(resilienceDoHDialer{})
	t.Cleanup(doh.ResetConnection)
	query := resilienceQuery("recovered.test.")
	response := resilienceAnswer(query, "192.0.2.6")
	response.Id = 0
	wire, err := response.Pack()
	require.NoError(t, err)
	fail := true
	transport := &resilienceRoundTripper{roundTrip: func(*http.Request) (*http.Response, error) {
		if fail {
			return &http.Response{StatusCode: 500, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(wire)))}, nil
	}}
	client := &http.Client{Transport: transport}
	doh.client = client
	_, err = doh.ExchangeContext(ctx, query)
	require.ErrorContains(t, err, "got 500")
	require.Equal(t, dohBackoffInitial, doh.backoff)
	doh.retryAt = time.Now().Add(-time.Second)
	fail = false
	msg, err := doh.ExchangeContext(ctx, query)
	require.NoError(t, err)
	require.Equal(t, query.Id, msg.Id)
	require.Zero(t, doh.backoff)
	require.True(t, doh.retryAt.IsZero())
	require.Same(t, client, doh.client)
}

func TestDoHHTTP2PingConfiguration(t *testing.T) {
	doh := testDoH(resilienceDoHDialer{})
	doh.url.Scheme = "https"
	network := resolver.CurrentNetwork()
	client, _, err := doh.getClient(resilienceContext(t), network, false)
	require.NoError(t, err)
	t.Cleanup(doh.ResetConnection)
	transport := client.Transport.(*http.Transport)
	require.Equal(t, 30*time.Second, transport.HTTP2.SendPingTimeout)
	require.Equal(t, 5*time.Second, transport.HTTP2.PingTimeout)
	require.NotNil(t, transport.DialTLSContext)
}

func TestDoHQUICRejectionRenewsTokensAndRetries(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	var dials atomic.Int32
	doh := testDoH(resilienceDoHDialer{dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("replacement dial failure")
	}})
	t.Cleanup(doh.ResetConnection)
	doh.quicConfig = &quic.Config{TokenStore: newQUICTokenStore()}
	oldConfig := doh.quicConfig
	transport := &resilienceRoundTripper{roundTrip: func(*http.Request) (*http.Response, error) {
		return nil, quic.Err0RTTRejected
	}}
	doh.client = &http.Client{Transport: transport}
	_, err := doh.ExchangeContext(resilienceContext(t), resilienceQuery("early-data.test."))
	require.Error(t, err)
	require.NotSame(t, oldConfig, doh.quicConfig)
	require.NotSame(t, oldConfig.TokenStore, doh.quicConfig.TokenStore)
	require.EqualValues(t, 1, transport.closed.Load())
	require.EqualValues(t, 1, dials.Load())
}

func TestDoHResetCancelsDetachedHTTPDial(t *testing.T) {
	for _, changeNetwork := range []bool{false, true} {
		name := "connection reset"
		if changeNetwork {
			name = "network change"
		}
		t.Run(name, func(t *testing.T) {
			setTestNetwork(t, resolver.NetworkStateAvailable)
			ctx := resilienceContext(t)
			started, ended := make(chan struct{}), make(chan error, 1)
			doh := testDoH(resilienceDoHDialer{dial: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				close(started)
				<-dialCtx.Done()
				ended <- dialCtx.Err()
				return nil, dialCtx.Err()
			}})
			t.Cleanup(doh.ResetConnection)
			requestCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := doh.ExchangeContext(requestCtx, resilienceQuery("detached.test."))
				result <- err
			}()
			receiveResilience(t, ctx, started)
			cancel()
			require.ErrorIs(t, receiveResilience(t, ctx, result), context.Canceled)
			select {
			case err := <-ended:
				t.Fatalf("detached dial stopped before transport reset: %v", err)
			default:
			}
			if changeNetwork {
				resolver.ApplyNetworkState(resolver.NetworkStateOffline)
			} else {
				doh.ResetConnection()
			}
			require.ErrorIs(t, receiveResilience(t, ctx, ended), context.Canceled)
		})
	}
}

func TestDoHResetCancelsDetachedTLSHandshake(t *testing.T) {
	for _, changeNetwork := range []bool{false, true} {
		t.Run(fmt.Sprintf("network-change=%t", changeNetwork), func(t *testing.T) {
			setTestNetwork(t, resolver.NetworkStateAvailable)
			ctx := resilienceContext(t)
			clientConn, serverConn := net.Pipe()
			t.Cleanup(func() { _ = clientConn.Close(); _ = serverConn.Close() })
			deadline, _ := ctx.Deadline()
			require.NoError(t, serverConn.SetDeadline(deadline))
			doh := testDoH(resilienceDoHDialer{dial: func(context.Context, string, string) (net.Conn, error) {
				return clientConn, nil
			}})
			doh.url.Scheme = "https"
			t.Cleanup(doh.ResetConnection)
			result := make(chan error, 1)
			go func() {
				_, err := doh.ExchangeContext(ctx, resilienceQuery("stalled-tls.test."))
				result <- err
			}()
			// Read the ClientHello without replying so the handshake stays in flight.
			_, err := serverConn.Read(make([]byte, 16*1024))
			require.NoError(t, err)
			if changeNetwork {
				resolver.ResetConnection()
			} else {
				doh.ResetConnection()
			}
			require.NoError(t, serverConn.SetReadDeadline(time.Now().Add(time.Second)))
			_, err = serverConn.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			require.ErrorIs(t, receiveResilience(t, ctx, result), context.Canceled)
		})
	}
}

func TestDoHTCPAndTLSShareDialTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout+3*time.Second)
	defer cancel()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close(); _ = serverConn.Close() })
	deadline, _ := ctx.Deadline()
	require.NoError(t, serverConn.SetDeadline(deadline))
	doh := testDoH(resilienceDoHDialer{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case <-time.After(2 * time.Second):
			return clientConn, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}})
	doh.url.Scheme = "https"
	transport, err := doh.createTransport(ctx, ctx)
	require.NoError(t, err)
	dial := transport.(*http.Transport).DialTLSContext
	require.NotNil(t, dial)
	result := make(chan error, 1)
	started := time.Now()
	go func() {
		_, err := dial(ctx, "tcp", doh.url.Host)
		result <- err
	}()
	_, err = serverConn.Read(make([]byte, 16*1024))
	require.NoError(t, err)
	require.ErrorIs(t, receiveResilience(t, ctx, result), context.DeadlineExceeded)
	require.GreaterOrEqual(t, time.Since(started), dialTimeout)
	require.Less(t, time.Since(started), dialTimeout+time.Second)
	_, err = serverConn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

func TestDoHHTTP2SlowErrorKeepsConnection(t *testing.T) {
	for _, status := range []int{stdhttp.StatusTooManyRequests, stdhttp.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			setTestNetwork(t, resolver.NetworkStateAvailable)
			ctx := resilienceContext(t)
			query := resilienceQuery("http2.test.")
			answer := resilienceAnswer(query, "192.0.2.7")
			answer.Id = 0
			wire, err := answer.Pack()
			require.NoError(t, err)
			var requests, dials atomic.Int32
			bodyCanceled := make(chan struct{})
			server := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				if r.ProtoMajor != 2 || r.TLS.ServerName != "doh.test" {
					t.Errorf("unexpected protocol or server name: %s, %q", r.Proto, r.TLS.ServerName)
				}
				if requests.Add(1) == 2 {
					w.WriteHeader(status)
					w.(stdhttp.Flusher).Flush()
					<-r.Context().Done()
					close(bodyCanceled)
					return
				}
				_, _ = w.Write(wire)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			t.Cleanup(server.Close)
			doh := testDoH(resilienceDoHDialer{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
			}})
			doh.url = &url.URL{Scheme: "https", Host: "doh.test:443", Path: "/dns-query"}
			doh.skipCertVerify = true
			t.Cleanup(doh.ResetConnection)

			msg, err := doh.ExchangeContext(ctx, query)
			require.NoError(t, err)
			require.Equal(t, query.Id, msg.Id)
			client := doh.client
			requestCtx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			_, err = doh.ExchangeContext(requestCtx, query)
			require.ErrorContains(t, err, fmt.Sprintf("got %d", status))
			require.NoError(t, requestCtx.Err(), "error response body blocked the query")
			receiveResilience(t, ctx, bodyCanceled)
			require.Same(t, client, doh.client)
			require.Equal(t, dohBackoffInitial, doh.backoff)
			doh.retryAt = time.Time{}
			_, err = doh.ExchangeContext(ctx, query)
			require.NoError(t, err)
			require.EqualValues(t, 1, dials.Load())
			require.EqualValues(t, 3, requests.Load())
		})
	}
}

type dohDeadlineResponseBody struct {
	ctx context.Context
}

func (b dohDeadlineResponseBody) Read([]byte) (int, error) { return 0, io.EOF }

func (b dohDeadlineResponseBody) Close() error {
	<-b.ctx.Done()
	return b.ctx.Err()
}

func TestDoHResponseErrorAtDeadlineKeepsClient(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	doh := testDoH(resilienceDoHDialer{})
	t.Cleanup(doh.ResetConnection)
	ctx, cancel := context.WithTimeout(resilienceContext(t), 100*time.Millisecond)
	defer cancel()
	transport := &resilienceRoundTripper{roundTrip: func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: dohDeadlineResponseBody{req.Context()}}, nil
	}}
	client := &http.Client{Transport: transport}
	doh.client = client
	_, err := doh.ExchangeContext(ctx, resilienceQuery("response-deadline.test."))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	var responseErr dohResponseError
	require.ErrorAs(t, err, &responseErr)
	require.Same(t, client, doh.client)
	require.Equal(t, dohBackoffInitial, doh.backoff)
	require.Zero(t, transport.closed.Load())
}

func TestDoHConcurrentRequestDeadlinesRetirePoolOnce(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	ctx := resilienceContext(t)
	startedAt := time.Now()
	requestCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	const concurrency = 100
	started, results := make(chan struct{}, concurrency), make(chan error, concurrency)
	var dials atomic.Int32
	doh := testDoH(resilienceDoHDialer{dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected rebuild after timeout")
	}})
	t.Cleanup(doh.ResetConnection)
	transport := &resilienceRoundTripper{roundTrip: func(req *http.Request) (*http.Response, error) {
		started <- struct{}{}
		<-req.Context().Done()
		return nil, req.Context().Err()
	}}
	doh.client = &http.Client{Transport: transport}
	query := resilienceQuery("request-deadline.test.")
	for i := 0; i < concurrency; i++ {
		go func() {
			_, err := doh.ExchangeContext(requestCtx, query)
			results <- err
		}()
	}
	for i := 0; i < concurrency; i++ {
		receiveResilience(t, ctx, started)
	}
	for i := 0; i < concurrency; i++ {
		require.ErrorIs(t, receiveResilience(t, ctx, results), context.DeadlineExceeded)
	}
	require.EqualValues(t, 1, transport.closed.Load())
	require.Zero(t, dials.Load())
	require.Nil(t, doh.client)
	require.Equal(t, dohBackoffInitial, doh.backoff)
	// Freeze the backoff window for this check even if the test runner pauses.
	require.True(t, doh.retryAt.After(startedAt))
	doh.retryAt = time.Now().Add(doh.backoff)
	_, err := doh.ExchangeContext(ctx, query)
	require.ErrorIs(t, err, errDoHBackoff)
}

func TestDoHInFlightCancellationKeepsPool(t *testing.T) {
	for _, networkChange := range []bool{false, true} {
		t.Run(fmt.Sprintf("network-change=%t", networkChange), func(t *testing.T) {
			setTestNetwork(t, resolver.NetworkStateAvailable)
			ctx := resilienceContext(t)
			requestCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			started := make(chan struct{})
			result := make(chan error, 1)
			doh := testDoH(resilienceDoHDialer{})
			t.Cleanup(doh.ResetConnection)
			transport := &resilienceRoundTripper{roundTrip: func(req *http.Request) (*http.Response, error) {
				close(started)
				<-req.Context().Done()
				return nil, req.Context().Err()
			}}
			client := &http.Client{Transport: transport}
			doh.client = client
			go func() {
				_, err := doh.ExchangeContext(requestCtx, resilienceQuery("cancel.test."))
				result <- err
			}()
			receiveResilience(t, ctx, started)
			if networkChange {
				resolver.ResetConnection()
			} else {
				cancel()
			}
			require.ErrorIs(t, receiveResilience(t, ctx, result), context.Canceled)
			require.Same(t, client, doh.client)
			require.Zero(t, transport.closed.Load())
			require.Zero(t, doh.backoff)
		})
	}
}

func TestResolverDoesNotRetryOfflineOrCanceled(t *testing.T) {
	for _, terminal := range []error{resolver.ErrNetworkOffline, context.Canceled} {
		for _, initial := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/initial=%t", terminal, initial), func(t *testing.T) {
				setTestNetwork(t, resolver.NetworkStateAvailable)
				ctx := resilienceContext(t)
				calls := make(chan struct{}, 4)
				var attempts atomic.Int32
				transient := errors.New("transient test failure")
				r := NewResolverFromClient(&resilienceUpstream{exchange: func(context.Context, *D.Msg) (*D.Msg, error) {
					attempt := attempts.Add(1)
					calls <- struct{}{}
					if !initial && attempt == 1 {
						return nil, transient
					}
					return nil, fmt.Errorf("upstream: %w", terminal)
				}})
				_, err := r.ExchangeContext(ctx, resilienceQuery("terminal-error.test."))
				receiveResilience(t, ctx, calls)
				if initial {
					require.ErrorIs(t, err, terminal)
				} else {
					require.ErrorIs(t, err, transient)
					receiveResilience(t, ctx, calls)
				}
				select {
				case <-calls:
					t.Fatal("terminal error launched a retry")
				case <-time.After(50 * time.Millisecond):
				}
			})
		}
	}
}

func TestDHCPDiscoveryResetAndNetworkGeneration(t *testing.T) {
	setTestNetwork(t, resolver.NetworkStateAvailable)
	ctx := resilienceContext(t)
	interfaces, err := iface.Interfaces()
	require.NoError(t, err)
	var ifaceName string
	for name, candidate := range interfaces {
		if candidate.Flags&net.FlagLoopback != 0 {
			if _, err := candidate.PickIPv4Addr(netip.Addr{}); err == nil {
				ifaceName = name
				break
			}
		}
	}
	require.NotEmpty(t, ifaceName, "an IPv4 loopback interface is required")
	d := newDHCPClient(ifaceName)
	r := NewResolverFromClient(d)
	oldStarted, oldCanceled, releaseOld := make(chan struct{}), make(chan struct{}), make(chan struct{})
	newStarted, releaseNew := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	d.lookupDNS = func(discoveryCtx context.Context, _ string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			close(oldStarted)
			<-discoveryCtx.Done()
			close(oldCanceled)
			select {
			case <-releaseOld:
			case <-ctx.Done():
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		close(newStarted)
		select {
		case <-releaseNew:
		case <-ctx.Done():
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
	}
	oldResult := make(chan error, 1)
	go func() {
		_, err := r.ExchangeContext(ctx, resilienceQuery("dhcp-generation.test."))
		oldResult <- err
	}()
	receiveResilience(t, ctx, oldStarted)
	d.lock.Lock()
	oldDone := d.done
	d.lock.Unlock()
	stopResets := make(chan struct{})
	var resetWorkers sync.WaitGroup
	for i := 0; i < 2; i++ {
		resetWorkers.Add(1)
		go func() {
			defer resetWorkers.Done()
			for {
				select {
				case <-stopResets:
					return
				default:
					r.ResetConnection()
					_ = d.Address()
				}
			}
		}()
	}
	defer func() { close(stopResets); resetWorkers.Wait() }()
	resolver.ResetConnection()
	receiveResilience(t, ctx, oldCanceled)
	require.ErrorIs(t, receiveResilience(t, ctx, oldResult), context.Canceled)
	newResult := make(chan error, 1)
	go func() {
		_, err := d.resolve(ctx, resolver.CurrentNetwork())
		newResult <- err
	}()
	receiveResilience(t, ctx, newStarted)
	close(releaseNew)
	require.NoError(t, receiveResilience(t, ctx, newResult))
	close(releaseOld)
	receiveResilience(t, ctx, oldDone)
	require.Equal(t, "udp://192.0.2.2:53", d.Address())
	require.EqualValues(t, 2, calls.Load())
}
