package adapter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type probeAdapter struct {
	C.ProxyAdapter
	dial   func(context.Context, *C.Metadata) (C.Conn, error)
	unwrap func(*C.Metadata, bool) C.Proxy
}

func (*probeAdapter) Name() string           { return "probe-test" }
func (*probeAdapter) Addr() string           { return "" }
func (*probeAdapter) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{} }

func (a *probeAdapter) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	return a.dial(ctx, metadata)
}

func (a *probeAdapter) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	if a.unwrap == nil {
		return nil
	}
	return a.unwrap(metadata, touch)
}

func TestProbeURLLeavesHealthUnchanged(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Error("probe did not use HEAD")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	adapter := new(probeAdapter)
	dialErr := errors.New("test dial failure")
	adapter.dial = func(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
		if metadata.Host == "failed.invalid" {
			return nil, fmt.Errorf("dial probe: %w", dialErr)
		}
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", metadata.RemoteAddress())
		if err != nil {
			return nil, err
		}
		return outbound.NewConn(conn, adapter), nil
	}
	proxy := NewProxy(adapter)
	status204, err := utils.NewUnsignedRanges[uint16]("204")
	require.NoError(t, err)
	status200, err := utils.NewUnsignedRanges[uint16]("200")
	require.NoError(t, err)
	_, err = proxy.URLTest(context.Background(), server.URL, status204)
	require.NoError(t, err)
	history := proxy.DelayHistory()
	extra := proxy.ExtraDelayHistories()
	failedURL := "http://failed.invalid"

	delay, err := proxy.ProbeURL(context.Background(), server.URL, status204)
	require.NoError(t, err)
	require.Positive(t, delay)
	_, err = proxy.ProbeURL(context.Background(), server.URL, status200)
	require.ErrorContains(t, err, "unexpected HTTP status 204")
	_, err = proxy.ProbeURL(context.Background(), failedURL, nil)
	require.ErrorIs(t, err, dialErr)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = proxy.ProbeURL(canceled, server.URL, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, proxy.alive.Load())
	require.True(t, proxy.AliveForTestUrl(server.URL))
	require.True(t, proxy.AliveForTestUrl(failedURL))
	require.Equal(t, history, proxy.DelayHistory())
	require.Equal(t, extra, proxy.ExtraDelayHistories())

	_, err = proxy.URLTest(context.Background(), server.URL, status200)
	require.NoError(t, err)
	require.True(t, proxy.alive.Load())
	require.False(t, proxy.AliveForTestUrl(server.URL))
}

func TestURLTestCancellationLeavesHealthUnchanged(t *testing.T) {
	for _, changeNetwork := range []bool{false, true} {
		name := "caller"
		if changeNetwork {
			name = "network generation"
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{})
			adapter := &probeAdapter{dial: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				close(started)
				<-ctx.Done()
				return nil, fmt.Errorf("adapter dial: %w", ctx.Err())
			}}
			proxy := NewProxy(adapter)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := proxy.URLTest(ctx, C.DefaultTestURL, nil)
				result <- err
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("URLTest did not start")
			}
			if changeNetwork {
				resolver.ResetConnection()
			} else {
				cancel()
			}
			require.ErrorIs(t, <-result, context.Canceled)
			require.True(t, proxy.alive.Load())
			require.True(t, proxy.AliveForTestUrl(C.DefaultTestURL))
			require.Empty(t, proxy.DelayHistory())
			require.Empty(t, proxy.ExtraDelayHistories())
		})
	}
}

func TestURLTestOfflineLeavesHealthUnchanged(t *testing.T) {
	previous := resolver.CurrentNetwork().State
	t.Cleanup(func() { resolver.ApplyNetworkState(previous) })
	resolver.ApplyNetworkState(resolver.NetworkStateAvailable)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	var calls int
	adapter := &probeAdapter{}
	adapter.dial = func(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
		calls++
		if calls > 1 {
			return nil, fmt.Errorf("dial: %w", resolver.ErrNetworkOffline)
		}
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", metadata.RemoteAddress())
		if err != nil {
			return nil, err
		}
		return outbound.NewConn(conn, adapter), nil
	}
	proxy := NewProxy(adapter)
	ctx := context.Background()
	_, err := proxy.URLTest(ctx, server.URL, nil)
	require.NoError(t, err)
	history, extra := proxy.DelayHistory(), proxy.ExtraDelayHistories()

	resolver.ApplyNetworkState(resolver.NetworkStateOffline)
	delay, err := proxy.URLTest(ctx, server.URL, nil)
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	require.Zero(t, delay)
	require.Equal(t, 1, calls)

	resolver.ApplyNetworkState(resolver.NetworkStateAvailable)
	delay, err = proxy.URLTest(ctx, server.URL, nil)
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	require.Zero(t, delay)
	require.Equal(t, 2, calls)
	require.True(t, proxy.alive.Load())
	require.True(t, proxy.AliveForTestUrl(server.URL))
	require.Equal(t, history, proxy.DelayHistory())
	require.Equal(t, extra, proxy.ExtraDelayHistories())
}

func TestProbeURLBypassesGroupDialAndHealthFeedback(t *testing.T) {
	const targetURL = "http://probe.invalid:8080"
	dialErr := errors.New("connection refused")
	var leafDials, groupDials, unwraps int
	leaf := NewProxy(&probeAdapter{dial: func(_ context.Context, metadata *C.Metadata) (C.Conn, error) {
		leafDials++
		require.Equal(t, "probe.invalid:8080", metadata.RemoteAddress())
		return nil, fmt.Errorf("leaf dial: %w", dialErr)
	}})
	var group C.Proxy = leaf
	for i := 0; i < 4; i++ {
		member := group
		group = NewProxy(&probeAdapter{
			unwrap: func(metadata *C.Metadata, touch bool) C.Proxy {
				unwraps++
				require.False(t, touch)
				require.Equal(t, "probe.invalid:8080", metadata.RemoteAddress())
				return member
			},
			dial: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				groupDials++
				_, err := leaf.URLTest(ctx, targetURL, nil)
				return nil, err
			},
		})
	}
	ctx := context.Background()
	_, err := group.(C.URLProber).ProbeURL(ctx, targetURL, nil)
	require.ErrorIs(t, err, dialErr)
	require.Equal(t, 1, leafDials)
	require.Equal(t, 4, unwraps)
	require.Zero(t, groupDials)
	require.True(t, leaf.AliveForTestUrl(targetURL))
	require.Empty(t, leaf.DelayHistory())
	require.Empty(t, leaf.ExtraDelayHistories())

	_, err = group.URLTest(ctx, targetURL, nil)
	require.ErrorIs(t, err, dialErr)
	require.Equal(t, 1, groupDials)
	require.False(t, leaf.AliveForTestUrl(targetURL))
	require.Len(t, leaf.DelayHistory(), 1)
}

func TestProbeURLRejectsProxyGroupCycles(t *testing.T) {
	adapter := new(probeAdapter)
	proxy := NewProxy(adapter)
	var unwraps int
	adapter.unwrap = func(*C.Metadata, bool) C.Proxy {
		unwraps++
		return proxy
	}
	_, err := proxy.ProbeURL(context.Background(), C.DefaultTestURL, nil)
	require.ErrorIs(t, err, C.ErrNotSupport)
	require.Equal(t, 17, unwraps)
}
