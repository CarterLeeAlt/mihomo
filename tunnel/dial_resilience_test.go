package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type tcpDialTestProxy struct {
	C.Proxy
	name string
	kind C.AdapterType
	dial func(context.Context, *C.Metadata) (C.Conn, error)
}

func (p tcpDialTestProxy) Name() string           { return p.name }
func (p tcpDialTestProxy) Type() C.AdapterType    { return p.kind }
func (p tcpDialTestProxy) Addr() string           { return "192.0.2.1:443" }
func (p tcpDialTestProxy) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{} }
func (p tcpDialTestProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	return p.dial(ctx, m)
}

type tcpDialTestConn struct {
	C.Conn
	closed chan struct{}
	write  func([]byte) (int, error)
	once   sync.Once
}

func (c *tcpDialTestConn) NeedHandshake() bool         { return c.write != nil }
func (c *tcpDialTestConn) Write(p []byte) (int, error) { return c.write(p) }
func (c *tcpDialTestConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func tcpDialTestContext(t *testing.T, delay time.Duration) context.Context {
	t.Helper()
	previous := tcpDialHedgeDelay
	tcpDialHedgeDelay = delay
	t.Cleanup(func() { tcpDialHedgeDelay = previous })
	ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	t.Cleanup(cancel)
	return ctx
}

func waitTCPDialTest(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dial or connection cleanup")
	}
}

func TestTCPDialAllowsSlowPrimaryToWin(t *testing.T) {
	for _, lateConn := range []bool{false, true} {
		t.Run(fmt.Sprintf("late-connection=%t", lateConn), func(t *testing.T) {
			ctx := tcpDialTestContext(t, 20*time.Millisecond)
			winner := &tcpDialTestConn{closed: make(chan struct{})}
			loser := &tcpDialTestConn{closed: make(chan struct{})}
			started, canceled := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			proxy := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(dialCtx context.Context, metadata *C.Metadata) (C.Conn, error) {
				if calls.Add(1) == 1 {
					select {
					case <-started:
						metadata.Host = "winner.test"
						return winner, nil
					case <-dialCtx.Done():
						return nil, dialCtx.Err()
					}
				}
				close(started)
				metadata.Host = "loser.test"
				if !lateConn {
					return nil, io.EOF
				}
				<-dialCtx.Done()
				close(canceled)
				return loser, nil
			}}
			metadata := &C.Metadata{}
			conn, err := dialTCP(ctx, proxy, metadata, func(error) {})
			require.NoError(t, err)
			require.Same(t, winner, conn)
			require.Equal(t, "winner.test", metadata.Host)
			defer conn.Close()
			require.EqualValues(t, 2, calls.Load())
			if lateConn {
				waitTCPDialTest(t, canceled)
				waitTCPDialTest(t, loser.closed)
			}
			select {
			case <-winner.closed:
				t.Fatal("winning connection was closed")
			default:
			}
		})
	}
}

func TestTCPDialHedgeWinsAndClosesLatePrimary(t *testing.T) {
	ctx := tcpDialTestContext(t, 20*time.Millisecond)
	parent, cancel := context.WithCancel(ctx)
	defer cancel()
	winner := &tcpDialTestConn{closed: make(chan struct{})}
	loser := &tcpDialTestConn{closed: make(chan struct{})}
	canceled := make(chan struct{})
	var calls atomic.Int32
	proxy := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(dialCtx context.Context, _ *C.Metadata) (C.Conn, error) {
		if calls.Add(1) == 1 {
			<-dialCtx.Done()
			close(canceled)
			<-parent.Done()
			return loser, nil
		}
		return winner, nil
	}}
	started := time.Now()
	conn, err := dialTCP(parent, proxy, &C.Metadata{}, func(error) {})
	require.NoError(t, err)
	require.Same(t, winner, conn)
	defer conn.Close()
	require.GreaterOrEqual(t, time.Since(started), tcpDialHedgeDelay)
	require.Less(t, time.Since(started), 2*time.Second)
	require.EqualValues(t, 2, calls.Load())
	waitTCPDialTest(t, canceled)
	cancel()
	waitTCPDialTest(t, loser.closed)
}

func TestTCPDialFastFailureDoesNotWaitForHedge(t *testing.T) {
	ctx := tcpDialTestContext(t, 1500*time.Millisecond)
	proxy := tcpDialTestProxy{kind: C.Vless, dial: func(context.Context, *C.Metadata) (C.Conn, error) {
		return nil, io.EOF
	}}
	started := time.Now()
	always := func() bool { return true }
	_, attempts, fast, err := raceTCPDial(ctx, resolver.CurrentNetwork(), proxy, &C.Metadata{}, always, always)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 1, attempts)
	require.Equal(t, 1, fast)
	require.Less(t, time.Since(started), time.Second)
}

func TestTCPDialDeadlineClosesLateConnections(t *testing.T) {
	parent := tcpDialTestContext(t, 15*time.Millisecond)
	ctx, cancel := context.WithTimeout(parent, 200*time.Millisecond)
	defer cancel()
	lateConnections := [2]*tcpDialTestConn{
		{closed: make(chan struct{})},
		{closed: make(chan struct{})},
	}
	var calls atomic.Int32
	proxy := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(dialCtx context.Context, _ *C.Metadata) (C.Conn, error) {
		conn := lateConnections[calls.Add(1)-1]
		<-dialCtx.Done()
		return conn, nil
	}}
	conn, err := dialTCP(ctx, proxy, &C.Metadata{}, func(error) {})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, conn)
	require.EqualValues(t, 2, calls.Load())
	for _, late := range lateConnections {
		waitTCPDialTest(t, late.closed)
	}
}

func TestTCPDialBackoffScopesAndClears(t *testing.T) {
	for _, resetNetwork := range []bool{false, true} {
		t.Run(fmt.Sprintf("network-reset=%t", resetNetwork), func(t *testing.T) {
			ctx := tcpDialTestContext(t, 15*time.Millisecond)
			generation := resolver.NetworkGeneration()
			var calls atomic.Int32
			proxy := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(context.Context, *C.Metadata) (C.Conn, error) {
				calls.Add(1)
				return nil, fmt.Errorf("handshake: %w", syscall.ECONNRESET)
			}}
			key := tcpDialNode{proxy.Name(), "", proxy.Addr()}
			_, err := dialTCP(ctx, proxy, &C.Metadata{}, func(error) {})
			require.ErrorIs(t, err, syscall.ECONNRESET)
			require.EqualValues(t, tcpDialBackoffMaxAttempts, calls.Load())
			require.True(t, tcpDialBackedOff(generation, key))
			require.False(t, tcpDialBackedOff(generation, tcpDialNode{proxy.Name(), "other-provider", proxy.Addr()}))

			winner := &tcpDialTestConn{closed: make(chan struct{})}
			calls.Store(0)
			proxy.dial = func(dialCtx context.Context, _ *C.Metadata) (C.Conn, error) {
				calls.Add(1)
				select {
				case <-time.After(3 * tcpDialHedgeDelay):
					return winner, nil
				case <-dialCtx.Done():
					return nil, dialCtx.Err()
				}
			}
			if resetNetwork {
				resolver.ResetConnection()
				require.False(t, tcpDialBackedOff(resolver.NetworkGeneration(), key))
			} else {
				conn, err := dialTCP(ctx, proxy, &C.Metadata{}, func(error) {})
				require.NoError(t, err)
				require.EqualValues(t, 1, calls.Load())
				require.False(t, tcpDialBackedOff(generation, key))
				_ = conn.Close()
			}
			calls.Store(0)
			loserCanceled := make(chan struct{})
			proxy.dial = func(dialCtx context.Context, _ *C.Metadata) (C.Conn, error) {
				if calls.Add(1) == 1 {
					<-dialCtx.Done()
					close(loserCanceled)
					return nil, dialCtx.Err()
				}
				return &tcpDialTestConn{closed: make(chan struct{})}, nil
			}
			conn, err := dialTCP(ctx, proxy, &C.Metadata{}, func(error) {})
			require.NoError(t, err)
			defer conn.Close()
			waitTCPDialTest(t, loserCanceled)
			require.EqualValues(t, 2, calls.Load())
		})
	}
}

func TestTCPDialWithoutHedge(t *testing.T) {
	ctx := tcpDialTestContext(t, time.Millisecond)
	for _, kind := range []C.AdapterType{C.Selector, C.Fallback, C.URLTest, C.LoadBalance, C.Direct, C.Reject, C.RejectDrop, C.Pass, C.Compatible} {
		t.Run(kind.String(), func(t *testing.T) {
			var calls atomic.Int32
			var dialErr error = resolver.ErrIPNotFound
			switch kind {
			case C.Selector, C.Fallback, C.URLTest, C.LoadBalance:
				dialErr = io.EOF
			}
			proxy := tcpDialTestProxy{kind: kind, dial: func(context.Context, *C.Metadata) (C.Conn, error) {
				calls.Add(1)
				time.Sleep(5 * time.Millisecond)
				return nil, dialErr
			}}
			_, err := dialTCP(ctx, proxy, &C.Metadata{}, func(error) {})
			require.ErrorIs(t, err, dialErr)
			require.EqualValues(t, 1, calls.Load())
		})
	}
}

func TestHandleTCPConnDoesNotReplayFailedEarlyWrite(t *testing.T) {
	ctx := tcpDialTestContext(t, 20*time.Millisecond)
	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	previousStatus, previousProxies := status.Load(), proxies
	t.Cleanup(func() { status.Store(previousStatus); proxies = previousProxies })
	status.Store(Running)
	const payload = "one application write"
	firstWrite := errors.New("failed after accepting part of the payload")
	writes := make(chan string, 4)
	var calls atomic.Int32
	remote := &tcpDialTestConn{closed: make(chan struct{}), write: func(p []byte) (int, error) {
		writes <- string(p)
		return len(p) / 2, firstWrite
	}}
	proxy := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(context.Context, *C.Metadata) (C.Conn, error) {
		calls.Add(1)
		return remote, nil
	}}
	proxies = map[string]C.Proxy{proxy.Name(): proxy}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Tunnel.HandleTCPConn(inbound, &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: "payload.test", DstPort: 443, SpecialProxy: proxy.Name()})
	}()
	deadline, _ := ctx.Deadline()
	require.NoError(t, client.SetWriteDeadline(deadline))
	_, err := client.Write([]byte(payload))
	require.NoError(t, err)
	waitTCPDialTest(t, done)
	waitTCPDialTest(t, remote.closed)
	require.EqualValues(t, 1, calls.Load())
	require.Len(t, writes, 1)
	require.Equal(t, payload, <-writes)
}

type tcpDialTestGroup struct {
	tcpDialTestProxy
	resolve func(*C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn)
}

func (g tcpDialTestGroup) Adapter() C.ProxyAdapter { return g }

func (g tcpDialTestGroup) ResolveTCPMember(metadata *C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn) {
	return g.resolve(metadata)
}

func TestDialTCPPinsGroupMemberOnceForHedgeAndPreservesChain(t *testing.T) {
	ctx := tcpDialTestContext(t, 20*time.Millisecond)
	var leafCalls, otherCalls, resolveCalls atomic.Int32
	firstAttempt := make(chan struct{})
	firstConn := &tcpDialTestConn{closed: make(chan struct{})}
	secondConn := &tcpDialTestConn{closed: make(chan struct{})}
	leaf := tcpDialTestProxy{name: "pinned-leaf", kind: C.Vless, dial: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
		if leafCalls.Add(1) == 1 {
			close(firstAttempt)
			<-ctx.Done()
			return firstConn, nil
		}
		return secondConn, nil
	}}
	other := tcpDialTestProxy{name: "other-leaf", kind: C.Vless, dial: func(context.Context, *C.Metadata) (C.Conn, error) {
		otherCalls.Add(1)
		return nil, errors.New("must not switch to another member")
	}}
	var chainOrder []string
	inner := tcpDialTestGroup{
		tcpDialTestProxy: tcpDialTestProxy{name: "inner-group", kind: C.LoadBalance},
		resolve: func(*C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn) {
			if resolveCalls.Add(1) == 1 {
				return leaf, func(c C.Conn, err error) C.Conn {
					if err == nil && c != nil {
						chainOrder = append(chainOrder, "inner-group")
					}
					return c
				}
			}
			return other, nil
		},
	}
	outer := tcpDialTestGroup{
		tcpDialTestProxy: tcpDialTestProxy{name: "outer-selector", kind: C.Selector},
		resolve: func(*C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn) {
			return inner, func(c C.Conn, err error) C.Conn {
				if err == nil && c != nil {
					chainOrder = append(chainOrder, "outer-selector")
				}
				return c
			}
		},
	}
	conn, err := dialTCP(ctx, outer, &C.Metadata{}, func(error) {})
	require.NoError(t, err)
	require.Same(t, secondConn, conn)
	waitTCPDialTest(t, firstAttempt)
	waitTCPDialTest(t, firstConn.closed)
	require.EqualValues(t, 1, resolveCalls.Load())
	require.EqualValues(t, 2, leafCalls.Load())
	require.EqualValues(t, 0, otherCalls.Load())
	require.Equal(t, []string{"inner-group", "outer-selector"}, chainOrder)
}

type tcpDialTestSelector struct {
	tcpDialTestGroup
	mu       sync.Mutex
	selected C.Proxy
	ch       chan struct{}
}

func (s *tcpDialTestSelector) Adapter() C.ProxyAdapter { return s }

func (s *tcpDialTestSelector) ResolveTCPMemberWithWatch(*C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn, <-chan struct{}) {
	s.mu.Lock()
	member := s.selected
	ch := s.ch
	s.mu.Unlock()
	return member, nil, ch
}

func (s *tcpDialTestSelector) selectMember(next C.Proxy) {
	s.mu.Lock()
	if s.selected.Name() != next.Name() {
		s.selected = next
		close(s.ch)
		s.ch = make(chan struct{})
	}
	s.mu.Unlock()
}

func tcpDialSelector(name string, member, replacement C.Proxy) *tcpDialTestSelector {
	selector := &tcpDialTestSelector{
		selected: member,
		ch:       make(chan struct{}),
	}
	selector.tcpDialTestProxy = tcpDialTestProxy{name: name, kind: C.Selector}
	selector.resolve = func(*C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn) {
		selector.mu.Lock()
		m := selector.selected
		selector.mu.Unlock()
		return m, nil
	}
	_ = replacement
	return selector
}

func TestTCPDialStopsWhenSelectorChanges(t *testing.T) {
	for _, mode := range []string{"failure before retry", "slow primary before hedge", "both hedged dials hung", "switch away and back"} {
		t.Run(mode, func(t *testing.T) {
			delay := time.Second
			if mode == "slow primary before hedge" {
				delay = 150 * time.Millisecond
			} else if mode == "both hedged dials hung" {
				delay = 20 * time.Millisecond
			}
			ctx := tcpDialTestContext(t, delay)
			started1, started2, released := make(chan struct{}), make(chan struct{}), make(chan struct{})
			canceled1, canceled2 := make(chan struct{}), make(chan struct{})
			late := &tcpDialTestConn{closed: make(chan struct{})}
			var oldCalls, newCalls atomic.Int32
			old := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				call := oldCalls.Add(1)
				if call == 1 {
					close(started1)
					if mode == "switch away and back" {
						<-released
						return late, nil
					}
					select {
					case <-ctx.Done():
						close(canceled1)
						return nil, ctx.Err()
					case <-released:
						return nil, syscall.ECONNRESET
					}
				}
				if mode == "both hedged dials hung" && call == 2 {
					close(started2)
					<-ctx.Done()
					close(canceled2)
					return nil, ctx.Err()
				}
				return nil, errors.New("old node dialed unexpectedly")
			}}
			other := tcpDialTestProxy{name: "new", kind: C.Vless, dial: func(context.Context, *C.Metadata) (C.Conn, error) {
				newCalls.Add(1)
				return nil, errors.New("must keep the original pinned node")
			}}
			inner := tcpDialSelector("inner", old, other)
			outer := tcpDialSelector("outer", inner, other)
			result := make(chan error, 1)
			go func() {
				conn, err := dialTCP(ctx, outer, &C.Metadata{}, func(error) {})
				if conn != nil {
					_ = conn.Close()
					err = fmt.Errorf("returned old connection: %v", err)
				}
				result <- err
			}()
			waitTCPDialTest(t, started1)
			if mode == "both hedged dials hung" {
				waitTCPDialTest(t, started2)
			}
			switchStart := time.Now()
			if mode == "switch away and back" {
				// Switch A -> B -> A while A's pre-switch dial is still in flight.
				inner.selectMember(other)
				inner.selectMember(old)
			} else {
				inner.selectMember(other)
			}
			if mode == "failure before retry" || mode == "switch away and back" {
				close(released)
			}
			select {
			case err := <-result:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("selector change did not stop dialing immediately")
			}
			require.Less(t, time.Since(switchStart), 500*time.Millisecond)
			switch mode {
			case "switch away and back":
				waitTCPDialTest(t, late.closed)
				require.EqualValues(t, 1, oldCalls.Load())
			case "both hedged dials hung":
				waitTCPDialTest(t, canceled1)
				waitTCPDialTest(t, canceled2)
				require.EqualValues(t, 2, oldCalls.Load())
			case "slow primary before hedge":
				waitTCPDialTest(t, canceled1)
				require.EqualValues(t, 1, oldCalls.Load())
			default:
				require.EqualValues(t, 1, oldCalls.Load())
			}
			require.Zero(t, newCalls.Load())
			tcpDialFailuresMu.Lock()
			failures, _ := tcpDialFailures.Get(tcpDialNode{old.Name(), "", old.Addr()})
			tcpDialFailuresMu.Unlock()
			require.Zero(t, failures)
		})
	}
}

func TestTCPDialOfflineBlocksLiteralProxyAndStopsPendingDial(t *testing.T) {
	previous := resolver.CurrentNetwork().State
	t.Cleanup(func() { resolver.ApplyNetworkState(previous) })
	resolver.ApplyNetworkState(resolver.NetworkStateOffline)
	ctx := tcpDialTestContext(t, 150*time.Millisecond)
	started, canceled := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	proxy := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
		if calls.Add(1) != 1 {
			return nil, errors.New("unexpected second dial")
		}
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}}
	conn, err := dialTCP(ctx, proxy, &C.Metadata{}, func(error) {})
	require.Nil(t, conn)
	require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	require.Zero(t, calls.Load())
	for _, kind := range []C.AdapterType{C.Direct, C.Reject, C.RejectDrop, C.Pass, C.Compatible} {
		local := tcpDialTestProxy{kind: kind, dial: func(context.Context, *C.Metadata) (C.Conn, error) {
			return nil, resolver.ErrIPNotFound
		}}
		_, err := dialTCP(ctx, local, &C.Metadata{}, func(error) {})
		require.ErrorIs(t, err, resolver.ErrIPNotFound)
	}
	resolver.ApplyNetworkState(resolver.NetworkStateAvailable)
	result := make(chan error, 1)
	go func() {
		_, err := dialTCP(ctx, proxy, &C.Metadata{}, func(error) {})
		result <- err
	}()
	waitTCPDialTest(t, started)
	resolver.ApplyNetworkState(resolver.NetworkStateOffline)
	select {
	case err := <-result:
		require.ErrorIs(t, err, resolver.ErrNetworkOffline)
	case <-ctx.Done():
		t.Fatal("offline transition did not stop dialing")
	}
	waitTCPDialTest(t, canceled)
	require.EqualValues(t, 1, calls.Load())
}

func TestTCPDialRetriesPinnedNodeAfterNetworkChange(t *testing.T) {
	previous := resolver.CurrentNetwork().State
	t.Cleanup(func() { resolver.ApplyNetworkState(previous) })
	resolver.ApplyNetworkState(resolver.NetworkStateAvailable)
	oldNetwork := resolver.CurrentNetwork()
	ctx := tcpDialTestContext(t, time.Second)
	winner := &tcpDialTestConn{closed: make(chan struct{})}
	var calls, resolutions, logged atomic.Int32
	proxy := tcpDialTestProxy{name: t.Name(), kind: C.Vless, dial: func(_ context.Context, _ *C.Metadata) (C.Conn, error) {
		if calls.Add(1) == 1 {
			resolver.ResetConnection()
			return nil, fmt.Errorf("proxy DNS: %w", oldNetwork.Context.Err())
		}
		return winner, nil
	}}
	group := tcpDialTestGroup{
		tcpDialTestProxy: tcpDialTestProxy{name: "load-balance", kind: C.LoadBalance},
		resolve: func(*C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn) {
			resolutions.Add(1)
			return proxy, nil
		},
	}
	conn, err := dialTCP(ctx, group, &C.Metadata{}, func(error) { logged.Add(1) })
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.Same(t, winner, conn)
	require.NoError(t, ctx.Err())
	require.NotEqual(t, oldNetwork.Generation, resolver.NetworkGeneration())
	require.EqualValues(t, 2, calls.Load())
	require.EqualValues(t, 1, resolutions.Load())
	require.Zero(t, logged.Load())
}
