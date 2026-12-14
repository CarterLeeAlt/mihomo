package tunnel

import (
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/slowdown"
	C "github.com/metacubex/mihomo/constant"
)

var tcpDialHedgeDelay = 1500 * time.Millisecond

const (
	tcpDialMaxAttempts        = 10
	tcpDialBackoffMaxAttempts = 3
	tcpDialBackoffThreshold   = 2
	tcpDialShortFailure       = 250 * time.Millisecond
	tcpDialFastReset          = time.Second
)

type tcpDialNode struct {
	name, provider, address string
}

var (
	tcpDialFailuresMu         sync.Mutex
	tcpDialFailuresGeneration uint64
	tcpDialFailures           = lru.New[tcpDialNode, int](
		lru.WithAge[tcpDialNode, int](30),
		lru.WithSize[tcpDialNode, int](1024),
	)
)

func init() {
	resolver.OnNetworkGenerationChange(func(generation uint64) {
		tcpDialFailuresMu.Lock()
		defer tcpDialFailuresMu.Unlock()
		if tcpDialFailuresGeneration != generation {
			tcpDialFailures.Clear()
			tcpDialFailuresGeneration = generation
		}
	})
}

func tcpDialBackedOff(generation uint64, node tcpDialNode) bool {
	tcpDialFailuresMu.Lock()
	defer tcpDialFailuresMu.Unlock()
	if tcpDialFailuresGeneration != generation || resolver.NetworkGeneration() != generation {
		return false
	}
	failures, _ := tcpDialFailures.Get(node)
	return failures >= tcpDialBackoffThreshold
}

func recordTCPDial(generation uint64, node tcpDialNode, err error, fastFailures int) {
	tcpDialFailuresMu.Lock()
	defer tcpDialFailuresMu.Unlock()
	if resolver.NetworkGeneration() != generation {
		return
	}
	if tcpDialFailuresGeneration != generation {
		tcpDialFailures.Clear()
		tcpDialFailuresGeneration = generation
	}
	if err == nil {
		tcpDialFailures.Delete(node)
		return
	}
	failures, _ := tcpDialFailures.Get(node)
	if fastFailures > 0 {
		failures += fastFailures
		if failures > tcpDialBackoffThreshold {
			failures = tcpDialBackoffThreshold
		}
		tcpDialFailures.Set(node, failures)
	} else if failures < tcpDialBackoffThreshold {
		tcpDialFailures.Delete(node)
	}
}

func stopTCPDialRetry(err error) bool {
	return shouldStopRetry(err) || errors.Is(err, C.ErrNotSupport) || errors.Is(err, resolver.ErrNetworkOffline) ||
		errors.Is(err, context.Canceled)
}

func fastTCPDialFailure(err error, elapsed time.Duration) bool {
	if stopTCPDialRetry(err) || errors.Is(err, context.DeadlineExceeded) || elapsed > tcpDialFastReset {
		return false
	}
	if elapsed <= tcpDialShortFailure || errors.Is(err, io.EOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	if runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(10054)) || errors.Is(err, syscall.Errno(10061))) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "connection reset by peer") || strings.Contains(message, "econnreset") ||
		strings.Contains(message, "connection refused")
}

// resolveTCPTarget pins one leaf proxy through any nested proxy groups that
// implement C.TCPMemberWatcher / C.TCPMemberResolver, preserving exact chain order,
// group health feedback, and selection-invalidation channels.
func resolveTCPTarget(proxy C.Proxy, metadata *C.Metadata) (C.Proxy, func(C.Conn, error) C.Conn, []<-chan struct{}) {
	const maxGroupDepth = 16
	var finishStack []func(C.Conn, error) C.Conn
	var invalidatedChans []<-chan struct{}
	visited := make(map[string]struct{}, 4)
	current := proxy
	for depth := 0; depth < maxGroupDepth && current != nil; depth++ {
		var (
			member      C.Proxy
			finish      func(C.Conn, error) C.Conn
			invalidated <-chan struct{}
		)
		watcher, hasWatcher := current.(C.TCPMemberWatcher)
		resolverGroup, hasResolver := current.(C.TCPMemberResolver)
		if !hasWatcher && !hasResolver {
			break
		}
		name := current.Name()
		if _, seen := visited[name]; seen {
			break
		}
		if hasWatcher {
			member, finish, invalidated = watcher.ResolveTCPMemberWithWatch(metadata)
		} else {
			member, finish = resolverGroup.ResolveTCPMember(metadata)
		}
		if member == nil {
			break
		}
		visited[name] = struct{}{}
		if finish != nil {
			finishStack = append(finishStack, finish)
		}
		if invalidated != nil {
			invalidatedChans = append(invalidatedChans, invalidated)
		}
		current = member
	}
	return current, func(c C.Conn, err error) C.Conn {
		for i := len(finishStack) - 1; i >= 0; i-- {
			c = finishStack[i](c, err)
		}
		return c
	}, invalidatedChans
}

func bindSelectionInvalidation(parent context.Context, invalidatedChans []<-chan struct{}) (context.Context, func() bool, func()) {
	if len(invalidatedChans) == 0 {
		return parent, func() bool { return true }, func() {}
	}
	selectionValid := func() bool {
		for _, ch := range invalidatedChans {
			select {
			case <-ch:
				return false
			default:
			}
		}
		return true
	}
	ctx, cancel := context.WithCancel(parent)
	if !selectionValid() {
		cancel()
		return ctx, selectionValid, cancel
	}
	for _, ch := range invalidatedChans {
		ch := ch
		go func() {
			select {
			case <-ch:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, selectionValid, cancel
}

// dialTCP only retries outer dialing. The caller may write application data
// once this function has handed back the selected connection.
func dialTCP(ctx context.Context, proxy C.Proxy, metadata *C.Metadata, logError func(error)) (C.Conn, error) {
	target, finish, invalidatedChans := resolveTCPTarget(proxy, metadata)
	dialCtx, selectionValid, cleanup := bindSelectionInvalidation(ctx, invalidatedChans)
	defer cleanup()
	conn, err := dialResolvedTCP(dialCtx, target, metadata, selectionValid, logError)
	return finish(conn, err), err
}

func dialResolvedTCP(ctx context.Context, proxy C.Proxy, metadata *C.Metadata, selectionValid func() bool, logError func(error)) (C.Conn, error) {
	switch proxy.Type() {
	case C.Selector, C.Fallback, C.URLTest, C.LoadBalance:
		// Fallback for custom/mock groups that do not implement C.TCPMemberResolver:
		// a second call through a group could choose a different member.
		if resolver.CurrentNetwork().State == resolver.NetworkStateOffline {
			return nil, resolver.ErrNetworkOffline
		}
		conn, err := dialSelectedTCP(ctx, proxy, metadata, selectionValid)
		if err != nil {
			logError(err)
		}
		return conn, err
	case C.Direct, C.Reject, C.RejectDrop, C.Pass, C.Compatible:
		dialCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		return retry(dialCtx, func(ctx context.Context) (C.Conn, error) {
			conn, err := dialSelectedTCP(ctx, proxy, metadata, selectionValid)
			if !selectionValid() {
				cancel()
			}
			return conn, err
		}, logError)
	}

	generation := resolver.NetworkGeneration()
	node := tcpDialNode{proxy.Name(), proxy.ProxyInfo().ProviderName, proxy.Addr()}
	backoff := slowdown.New()
	limit := tcpDialMaxAttempts
	var err error
	for attempts := 0; attempts < limit; {
		if ctx.Err() != nil {
			return nil, errors.Join(err, ctx.Err())
		}
		if !selectionValid() {
			return nil, context.Canceled
		}
		network := resolver.CurrentNetwork()
		if network.State == resolver.NetworkStateOffline {
			return nil, resolver.ErrNetworkOffline
		}
		if network.Generation != generation {
			generation = network.Generation
			attempts, limit, backoff = 0, tcpDialMaxAttempts, slowdown.New()
		}
		if tcpDialBackedOff(generation, node) {
			limit = tcpDialBackoffMaxAttempts
			if attempts >= limit {
				break
			}
		}
		allowHedge := func() bool {
			return limit-attempts > 1 && !tcpDialBackedOff(generation, node)
		}
		var conn C.Conn
		var started, fastFailures int
		conn, started, fastFailures, err = raceTCPDial(ctx, network, proxy, metadata, selectionValid, allowHedge)
		attempts += started
		if !selectionValid() {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, context.Canceled
		}
		// Network cancellation can arrive before the new snapshot is published.
		// IfCurrent waits for publication before deciding whether to retry.
		if ctx.Err() == nil && errors.Is(err, context.Canceled) && !network.IfCurrent(func() {}) {
			attempts = 0
			continue
		}
		if err == nil || ctx.Err() == nil && !stopTCPDialRetry(err) {
			recordTCPDial(generation, node, err, fastFailures)
		}
		if err == nil {
			return conn, nil
		}
		logError(err)
		if tcpDialBackedOff(generation, node) {
			limit = tcpDialBackoffMaxAttempts
		}
		if attempts >= limit || ctx.Err() != nil ||
			(stopTCPDialRetry(err) && !errors.Is(err, context.Canceled)) || backoff.Wait(ctx) != nil {
			break
		}
	}
	return nil, err
}

func dialSelectedTCP(ctx context.Context, proxy C.Proxy, metadata *C.Metadata, selectionValid func() bool) (C.Conn, error) {
	if !selectionValid() {
		return nil, context.Canceled
	}
	conn, err := proxy.DialContext(ctx, metadata)
	if !selectionValid() {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, context.Canceled
	}
	return conn, err
}

type tcpDialResult struct {
	conn     C.Conn
	metadata *C.Metadata
	err      error
	attempt  int
	fast     bool
}

func raceTCPDial(ctx context.Context, network resolver.NetworkSnapshot, proxy C.Proxy, metadata *C.Metadata, selectionValid, allowHedge func() bool) (C.Conn, int, int, error) {
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !selectionValid() {
			return context.Canceled
		}
		return network.Context.Err()
	}
	if err := check(); err != nil {
		return nil, 0, 0, err
	}
	// The unbuffered channel transfers ownership only to a live receiver.
	// An abandoned dial always closes its connection, even if it ignored cancellation.
	results := make(chan tcpDialResult)
	var cancels [2]context.CancelFunc
	started, pending, winner := 0, 0, -1
	defer func() {
		for i := 0; i < started; i++ {
			if i != winner {
				cancels[i]()
			}
		}
	}()
	start := func() {
		attempt := started
		dialCtx, cancel := context.WithCancel(ctx)
		cancels[attempt] = cancel
		started++
		pending++
		dialMetadata := metadata.Clone()
		go func() {
			startTime := time.Now()
			var conn C.Conn
			err := check()
			if err == nil {
				conn, err = proxy.DialContext(dialCtx, dialMetadata)
			}
			if err != nil && conn != nil {
				_ = conn.Close()
				conn = nil
			}
			result := tcpDialResult{conn: conn, metadata: dialMetadata, err: err, attempt: attempt}
			if err != nil {
				result.fast = fastTCPDialFailure(err, time.Since(startTime))
			}
			select {
			case results <- result:
			case <-dialCtx.Done():
				if conn != nil {
					_ = conn.Close()
				}
			}
		}()
	}
	start()
	var hedge <-chan time.Time
	if allowHedge() {
		timer := time.NewTimer(tcpDialHedgeDelay)
		defer timer.Stop()
		hedge = timer.C
	}
	var err error
	fastFailures := 0
	for pending > 0 {
		var result tcpDialResult
		select {
		case result = <-results:
		case <-ctx.Done():
			return nil, started, 0, errors.Join(err, ctx.Err())
		case <-network.Context.Done():
			return nil, started, 0, errors.Join(err, network.Context.Err())
		case <-hedge:
			hedge = nil
			select {
			case result = <-results:
			default:
				if checkErr := check(); checkErr != nil {
					return nil, started, 0, errors.Join(err, checkErr)
				}
				if allowHedge() {
					start()
				}
				continue
			}
		}
		pending--
		if checkErr := check(); checkErr != nil {
			if result.conn != nil {
				_ = result.conn.Close()
			}
			return nil, started, 0, errors.Join(err, result.err, checkErr)
		}
		if result.err == nil {
			winner = result.attempt
			*metadata = *result.metadata
			return result.conn, started, 0, nil
		}
		if result.fast {
			fastFailures++
		} else {
			fastFailures = 0
		}
		err = errors.Join(err, result.err)
	}
	return nil, started, fastFailures, err
}
