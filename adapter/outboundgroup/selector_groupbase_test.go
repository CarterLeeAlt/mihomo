package outboundgroup

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func TestSelectorResolveTCPMemberWatchInvalidatesAcrossSwitchBack(t *testing.T) {
	first := adapter.NewProxy(outbound.NewDirectWithOption(outbound.DirectOption{Name: "A"}))
	second := adapter.NewProxy(outbound.NewDirectWithOption(outbound.DirectOption{Name: "B"}))
	pd, err := provider.NewCompatibleProvider("test", []C.Proxy{first, second}, provider.NewHealthCheck(nil, "", 0, 0, true, nil))
	require.NoError(t, err)
	sel, err := NewSelector(GroupCommonOption{Name: "sel"}, SelectorOption{DefaultSelected: "A"}, first, []P.ProxyProvider{pd})
	require.NoError(t, err)

	member1, _, watch1 := sel.ResolveTCPMemberWithWatch(&C.Metadata{})
	require.Equal(t, "A", member1.Name())
	select {
	case <-watch1:
		t.Fatal("watch channel closed before switch")
	default:
	}

	// Setting the same selection must not invalidate in-flight dials.
	require.NoError(t, sel.Set("A"))
	select {
	case <-watch1:
		t.Fatal("same-member Set invalidated watch channel")
	default:
	}

	// Switching A -> B -> A must keep watch1 closed while issuing a fresh open watch2.
	require.NoError(t, sel.Set("B"))
	select {
	case <-watch1:
	default:
		t.Fatal("watch channel was not closed after switch A -> B")
	}
	require.NoError(t, sel.Set("A"))
	select {
	case <-watch1:
	default:
		t.Fatal("watch1 should remain closed after switching back to A")
	}
	member2, _, watch2 := sel.ResolveTCPMemberWithWatch(&C.Metadata{})
	require.Equal(t, "A", member2.Name())
	select {
	case <-watch2:
		t.Fatal("new watch2 channel should be open")
	default:
	}
}

func TestGroupBaseOnDialFailedIgnoresCancelAndOffline(t *testing.T) {
	gb := NewGroupBase(GroupBaseOption{
		Name:           "lb",
		Type:           C.LoadBalance,
		TestTimeout:    5000,
		MaxFailedTimes: 2,
	})
	var triggered atomic.Int32
	for _, err := range []error{
		context.Canceled,
		fmt.Errorf("wrapped: %w", context.Canceled),
		resolver.ErrNetworkOffline,
		fmt.Errorf("wrapped: %w", resolver.ErrNetworkOffline),
	} {
		for i := 0; i < 5; i++ {
			gb.onDialFailed(C.Vless, err, func() { triggered.Add(1) })
		}
	}
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, triggered.Load())
}
