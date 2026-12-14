//go:build android && cmfa

package dns

import (
	"sync/atomic"

	"github.com/metacubex/mihomo/component/resolver"
)

var systemResolver atomic.Pointer[[]dnsClient]

// ApplyNetworkState updates the Android DNS servers and connectivity in one generation change.
func ApplyNetworkState(state resolver.NetworkState, addr []string) {
	clients := androidDNSClients(addr)
	resolver.ApplyNetworkStateWithUpdate(state, func() { systemResolver.Store(&clients) })
}

func FlushCacheWithDefaultResolver() {
	resolver.ResetConnection()
}

func UpdateSystemDNS(addr []string) {
	clients := androidDNSClients(addr)
	systemResolver.Store(&clients)
}

func androidDNSClients(addr []string) []dnsClient {
	ns := make([]NameServer, 0, len(addr))
	for _, d := range addr {
		ns = append(ns, NameServer{Addr: d})
	}

	return transform(ns, nil)
}

func (c *systemClient) getDnsClients() ([]dnsClient, error) {
	if clients := systemResolver.Load(); clients != nil {
		return *clients, nil
	}
	return nil, nil
}

func (c *systemClient) ResetConnection() {
	clients, _ := c.getDnsClients()
	for _, r := range clients {
		r.ResetConnection()
	}
}
