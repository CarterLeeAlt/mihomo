package dns

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/dhcp"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	D "github.com/miekg/dns"
)

const (
	IfaceTTL    = time.Second * 20
	DHCPTTL     = time.Hour
	DHCPTimeout = time.Minute
)

type dhcpClient struct {
	ifaceName string
	lookupDNS func(context.Context, string) ([]netip.Addr, error)

	lock            sync.Mutex
	generation      uint64
	ifaceInvalidate time.Time
	dnsInvalidate   time.Time

	ifaceAddr netip.Prefix
	done      chan struct{}
	clients   []dnsClient
	err       error
}

var _ dnsClient = (*dhcpClient)(nil)

// Address implements dnsClient
func (d *dhcpClient) Address() string {
	clients := d.snapshotClients()
	addrs := make([]string, 0, len(clients))
	for _, c := range clients {
		addrs = append(addrs, c.Address())
	}
	return strings.Join(addrs, ",")
}

func (d *dhcpClient) ExchangeContext(ctx context.Context, m *D.Msg) (msg *D.Msg, err error) {
	network := resolver.CurrentNetwork()
	if network.State == resolver.NetworkStateOffline {
		return nil, resolver.ErrNetworkOffline
	}
	ctx, cancel := network.Bind(ctx)
	defer cancel()
	clients, err := d.resolve(ctx, network)
	if err != nil {
		return nil, err
	}

	msg, _, err = batchExchange(ctx, clients, m)
	return
}

func (d *dhcpClient) ResetConnection() {
	for _, client := range d.snapshotClients() {
		client.ResetConnection()
	}
}

func (d *dhcpClient) snapshotClients() []dnsClient {
	d.lock.Lock()
	defer d.lock.Unlock()
	return append([]dnsClient(nil), d.clients...)
}

func (d *dhcpClient) resolve(ctx context.Context, network resolver.NetworkSnapshot) ([]dnsClient, error) {
	d.lock.Lock()
	if err := network.Context.Err(); err != nil {
		d.lock.Unlock()
		return nil, err
	}
	if d.generation != network.Generation {
		d.generation = network.Generation
		d.ifaceInvalidate = time.Time{}
		d.dnsInvalidate = time.Time{}
		d.done, d.clients, d.err = nil, nil, nil
	}
	invalidated, err := d.invalidate()
	if err != nil {
		d.err = err
	} else if invalidated {
		done := make(chan struct{})
		d.done = done
		go d.discover(network, done)
	}

	d.lock.Unlock()

	for {
		d.lock.Lock()
		res, err, done := d.clients, d.err, d.done
		d.lock.Unlock()

		if err := network.Context.Err(); err != nil {
			return nil, err
		}
		// initializing
		if res == nil && err == nil {
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-network.Context.Done():
				return nil, network.Context.Err()
			}
		}

		// dirty return
		return res, err
	}
}

func (d *dhcpClient) discover(network resolver.NetworkSnapshot, done chan struct{}) {
	defer close(done)
	ctx, cancel := context.WithTimeout(network.Context, DHCPTimeout)
	defer cancel()

	var clients []dnsClient
	addresses, err := d.lookupDNS(ctx, d.ifaceName)
	if err == nil {
		servers := make([]NameServer, 0, len(addresses))
		for _, addr := range addresses {
			servers = append(servers, NameServer{
				Addr:      net.JoinHostPort(addr.String(), "53"),
				ProxyName: d.ifaceName,
			})
		}
		clients = transform(servers, nil)
	}

	network.IfCurrent(func() {
		d.lock.Lock()
		defer d.lock.Unlock()
		d.done = nil
		d.clients = clients
		d.err = err
	})
}

func (d *dhcpClient) invalidate() (bool, error) {
	if time.Now().Before(d.ifaceInvalidate) {
		return false, nil
	}

	d.ifaceInvalidate = time.Now().Add(IfaceTTL)

	ifaceObj, err := iface.ResolveInterface(d.ifaceName)
	if err != nil {
		return false, err
	}

	addr, err := ifaceObj.PickIPv4Addr(netip.Addr{})
	if err != nil {
		return false, err
	}

	if time.Now().Before(d.dnsInvalidate) && d.ifaceAddr == addr {
		return false, nil
	}

	d.dnsInvalidate = time.Now().Add(DHCPTTL)
	d.ifaceAddr = addr

	return d.done == nil, nil
}

func newDHCPClient(ifaceName string) *dhcpClient {
	return &dhcpClient{ifaceName: ifaceName, lookupDNS: dhcp.ResolveDNSFromDHCP}
}
