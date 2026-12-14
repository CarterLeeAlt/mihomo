package outbound

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/stretchr/testify/require"
)

type vlessTestDialer struct {
	C.Dialer
	conn net.Conn
	err  error
}

func (d vlessTestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, d.err
}

type vlessHandshakeFailure struct {
	net.Conn
	err error
}

func (c vlessHandshakeFailure) Read([]byte) (int, error)    { return 0, c.err }
func (c vlessHandshakeFailure) Write(b []byte) (int, error) { return len(b), nil }

func TestVlessDialStages(t *testing.T) {
	for _, network := range []C.NetWork{C.TCP, C.UDP} {
		t.Run(network.String(), func(t *testing.T) {
			for _, stage := range []string{"TCP/transport dial", "stream handshake", "success"} {
				t.Run(stage, func(t *testing.T) {
					v, err := NewVless(VlessOption{
						Name: "vless-stage-test", Server: "127.0.0.1", Port: 443,
						UUID: "61f98b0d-cbb7-4e63-a26a-6c08ec01dbcb", TLS: stage == "stream handshake",
					})
					require.NoError(t, err)
					cause := &net.OpError{Op: "test", Net: "tcp", Err: syscall.ECONNRESET}
					client, peer := net.Pipe()
					defer client.Close()
					defer peer.Close()
					switch stage {
					case "TCP/transport dial":
						v.dialer = vlessTestDialer{err: cause}
					case "stream handshake":
						v.dialer = vlessTestDialer{conn: vlessHandshakeFailure{Conn: client, err: cause}}
					case "success":
						v.dialer = vlessTestDialer{conn: client}
					}
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					metadata := &C.Metadata{NetWork: network, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443}
					logs := log.Subscribe()
					defer log.UnSubscribe(logs)
					var conn C.Connection
					if network == C.TCP {
						conn, err = v.DialContext(ctx, metadata)
					} else {
						conn, err = v.ListenPacketContext(ctx, metadata)
					}
					if stage != "success" {
						require.Nil(t, conn)
						require.ErrorContains(t, err, stage+" error:")
						require.ErrorIs(t, err, syscall.ECONNRESET)
						var opErr *net.OpError
						require.ErrorAs(t, err, &opErr)
						require.Same(t, cause, opErr)
						if stage == "stream handshake" {
							_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
							_, err := peer.Write([]byte{1})
							require.ErrorIs(t, err, io.ErrClosedPipe)
						}
						return
					}
					require.NoError(t, err)
					defer conn.(interface{ Close() error }).Close()
					require.Equal(t, C.Chain{v.Name()}, conn.Chains())
					for {
						select {
						case event := <-logs:
							if event.LogLevel == log.DEBUG && strings.HasPrefix(event.Payload, "[VLESS] vless-stage-test") {
								require.Regexp(t, `\[VLESS\] vless-stage-test --> 192\.0\.2\.1:443: TCP/transport dial=\d+ms, stream handshake=\d+ms`, event.Payload)
								return
							}
						case <-ctx.Done():
							t.Fatal("missing VLESS timing log")
						}
					}
				})
			}
		})
	}
}
