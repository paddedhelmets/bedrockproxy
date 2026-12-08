package netherproxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"testing"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/df-mc/go-nethernet/discovery"
)

// labUpstreamEnv names a real NetherNet LAN host (host:port) to run the
// tunnel against. The tests below are skipped unless it is set, so they need
// no server to speak of in the repository:
//
//	NETHERPROXY_LAB_UPSTREAM=127.0.0.1:7551 go test ./netherproxy -run TestLab -v
const labUpstreamEnv = "NETHERPROXY_LAB_UPSTREAM"

// labTunnel starts a tunnel to the named upstream, or skips the test.
func labTunnel(t *testing.T) *LANTunnel {
	t.Helper()
	upstream := os.Getenv(labUpstreamEnv)
	if upstream == "" {
		t.Skipf("set %s to a NetherNet LAN host to run against a real server", labUpstreamEnv)
	}
	tunnel, err := NewLANTunnel(TunnelConfig{
		BindAddr:     freeUDPPort(t),
		UpstreamAddr: upstream,
		Logger:       log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	return tunnel
}

// labDial dials the upstream through the tunnel with the given signaling
// endpoint and reports how long the connection took.
func labDial(t *testing.T, tunnel *LANTunnel, signaling signalingEndpoint) {
	t.Helper()
	deadline := time.Now().Add(tunnelTestDeadline)
	var id uint64
	for time.Now().Before(deadline) {
		for found := range signaling.Responses() {
			id = found
		}
		if id != 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if id == 0 {
		t.Fatal("the upstream never answered discovery through the tunnel")
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	started := time.Now()
	d := nethernet.Dialer{Log: quiet, AllowIdentitylessServer: true, ConnectionID: rand.Uint64()}
	conn, err := d.DialContext(ctx, fmt.Sprint(id), signaling)
	if err != nil {
		t.Fatalf("dial through the tunnel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	t.Logf("connected to upstream %d through the tunnel in %s", id, time.Since(started).Round(time.Millisecond))
}

// signalingEndpoint is what a dial needs from either LAN signaling protocol.
type signalingEndpoint interface {
	nethernet.Signaling
	Responses() map[uint64][]byte
	Close() error
}

// TestLabTunnelCarriesLegacyClient joins the upstream through the tunnel
// with a legacy-protocol client. Against a Bedrock 1.26.70 server that needs
// the tunnel to acknowledge the server's reliable messages on the client's
// behalf and carry them to it as plain messages.
func TestLabTunnelCarriesLegacyClient(t *testing.T) {
	tunnel := labTunnel(t)
	target, err := net.ResolveUDPAddr("udp4", tunnel.down.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := (discovery.ListenConfig{BroadcastAddress: target}).Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	labDial(t, tunnel, client)

	for key, f := range tunnel.flowsSnapshot() {
		f.mu.Lock()
		bridged := f.bridged
		f.mu.Unlock()
		if bridged&2 == 0 {
			t.Errorf("flow %s reached the client without the tunnel reporting a bridge", key)
		}
	}
}

// TestLabTunnelCarriesVersion1Client joins the upstream through the tunnel
// with a version 1 client, which is what Bedrock 1.26.70 is. Nothing should
// be translated: the tunnel passes the client's reliable messages and
// acknowledgements as they are.
func TestLabTunnelCarriesVersion1Client(t *testing.T) {
	tunnel := labTunnel(t)
	target, err := net.ResolveUDPAddr("udp4", tunnel.down.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewLanPeer(LanPeerConfig{BroadcastAddress: target})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	labDial(t, tunnel, client)

	for key, f := range tunnel.flowsSnapshot() {
		f.mu.Lock()
		bridged := f.bridged
		f.mu.Unlock()
		if bridged != 0 {
			t.Errorf("flow %s was bridged (%d) although both peers speak version 1", key, bridged)
		}
	}
}

// flowsSnapshot returns the tunnel's current flows by client address.
func (t *LANTunnel) flowsSnapshot() map[string]*flow {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]*flow, len(t.flows))
	for key, f := range t.flows {
		out[key] = f
	}
	return out
}
