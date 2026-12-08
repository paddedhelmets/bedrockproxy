package netherproxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/df-mc/go-nethernet/discovery"
)

// shortenRetries makes unacknowledged sends give up quickly for a test.
func shortenRetries(t *testing.T) {
	t.Helper()
	first, max, attempts := lanPeerFirstRetry, lanPeerMaxRetry, lanPeerSendAttempts
	lanPeerFirstRetry, lanPeerMaxRetry, lanPeerSendAttempts = 20*time.Millisecond, 20*time.Millisecond, 4
	t.Cleanup(func() {
		lanPeerFirstRetry, lanPeerMaxRetry, lanPeerSendAttempts = first, max, attempts
	})
}

// newPeer starts a quiet peer and closes it with the test.
func newPeer(t *testing.T, cfg LanPeerConfig) *LanPeer {
	t.Helper()
	cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	if cfg.BindAddr == "" {
		cfg.BindAddr = "127.0.0.1:0"
	}
	p, err := NewLanPeer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// peerAddr is a peer's UDP address, for another peer to aim at.
func peerAddr(t *testing.T, p *LanPeer) *net.UDPAddr {
	t.Helper()
	addr, ok := p.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("peer address %T", p.LocalAddr())
	}
	return addr
}

// awaitResponse waits until a peer has discovered a network ID.
func awaitResponse(t *testing.T, p *LanPeer, id uint64) {
	t.Helper()
	deadline := time.Now().Add(tunnelTestDeadline)
	for time.Now().Before(deadline) {
		if _, ok := p.Responses()[id]; ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("peer never discovered network ID %d", id)
}

// TestLanPeerSignalsReliably has one peer signal another: the signal arrives,
// is acknowledged, and the sender stops once acknowledged.
func TestLanPeerSignalsReliably(t *testing.T) {
	server := newPeer(t, LanPeerConfig{NetworkID: 0xA})
	server.PongData([]byte("advertisement"))
	client := newPeer(t, LanPeerConfig{NetworkID: 0xB, BroadcastAddress: peerAddr(t, server)})
	awaitResponse(t, client, 0xA)
	if got := client.Responses()[0xA]; !bytes.Equal(got, []byte("advertisement")) {
		t.Fatalf("advertisement = %q", got)
	}

	signals := make(chan *nethernet.Signal, 4)
	server.Notify(captureNotifier{signals})
	ctx, cancel := context.WithTimeout(context.Background(), tunnelTestDeadline)
	defer cancel()
	started := time.Now()
	if err := client.Signal(ctx, &nethernet.Signal{
		Type: nethernet.SignalTypeOffer, NetworkID: server.NetworkID(), ConnectionID: 7, Data: "v=0\r\noffer",
	}); err != nil {
		t.Fatalf("signal: %v", err)
	}
	if took := time.Since(started); took > lanPeerFirstRetry {
		t.Fatalf("signal took %s; it was acknowledged but still repeated", took)
	}
	select {
	case got := <-signals:
		// The signal arrives under the sender's own network ID.
		if got.NetworkID != client.NetworkID() || got.Type != nethernet.SignalTypeOffer || got.ConnectionID != 7 || got.Data != "v=0\r\noffer" {
			t.Fatalf("server received %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("server never received the signal")
	}
}

// TestLanPeerRepeatsUnacknowledgedMessage has a peer signal a socket that
// never acknowledges: the message is repeated on schedule and then reported.
func TestLanPeerRepeatsUnacknowledgedMessage(t *testing.T) {
	shortenRetries(t)
	deaf := newUDPSource(t)
	client := newPeer(t, LanPeerConfig{NetworkID: 0xB})
	// Teach the client where network ID 0xC is, as a response would, and
	// wait until it has taken note.
	deaf.send(t, peerAddr(t, client), discovery.Marshal(&discovery.ResponsePacket{ApplicationData: []byte("x")}, 0xC))
	deadline := time.Now().Add(tunnelTestDeadline)
	for {
		if _, known := client.ProtocolVersion(0xC); known {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client never took note of where network ID 0xC is")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), tunnelTestDeadline)
	defer cancel()
	err := client.Signal(ctx, &nethernet.Signal{
		Type: nethernet.SignalTypeOffer, NetworkID: "12", ConnectionID: 1, Data: "v=0",
	})
	if err == nil || !strings.Contains(err.Error(), "no acknowledgement") {
		t.Fatalf("a message nobody acknowledged returned %v", err)
	}
	var first []byte
	for i := 0; i < lanPeerSendAttempts; i++ {
		got := deaf.next(t, "repetition of the unacknowledged message")
		if first == nil {
			first = got.data
		} else if !bytes.Equal(got.data, first) {
			t.Fatalf("repetition %d differs from the first send", i+1)
		}
	}
	if deaf.quiet(150*time.Millisecond) == false {
		t.Fatal("the message kept being repeated after the last attempt")
	}
	if pkt := mustOpen(t, first); pkt.ID != PacketReliable || pkt.Sender != 0xB {
		t.Fatalf("sent %+v, want a reliable message from the client", pkt)
	}
}

// TestLanPeerAcknowledgesEveryCopy has a retransmission reach a peer twice:
// it is acknowledged twice, since the first acknowledgement may have been
// lost, and delivered once.
func TestLanPeerAcknowledgesEveryCopy(t *testing.T) {
	sender := newUDPSource(t)
	receiver := newPeer(t, LanPeerConfig{NetworkID: 0xA})
	signals := make(chan *nethernet.Signal, 4)
	receiver.Notify(captureNotifier{signals})

	message := SealReliable(0xC, 0xA, 0xABCD, 3, "CONNECTREQUEST 7 v=0\r\noffer")
	for i := 0; i < 2; i++ {
		sender.send(t, peerAddr(t, receiver), message)
	}
	for i := 0; i < 2; i++ {
		pkt := mustOpen(t, sender.next(t, "acknowledgement").data)
		ack, ok := pkt.Ack()
		if !ok || pkt.ID != PacketAck || pkt.Sender != 0xA || pkt.Version != ProtocolReliable {
			t.Fatalf("acknowledgement %d = %+v, %v", i+1, pkt, ok)
		}
		if ack != (Acknowledgement{Recipient: 0xC, Token: 0xABCD, Sequence: 3}) {
			t.Fatalf("acknowledgement %d = %+v", i+1, ack)
		}
	}
	select {
	case got := <-signals:
		if got.NetworkID != strconv.FormatUint(0xC, 10) || got.ConnectionID != 7 || got.Data != "v=0\r\noffer" {
			t.Fatalf("received %+v", got)
		}
	case <-time.After(tunnelTestDeadline):
		t.Fatal("the reliable message was never delivered")
	}
	select {
	case dup := <-signals:
		t.Fatalf("a retransmission was delivered a second time: %+v", dup)
	default:
	}
}

// TestLanPeerAcceptsLegacyMessages has the library's listener, which speaks
// only the legacy protocol, signal a peer.
func TestLanPeerAcceptsLegacyMessages(t *testing.T) {
	// The library's listener as a legacy server. The peer discovers it from
	// its own socket: the request teaches the library where the peer is, and
	// the response teaches the peer where the library is.
	legacyPort := freeUDPPort(t)
	legacy, err := (discovery.ListenConfig{NetworkID: 0xD}).Listen(legacyPort)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	legacy.ServerData(&discovery.ServerData{ServerName: "legacy"})
	receiver := newPeer(t, LanPeerConfig{NetworkID: 0xA, BroadcastAddress: mustUDP(t, legacyPort)})
	awaitResponse(t, receiver, 0xD)

	signals := make(chan *nethernet.Signal, 4)
	receiver.Notify(captureNotifier{signals})
	ctx, cancel := context.WithTimeout(context.Background(), tunnelTestDeadline)
	defer cancel()
	if err := legacy.Signal(ctx, &nethernet.Signal{
		Type: nethernet.SignalTypeAnswer, NetworkID: receiver.NetworkID(), ConnectionID: 8, Data: "v=0\r\nanswer",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-signals:
		if got.NetworkID != legacy.NetworkID() || got.Type != nethernet.SignalTypeAnswer || got.ConnectionID != 8 || got.Data != "v=0\r\nanswer" {
			t.Fatalf("received %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("the legacy message was never delivered")
	}
}

// TestLanPeerIgnoresOtherTrafficAndForeignMessages checks that a peer leaves
// alone what is not addressed to it.
func TestLanPeerIgnoresOtherTrafficAndForeignMessages(t *testing.T) {
	receiver := newPeer(t, LanPeerConfig{NetworkID: 0xA})
	signals := make(chan *nethernet.Signal, 4)
	receiver.Notify(captureNotifier{signals})
	other := newUDPSource(t)
	addr := peerAddr(t, receiver)

	other.send(t, addr, []byte("not a discovery packet"))
	// A reliable message for some other network.
	other.send(t, addr, SealReliable(0xB, 0xEEEE, 1, 1, "CONNECTREQUEST 7 v=0"))
	// The empty message version 1 sends legacy peers.
	other.send(t, addr, SealMessage(0, 0xA, ProtocolReliable, ""))
	// The peer's own output, looped back.
	other.send(t, addr, SealReliable(0xA, 0xB, 1, 1, "CONNECTRESPONSE 7 v=0"))

	if other.quiet(200*time.Millisecond) == false {
		t.Fatal("the peer answered traffic that was not addressed to it")
	}
	select {
	case got := <-signals:
		t.Fatalf("the peer delivered %+v", got)
	default:
	}
}
