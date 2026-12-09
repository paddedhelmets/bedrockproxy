package netherproxy

import (
	"bytes"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// udpSource is a UDP socket on a random loopback port that queues what it
// receives. It stands in for a client or an upstream in the packet-level
// tests, which drive the tunnel one datagram at a time.
type udpSource struct {
	t       *testing.T
	conn    *net.UDPConn
	packets chan udpDatagram
}

type udpDatagram struct {
	data []byte
	from *net.UDPAddr
}

func newUDPSource(t *testing.T) *udpSource {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	s := &udpSource{t: t, conn: conn, packets: make(chan udpDatagram, 64)}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case s.packets <- udpDatagram{append([]byte(nil), buf[:n]...), from}:
			default:
				t.Errorf("udp source %s: queue overflow", s.addr())
			}
		}
	}()
	return s
}

func (s *udpSource) addr() *net.UDPAddr { return s.conn.LocalAddr().(*net.UDPAddr) }

func (s *udpSource) send(t *testing.T, to *net.UDPAddr, data []byte) {
	t.Helper()
	if _, err := s.conn.WriteToUDP(data, to); err != nil {
		t.Fatal(err)
	}
}

// next waits for the next datagram.
func (s *udpSource) next(t *testing.T, what string) udpDatagram {
	t.Helper()
	select {
	case got := <-s.packets:
		return got
	case <-time.After(tunnelTestDeadline):
		t.Fatalf("never received %s", what)
		return udpDatagram{}
	}
}

// quiet reports whether nothing arrives for the given duration.
func (s *udpSource) quiet(d time.Duration) bool {
	select {
	case got := <-s.packets:
		s.t.Errorf("unexpected datagram while expecting silence: %x from %s", got.data, got.from)
		return false
	case <-time.After(d):
		return true
	}
}

// newPacketTunnel starts a tunnel to an address, without media assist, and
// returns the address clients send to.
func newPacketTunnel(t *testing.T, upstream *net.UDPAddr) (*LANTunnel, *net.UDPAddr) {
	t.Helper()
	tunnel, err := NewLANTunnel(TunnelConfig{
		BindAddr:     freeUDPPort(t),
		UpstreamAddr: upstream.String(),
		Logger:       log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	down, err := net.ResolveUDPAddr("udp4", tunnel.down.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return tunnel, down
}

// discover is a client's discovery through the tunnel: its request reaches
// the upstream as sent and the upstream's response reaches it as sent. It
// returns the address the upstream sees the client at.
func discover(t *testing.T, client, upstream *udpSource, down *net.UDPAddr, clientID, upstreamID uint64, clientVersion, upstreamVersion uint64) *net.UDPAddr {
	t.Helper()
	request := SealRequest(clientID, clientVersion)
	client.send(t, down, request)
	arrived := upstream.next(t, "the client's discovery request")
	if !bytes.Equal(arrived.data, request) {
		t.Fatalf("upstream received %x, want the client's request %x", arrived.data, request)
	}
	response := SealResponse(upstreamID, upstreamVersion, []byte("advertisement"))
	upstream.send(t, arrived.from, response)
	if got := client.next(t, "the upstream's response"); !bytes.Equal(got.data, response) {
		t.Fatalf("client received %x, want the upstream's response %x", got.data, response)
	}
	return arrived.from
}

// syncBuffer is a log sink a test can read while the tunnel is still
// writing to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

const (
	testClientID   uint64 = 1001
	testUpstreamID uint64 = 2002
	testToken      uint64 = 0xdeadbeef
	offerText             = "CONNECTREQUEST 7 v=0\r\noffer"
	answerText            = "CONNECTRESPONSE 7 v=0\r\nanswer"
)

// TestLANTunnelBridgesReliableAnswersToLegacyClient has a legacy client face
// a version 1 upstream: the tunnel acknowledges each reliable message on the
// client's behalf, once, as the client, and carries the message to the client
// as a plain message, once.
func TestLANTunnelBridgesReliableAnswersToLegacyClient(t *testing.T) {
	upstream, client := newUDPSource(t), newUDPSource(t)
	_, down := newPacketTunnel(t, upstream.addr())
	flow := discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolLegacy, ProtocolReliable)

	// The legacy offer passes as sent.
	offer := SealMessage(testClientID, testUpstreamID, ProtocolLegacy, offerText)
	client.send(t, down, offer)
	if got := upstream.next(t, "the legacy offer"); !bytes.Equal(got.data, offer) {
		t.Fatalf("upstream received %x, want the offer %x", got.data, offer)
	}

	// The upstream answers reliably and, unacknowledged, repeats it.
	answer := SealReliable(testUpstreamID, testClientID, testToken, 5, answerText)
	for i := 0; i < 3; i++ {
		upstream.send(t, flow, answer)
		time.Sleep(30 * time.Millisecond)
	}

	// One acknowledgement, from the client's network ID to the upstream's,
	// naming the message.
	pkt := mustOpen(t, upstream.next(t, "the tunnel's acknowledgement").data)
	ack, ok := pkt.Ack()
	if !ok || pkt.ID != PacketAck {
		t.Fatalf("upstream received %+v, want an acknowledgement", pkt)
	}
	if pkt.Sender != testClientID {
		t.Errorf("acknowledgement was sent from network ID %d; it must come from the client, %d, or the upstream ignores it",
			pkt.Sender, testClientID)
	}
	if recipient, _ := pkt.Recipient(); recipient != testUpstreamID {
		t.Errorf("acknowledgement addressed to %d, want the upstream %d", recipient, testUpstreamID)
	}
	if ack.Token != testToken || ack.Sequence != 5 {
		t.Errorf("acknowledgement names %+v, want token %d sequence 5", ack, testToken)
	}
	upstream.quiet(200 * time.Millisecond)

	// The client receives the answer once, as a plain legacy message.
	pkt = mustOpen(t, client.next(t, "the answer").data)
	if text, ok := pkt.SignalText(); pkt.ID != PacketMessage || pkt.Sender != testUpstreamID ||
		pkt.Version != ProtocolLegacy || !ok || text != answerText {
		t.Fatalf("client received %+v text %q, want the answer as a plain legacy message", pkt, text)
	}
	if recipient, _ := pkt.Recipient(); recipient != testClientID {
		t.Errorf("answer addressed to %d, want the client %d", recipient, testClientID)
	}
	client.quiet(200 * time.Millisecond)
}

// TestLANTunnelBridgesReliableOffersToLegacyUpstream has a version 1 client
// face a legacy upstream: the tunnel acknowledges each reliable message on the
// upstream's behalf, carries the signal to the upstream as a plain legacy
// message, once, and drops the client's own acknowledgements. Once the
// upstream shows that it speaks version 1 after all, everything passes as
// sent.
func TestLANTunnelBridgesReliableOffersToLegacyUpstream(t *testing.T) {
	upstream, client := newUDPSource(t), newUDPSource(t)
	_, down := newPacketTunnel(t, upstream.addr())
	flow := discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolReliable, ProtocolLegacy)

	// The client sends its offer and, unacknowledged, repeats it.
	offer := SealReliable(testClientID, testUpstreamID, testToken, 1, offerText)
	for i := 0; i < 2; i++ {
		client.send(t, down, offer)
		time.Sleep(30 * time.Millisecond)
	}

	// The upstream receives the offer once, as a plain legacy message.
	pkt := mustOpen(t, upstream.next(t, "the offer").data)
	if text, ok := pkt.SignalText(); pkt.ID != PacketMessage || pkt.Sender != testClientID ||
		pkt.Version != ProtocolLegacy || !ok || text != offerText {
		t.Fatalf("upstream received %+v text %q, want the offer as a plain legacy message", pkt, text)
	}
	if recipient, _ := pkt.Recipient(); recipient != testUpstreamID {
		t.Errorf("offer addressed to %d, want the upstream %d", recipient, testUpstreamID)
	}
	upstream.quiet(200 * time.Millisecond)

	// The client is told so, as the upstream's own ID, for each copy since
	// the first acknowledgement may have been lost.
	for i := 0; i < 2; i++ {
		pkt := mustOpen(t, client.next(t, "the tunnel's acknowledgement").data)
		ack, ok := pkt.Ack()
		if !ok || pkt.ID != PacketAck {
			t.Fatalf("client received %+v, want an acknowledgement", pkt)
		}
		if pkt.Sender != testUpstreamID {
			t.Errorf("acknowledgement came from network ID %d; it must come from the upstream, %d", pkt.Sender, testUpstreamID)
		}
		if ack != (Acknowledgement{Recipient: testClientID, Token: testToken, Sequence: 1}) {
			t.Errorf("acknowledgement = %+v", ack)
		}
	}
	client.quiet(200 * time.Millisecond)

	// A legacy upstream cannot use the client's acknowledgements.
	client.send(t, down, SealAck(testClientID, testUpstreamID, testToken, 1))
	upstream.quiet(200 * time.Millisecond)

	// The upstream turns out to speak version 1.
	candidate := SealMessage(testUpstreamID, testClientID, ProtocolReliable, "CANDIDATEADD 7 candidate:1")
	upstream.send(t, flow, candidate)
	if got := client.next(t, "the upstream's candidate"); !bytes.Equal(got.data, candidate) {
		t.Fatalf("client received %x, want %x", got.data, candidate)
	}
	offer = SealReliable(testClientID, testUpstreamID, testToken, 2, offerText)
	client.send(t, down, offer)
	if got := upstream.next(t, "the reliable offer"); !bytes.Equal(got.data, offer) {
		t.Fatalf("upstream received %x, want the reliable offer as sent %x", got.data, offer)
	}
	client.quiet(200 * time.Millisecond) // and the tunnel no longer answers for the upstream
	ack := SealAck(testClientID, testUpstreamID, 0x1234, 9)
	client.send(t, down, ack)
	if got := upstream.next(t, "the acknowledgement"); !bytes.Equal(got.data, ack) {
		t.Fatalf("upstream received %x, want the acknowledgement as sent %x", got.data, ack)
	}
}

// TestLANTunnelForwardsWhatItCannotRead has both sides send packet types and
// bytes the tunnel does not understand, in both directions, untouched.
func TestLANTunnelForwardsWhatItCannotRead(t *testing.T) {
	upstream, client := newUDPSource(t), newUDPSource(t)
	logLines := &syncBuffer{}
	tunnel, err := NewLANTunnel(TunnelConfig{
		BindAddr:     freeUDPPort(t),
		UpstreamAddr: upstream.addr().String(),
		Logger:       log.New(logLines, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	down, err := net.ResolveUDPAddr("udp4", tunnel.down.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	flow := discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolReliable, ProtocolReliable)

	for name, datagram := range map[string][]byte{
		"unknown packet type": seal(77, testClientID, ProtocolReliable, []byte("from a later version")),
		"garbage":             []byte{0x00, 0x01, 0x02, 0x03},
		"text":                []byte("not a discovery packet at all"),
	} {
		client.send(t, down, datagram)
		if got := upstream.next(t, name); !bytes.Equal(got.data, datagram) {
			t.Errorf("upstream received %x for %s, want %x", got.data, name, datagram)
		}
		upstream.send(t, flow, datagram)
		if got := client.next(t, name); !bytes.Equal(got.data, datagram) {
			t.Errorf("client received %x for %s, want %x", got.data, name, datagram)
		}
	}
	// A packet type the tunnel does not read is reported once per side, so a
	// new game version shows in the log without a capture.
	unknown := seal(77, testClientID, ProtocolReliable, []byte("from a later version"))
	upstream.send(t, flow, unknown)
	client.next(t, "the repeated unknown packet type")
	for _, want := range []string{
		"relaying packet type 77 from the client which this proxy does not read",
		"relaying packet type 77 from the upstream which this proxy does not read",
	} {
		if got := strings.Count(logLines.String(), want); got != 1 {
			t.Errorf("log mentions %q %d times, want once:\n%s", want, got, logLines.String())
		}
	}
}

// TestLANTunnelMediaAssistRewritesReliableAnswer has an assisted connection
// whose answer arrives as a reliable message: the candidates are rewritten
// inside it while its sender, recipient, token and sequence number survive,
// so the client's acknowledgement of it still reaches the upstream.
func TestLANTunnelMediaAssistRewritesReliableAnswer(t *testing.T) {
	published, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = published.Close() })
	publishedPort := published.LocalAddr().(*net.UDPAddr).Port
	media := make(chan udpDatagram, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := published.ReadFromUDP(buf)
			if err != nil {
				return
			}
			media <- udpDatagram{append([]byte(nil), buf[:n]...), from}
		}
	}()

	upstream, client := newUDPSource(t), newUDPSource(t)
	tunnel, err := NewLANTunnel(TunnelConfig{
		BindAddr:     freeUDPPort(t),
		UpstreamAddr: upstream.addr().String(),
		MediaAssist:  true,
		AdvertiseIP:  net.IPv4(127, 0, 0, 1),
		MediaBind:    "127.0.0.1:0",
		Logger:       log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	down, err := net.ResolveUDPAddr("udp4", tunnel.down.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	flow := discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolReliable, ProtocolReliable)

	offer := SealReliable(testClientID, testUpstreamID, testToken, 1,
		"CONNECTREQUEST 7 v=0\na=ice-ufrag:c\na=candidate:1 1 udp 1 192.168.1.50 52135 typ host\n")
	client.send(t, down, offer)
	if got := upstream.next(t, "the offer"); !bytes.Equal(got.data, offer) {
		t.Fatalf("upstream received %x, want the offer as sent", got.data)
	}

	// The upstream answers with a candidate the client could not route to.
	answer := "v=0\na=ice-ufrag:s\na=candidate:1 1 udp 1 172.17.0.9 " + strconv.Itoa(publishedPort) + " typ host\n"
	upstream.send(t, flow, SealReliable(testUpstreamID, testClientID, testToken, 4, "CONNECTRESPONSE 7 "+answer))

	pkt := mustOpen(t, client.next(t, "the rewritten answer").data)
	text, ok := pkt.SignalText()
	m, reliable := pkt.Reliable()
	if !ok || !reliable || pkt.ID != PacketReliable {
		t.Fatalf("client received %+v, want a reliable message", pkt)
	}
	if pkt.Sender != testUpstreamID || pkt.Version != ProtocolReliable || m.Recipient != testClientID ||
		m.Token != testToken || m.Sequence != 4 {
		t.Errorf("the rewritten message changed identity: %+v envelope %+v", pkt, m)
	}
	if frame, _ := m.Framed(); frame.ID != PacketMessage || frame.Sender != testUpstreamID || frame.Version != ProtocolReliable {
		t.Errorf("the rewritten frame changed: %+v", frame)
	}
	if !strings.HasPrefix(text, "CONNECTRESPONSE 7 ") || strings.Contains(text, "172.17.0.9") || !strings.Contains(text, "127.0.0.1") {
		t.Fatalf("answer not rewritten: %q", text)
	}

	// The upstream repeats the answer until it is acknowledged. Each copy
	// must advertise the same assist socket: the client may act on the first.
	upstream.send(t, flow, SealReliable(testUpstreamID, testClientID, testToken, 4, "CONNECTRESPONSE 7 "+answer))
	repeat := mustOpen(t, client.next(t, "the repeated answer").data)
	if repeatText, _ := repeat.SignalText(); repeatText != text {
		t.Fatalf("a repeated answer advertised a different socket:\n first %q\n again %q", text, repeatText)
	}

	// The client's acknowledgement is the upstream's to receive.
	ack := SealAck(testClientID, testUpstreamID, testToken, 4)
	client.send(t, down, ack)
	if got := upstream.next(t, "the acknowledgement"); !bytes.Equal(got.data, ack) {
		t.Fatalf("upstream received %x, want the acknowledgement as sent", got.data)
	}

	// Drive media through the rewritten candidate in both directions.
	assistPort := 0
	fields := strings.Fields(text)
	for i, f := range fields {
		if f == "127.0.0.1" && i+1 < len(fields) {
			if assistPort, err = strconv.Atoi(fields[i+1]); err == nil {
				break
			}
		}
	}
	if assistPort == 0 {
		t.Fatalf("no rewritten candidate in %q", text)
	}
	mediaClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mediaClient.Close() })
	assistAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: assistPort}
	if _, err := mediaClient.WriteToUDP([]byte("media-up"), assistAddr); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-media:
		if string(got.data) != "media-up" {
			t.Fatalf("published socket received %q", got.data)
		}
		if _, err := published.WriteToUDP([]byte("media-down"), got.from); err != nil {
			t.Fatal(err)
		}
	case <-time.After(tunnelTestDeadline):
		t.Fatal("media never reached the published port")
	}
	buf := make([]byte, 128)
	_ = mediaClient.SetReadDeadline(time.Now().Add(tunnelTestDeadline))
	n, _, err := mediaClient.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "media-down" {
		t.Fatalf("media client: n=%d err=%v body=%q", n, err, string(buf[:n]))
	}
}

// TestLANTunnelClosesIdleFlows checks that a client silent for longer than
// the flow lifetime loses its socket, and that its next packet makes a new one.
func TestLANTunnelClosesIdleFlows(t *testing.T) {
	upstream, client := newUDPSource(t), newUDPSource(t)
	tunnel, down := newPacketTunnel(t, upstream.addr())
	flow := discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolLegacy, ProtocolLegacy)
	if got := len(tunnel.flowsSnapshot()); got != 1 {
		t.Fatalf("%d flows after one client, want 1", got)
	}

	for _, f := range tunnel.flowsSnapshot() {
		f.mu.Lock()
		f.lastSeen = time.Now().Add(-lanTunnelFlowTTL - time.Second)
		f.mu.Unlock()
	}
	tunnel.sweep()
	if got := len(tunnel.flowsSnapshot()); got != 0 {
		t.Fatalf("%d flows remain after sweeping an idle client", got)
	}

	// The client returns: a fresh socket, and the upstream sees a new address.
	second := discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolLegacy, ProtocolLegacy)
	if second.String() == flow.String() {
		t.Fatalf("the returning client still uses the closed socket %s", flow)
	}
}

// TestLANTunnelDropsItsOwnOutput checks the guard against loops: a datagram
// that arrives from one of the tunnel's own flow sockets is dropped rather
// than given a flow of its own.
func TestLANTunnelDropsItsOwnOutput(t *testing.T) {
	upstream, client := newUDPSource(t), newUDPSource(t)
	tunnel, down := newPacketTunnel(t, upstream.addr())
	discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolLegacy, ProtocolLegacy)

	var socket *net.UDPConn
	for _, f := range tunnel.flowsSnapshot() {
		socket = f.conn
	}
	if socket == nil {
		t.Fatal("no flow to speak from")
	}
	// The flow socket is bound to all interfaces, so what arrives carries a
	// real local address, not the one it is bound to.
	if _, err := socket.WriteToUDP(SealRequest(4242, ProtocolLegacy), down); err != nil {
		t.Fatal(err)
	}
	upstream.quiet(200 * time.Millisecond)
	if got := len(tunnel.flowsSnapshot()); got != 1 {
		t.Fatalf("%d flows after the tunnel heard its own socket, want 1", got)
	}
}

// TestLANTunnelKeepsAPeersHighestVersion checks that a version 1 client which
// also sends plain messages is not taken for a legacy one: its plain message
// arrives after a reliable one, and the upstream's reliable answer must still
// reach it as sent.
func TestLANTunnelKeepsAPeersHighestVersion(t *testing.T) {
	upstream, client := newUDPSource(t), newUDPSource(t)
	_, down := newPacketTunnel(t, upstream.addr())
	flow := discover(t, client, upstream, down, testClientID, testUpstreamID, ProtocolReliable, ProtocolReliable)

	offer := SealReliable(testClientID, testUpstreamID, testToken, 1, offerText)
	client.send(t, down, offer)
	upstream.next(t, "the reliable offer")
	upstream.send(t, flow, SealAck(testUpstreamID, testClientID, testToken, 1))
	client.next(t, "the upstream's acknowledgement")
	// A plain message from the same, version 1 client.
	plain := SealMessage(testClientID, testUpstreamID, ProtocolLegacy, "CANDIDATEADD 7 candidate:1")
	client.send(t, down, plain)
	if got := upstream.next(t, "the plain message"); !bytes.Equal(got.data, plain) {
		t.Fatalf("upstream received %x, want the plain message as sent %x", got.data, plain)
	}

	answer := SealReliable(testUpstreamID, testClientID, testToken, 2, answerText)
	upstream.send(t, flow, answer)
	if got := client.next(t, "the reliable answer"); !bytes.Equal(got.data, answer) {
		t.Fatalf("client received %x, want the reliable answer as sent %x", got.data, answer)
	}
}

// TestLANTunnelRefusesItsOwnListener checks the guard against a tunnel told
// to relay to itself, which would otherwise loop forever.
func TestLANTunnelRefusesItsOwnListener(t *testing.T) {
	port := freeUDPPort(t)
	_, portOnly, err := net.SplitHostPort(port)
	if err != nil {
		t.Fatal(err)
	}
	for _, bind := range []string{port, "0.0.0.0:" + portOnly, ":" + portOnly} {
		tunnel, err := NewLANTunnel(TunnelConfig{
			BindAddr:     bind,
			UpstreamAddr: "127.0.0.1:" + portOnly,
			Logger:       log.New(io.Discard, "", 0),
		})
		if err == nil {
			_ = tunnel.Close()
			t.Errorf("tunnel bound to %q accepted its own listener as upstream", bind)
		}
	}
}
