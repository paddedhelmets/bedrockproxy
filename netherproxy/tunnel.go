package netherproxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/df-mc/go-nethernet/discovery"
)

// TunnelConfig configures a LAN→LAN NetherNet signaling tunnel. Consoles on
// the local LAN discover the upstream's own advertisement through the tunnel
// and join it as they would a server on their own network, with no HTTP
// signaling and no SDP identity assertions involved. Media flows directly
// between the client and the upstream's advertised candidates unless
// MediaAssist is enabled.
type TunnelConfig struct {
	// BindAddr is the downstream LAN bind (clients broadcast here; :7551).
	BindAddr string
	// UpstreamAddr is the upstream NetherNet LAN host as host[:port]. The port
	// defaults to 7551 when empty.
	UpstreamAddr string
	// RouteTTL closes a connection's media assist relay after that long
	// without media; 0 means 5 minutes.
	RouteTTL time.Duration
	// MediaAssist rewrites the upstream's answer candidates to AdvertiseIP and
	// relays each connection's UDP media through this proxy to the upstream
	// host at the advertised port (peer-IP targeting). For upstreams whose
	// advertised candidates are unreachable from clients, such as a
	// Docker-bridged BDS. Trusted LAN only: endpoints are learned from
	// traffic, not authenticated.
	MediaAssist  bool
	AdvertiseIP  net.IP
	MediaBind    string
	MediaIdleTTL time.Duration
	Logger       *log.Logger
}

// LANTunnel relays NetherNet LAN discovery and signaling between a local LAN
// and one upstream LAN host.
//
// The tunnel is transparent. Each LAN client gets its own socket to the
// upstream and every datagram is forwarded as received, discovery included,
// so the upstream sees the client as it would on a direct connection and the
// client sees the upstream under its own network ID. The tunnel has no
// network ID of its own and rewrites no addresses, which is what lets it
// carry packet types it does not know about, including ones added by game
// versions released after it was written.
//
// It reads packets only where it has to act on them: to relay a connection's
// media (MediaAssist), and to bridge protocol versions. Bedrock 1.26.70 moved
// LAN signaling to protocol version 1, where signals travel as reliable
// messages that are retransmitted until acknowledged and that older peers
// cannot read. The tunnel bridges the two so any pairing of client and server
// works through it: plain messages from a legacy peer pass as they are, since
// version 1 still accepts them, and a reliable message that reaches a legacy
// peer is carried to it as a plain message and acknowledged on its behalf, so
// that the sender stops repeating it.
type LANTunnel struct {
	down      net.PacketConn
	upAddr    *net.UDPAddr
	assist    bool
	advertise net.IP
	mediaBind string
	mediaTTL  time.Duration
	log       *log.Logger
	routeTTL  time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	// downDone is closed when the downstream read loop has exited, after
	// which no flow can be created.
	downDone chan struct{}
	wg       sync.WaitGroup // flow read loops

	mu        sync.Mutex
	flows     map[string]*flow  // client address -> its socket to the upstream
	own       map[int]bool      // local ports of flow sockets, to drop loops
	routes    map[uint64]*route // connection ID -> media assist relay
	ads       map[uint64]string // advertisement of each upstream seen, to log changes
	flowsFull bool              // whether the client limit was reported
	unknown   map[string]bool   // packet types reported as relayed unread, by type and side
}

// flow is one LAN client's path to the upstream. Everything the client sends
// leaves from the flow's own socket, so the upstream sees one peer at one
// address, exactly as it would without a proxy.
type flow struct {
	conn   *net.UDPConn
	client net.Addr

	mu              sync.Mutex
	lastSeen        time.Time
	clientVersion   uint64 // protocol version of the client's packets
	clientKnown     bool   // whether the client has sent a readable packet
	upstreamVersion uint64 // protocol version of the upstream's packets
	upstreamKnown   bool   // whether the upstream has answered on this flow
	// delivered names the reliable messages already carried across a
	// protocol bridge in either direction; the sender repeats a message
	// until its acknowledgement arrives, and the repeats must not be
	// carried again.
	delivered  map[reliableKey]struct{}
	deliveries []reliableKey // delivery order of delivered, oldest first
	// bridged records which directions of the flow's protocol bridge have
	// been logged: bit 0 toward the upstream, bit 1 toward the client.
	bridged uint8
}

// reliableKey names a reliable message: its sender, token and sequence.
type reliableKey struct {
	sender, token, seq uint64
}

// route is one connection's media assist relay.
type route struct {
	assist   *assistRelay
	lastSeen time.Time
}

// assistRelay forwards one connection's UDP media between the client and the
// upstream's published port. Trusted LAN only: the client endpoint is learned
// from its first packet.
type assistRelay struct {
	conn   *net.UDPConn
	target *net.UDPAddr
	mu     sync.Mutex
	client *net.UDPAddr
	// touch refreshes the owning route's idle timestamp so active media
	// keeps the route (and this relay) alive. Nil after the route is gone.
	touch  func()
	log    *log.Logger
	closed chan struct{}
	once   sync.Once
}

func (a *assistRelay) pump(ttl time.Duration) {
	buf := make([]byte, 65535)
	_ = a.conn.SetReadDeadline(time.Now().Add(ttl))
	for {
		n, src, err := a.conn.ReadFromUDP(buf)
		if err != nil {
			a.close()
			return
		}
		_ = a.conn.SetReadDeadline(time.Now().Add(ttl))
		if a.touch != nil {
			a.touch()
		}
		if src.IP.Equal(a.target.IP) && src.Port == a.target.Port {
			a.mu.Lock()
			client := a.client
			a.mu.Unlock()
			if client != nil {
				_, _ = a.conn.WriteToUDP(buf[:n], client)
			}
			continue
		}
		a.mu.Lock()
		if a.client == nil {
			copied := *src
			a.client = &copied
			a.log.Printf("nethernet lan tunnel: assist connection bound to client %s", src)
		}
		a.mu.Unlock()
		_, _ = a.conn.WriteToUDP(buf[:n], a.target)
	}
}

// isClosed reports whether the relay has stopped.
func (a *assistRelay) isClosed() bool {
	select {
	case <-a.closed:
		return true
	default:
		return false
	}
}

func (a *assistRelay) close() {
	a.once.Do(func() {
		close(a.closed)
		_ = a.conn.Close()
	})
}

const (
	lanTunnelMaxFlows = 256
	lanTunnelSweep    = 30 * time.Second
	lanTunnelFlowTTL  = 10 * time.Minute
	lanTunnelCarryLog = 64 // reliable messages remembered per flow
)

// NewLANTunnel starts the tunnel immediately. Call Close to stop it.
func NewLANTunnel(cfg TunnelConfig) (*LANTunnel, error) {
	if cfg.BindAddr == "" {
		cfg.BindAddr = ":7551"
	}
	if cfg.UpstreamAddr == "" {
		return nil, errors.New("nethernet tunnel: UpstreamAddr is required")
	}
	if cfg.RouteTTL == 0 {
		cfg.RouteTTL = 5 * time.Minute
	}
	if cfg.MediaIdleTTL == 0 {
		cfg.MediaIdleTTL = 5 * time.Minute
	}
	if cfg.MediaBind == "" {
		cfg.MediaBind = ":0"
	}
	if cfg.MediaAssist && (cfg.AdvertiseIP == nil || cfg.AdvertiseIP.To4() == nil) {
		return nil, errors.New("nethernet tunnel: MediaAssist requires an IPv4 AdvertiseIP")
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	host, portText, err := net.SplitHostPort(cfg.UpstreamAddr)
	if err != nil {
		return nil, fmt.Errorf("nethernet tunnel: invalid UpstreamAddr %q: %w", cfg.UpstreamAddr, err)
	}
	if portText == "" {
		portText = "7551"
	}
	upAddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, portText))
	if err != nil {
		return nil, fmt.Errorf("nethernet tunnel: resolve UpstreamAddr: %w", err)
	}
	down, err := net.ListenPacket("udp", cfg.BindAddr)
	if err != nil {
		return nil, fmt.Errorf("nethernet tunnel: downstream listen: %w", err)
	}
	// A tunnel pointed at its own listener would relay its own output back
	// to itself forever, one new flow per packet.
	if sameEndpoint(down.LocalAddr(), upAddr) {
		_ = down.Close()
		return nil, fmt.Errorf("nethernet tunnel: upstream %s is the tunnel's own listener", upAddr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t := &LANTunnel{
		down:      down,
		upAddr:    upAddr,
		assist:    cfg.MediaAssist,
		advertise: cfg.AdvertiseIP.To4(),
		mediaBind: cfg.MediaBind,
		mediaTTL:  cfg.MediaIdleTTL,
		log:       cfg.Logger,
		routeTTL:  cfg.RouteTTL,
		ctx:       ctx,
		cancel:    cancel,
		downDone:  make(chan struct{}),
		flows:     make(map[string]*flow),
		own:       make(map[int]bool),
		routes:    make(map[uint64]*route),
		ads:       make(map[uint64]string),
		unknown:   make(map[string]bool),
	}
	go t.serveDown()
	go t.sweepLoop()
	t.log.Printf("nethernet lan tunnel up: downstream %s -> upstream %s", cfg.BindAddr, upAddr)
	return t, nil
}

// sameEndpoint reports whether an upstream address is the tunnel's own
// listener: the same port on the address bound, or on any address of this
// host when the listener is bound to all of them.
func sameEndpoint(local net.Addr, up *net.UDPAddr) bool {
	l, ok := local.(*net.UDPAddr)
	if !ok || up.IP == nil || l.Port != up.Port {
		return false
	}
	if up.IP.IsUnspecified() || up.IP.Equal(l.IP) {
		return true
	}
	return l.IP.IsUnspecified() && isLocalIP(up.IP)
}

// localAddresses returns the IPv4 and IPv6 addresses of this host's
// interfaces, unicast and loopback.
func localAddresses() []net.IP {
	var ips []net.IP
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if ipnet, ok := iface.(*net.IPNet); ok {
			ips = append(ips, ipnet.IP)
		}
	}
	return ips
}

// serveDown reads client datagrams and forwards each through its client's flow.
func (t *LANTunnel) serveDown() {
	defer close(t.downDone)
	buf := make([]byte, 65535)
	for {
		n, client, err := t.down.ReadFrom(buf)
		if err != nil {
			if t.ctx.Err() == nil {
				t.log.Printf("nethernet lan tunnel: downstream read: %v", err)
			}
			return
		}
		if t.isOwn(client) {
			continue
		}
		datagram := append([]byte(nil), buf[:n]...)
		f := t.flowFor(client)
		if f == nil {
			continue
		}
		if out := t.fromClient(f, datagram); out != nil {
			if _, err := f.conn.WriteToUDP(out, t.upAddr); err != nil && t.ctx.Err() == nil {
				t.log.Printf("nethernet lan tunnel: forward from %s: %v", client, err)
			}
		}
	}
}

// isOwn reports whether an address belongs to one of the tunnel's own flow
// sockets, which would mean a datagram is looping back. A flow socket is
// bound to all interfaces, so its datagrams carry whatever local address they
// left from rather than the one it is bound to: the port identifies the
// socket, and the address only has to be this host's.
func (t *LANTunnel) isOwn(addr net.Addr) bool {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return false
	}
	t.mu.Lock()
	own := t.own[udp.Port]
	t.mu.Unlock()
	return own && isLocalIP(udp.IP)
}

// isLocalIP reports whether an address belongs to this host.
func isLocalIP(ip net.IP) bool {
	return ip.IsLoopback() || slices.ContainsFunc(localAddresses(), ip.Equal)
}

// flowFor returns the client's flow, creating it on first contact.
func (t *LANTunnel) flowFor(client net.Addr) *flow {
	key := client.String()
	t.mu.Lock()
	if f, ok := t.flows[key]; ok {
		f.touch()
		t.mu.Unlock()
		return f
	}
	if t.ctx.Err() != nil {
		t.mu.Unlock()
		return nil
	}
	if len(t.flows) >= lanTunnelMaxFlows {
		full := t.flowsFull
		t.flowsFull = true
		t.mu.Unlock()
		if !full {
			t.log.Printf("nethernet lan tunnel: %d clients is the limit; ignoring further clients until one goes idle",
				lanTunnelMaxFlows)
		}
		return nil
	}
	t.flowsFull = false
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.mu.Unlock()
		t.log.Printf("nethernet lan tunnel: socket for client %s: %v", client, err)
		return nil
	}
	f := &flow{conn: conn, client: client, delivered: make(map[reliableKey]struct{})}
	f.touch()
	t.flows[key] = f
	t.own[conn.LocalAddr().(*net.UDPAddr).Port] = true
	t.mu.Unlock()

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		t.serveFlow(f)
	}()
	t.log.Printf("nethernet lan tunnel: client %s reaches the upstream through %s", client, conn.LocalAddr())
	return f
}

func (f *flow) touch() {
	f.mu.Lock()
	f.lastSeen = time.Now()
	f.mu.Unlock()
}

// serveFlow reads the upstream's datagrams on one client's socket and
// forwards each to that client.
func (t *LANTunnel) serveFlow(f *flow) {
	buf := make([]byte, 65535)
	for {
		n, from, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !from.IP.Equal(t.upAddr.IP) || from.Port != t.upAddr.Port {
			continue
		}
		datagram := append([]byte(nil), buf[:n]...)
		if out := t.fromUpstream(f, datagram); out != nil {
			if _, err := t.down.WriteTo(out, f.client); err != nil && t.ctx.Err() == nil {
				t.log.Printf("nethernet lan tunnel: forward to %s: %v", f.client, err)
			}
		}
	}
}

// fromClient prepares a client datagram for the upstream. A datagram the
// tunnel cannot read is forwarded untouched.
func (t *LANTunnel) fromClient(f *flow, raw []byte) []byte {
	pkt, err := OpenDiscovery(raw)
	if err != nil {
		return raw
	}
	legacyUpstream := f.noteClient(pkt)
	t.noteUnknown(pkt, true)
	if pkt.ID == PacketAck {
		if legacyUpstream {
			return nil // meaningful only to a peer that sent a reliable message
		}
		return raw
	}
	if pkt.ID == PacketReliable && legacyUpstream {
		m, ok := pkt.Reliable()
		if !ok {
			return nil
		}
		// A legacy upstream cannot read reliable messages. Carry the signal
		// to it as a plain message and acknowledge on its behalf, as the
		// upstream's own ID, since it never could and the client would
		// otherwise keep repeating the message.
		ack := SealAck(m.Recipient, pkt.Sender, m.Token, m.Sequence)
		if _, err := t.down.WriteTo(ack, f.client); err != nil && t.ctx.Err() == nil {
			t.log.Printf("nethernet lan tunnel: acknowledge for client %s: %v", f.client, err)
		}
		// A repeat of a message already carried is acknowledged but not
		// carried again.
		if !f.carried(pkt.Sender, m.Token, m.Sequence) {
			return nil
		}
		text, hasText := pkt.SignalText()
		if !hasText {
			return nil
		}
		recipient, _ := pkt.Recipient()
		raw = SealMessage(pkt.Sender, recipient, ProtocolLegacy, text)
		f.logBridge(t, "up", "reliable messages from client %s acknowledged and carried to the legacy upstream as plain messages", f.client)
		t.noteSignal(text)
		return raw
	}
	if text, ok := pkt.SignalText(); ok {
		t.noteSignal(text)
	}
	return raw
}

// fromUpstream prepares an upstream datagram for the client. A datagram the
// tunnel cannot read is forwarded untouched.
func (t *LANTunnel) fromUpstream(f *flow, raw []byte) []byte {
	pkt, err := OpenDiscovery(raw)
	if err != nil {
		return raw
	}
	f.noteUpstream(pkt)
	t.noteUnknown(pkt, false)
	if pkt.ID == PacketResponse {
		t.noteAdvertisement(pkt)
	}
	text, hasText := pkt.SignalText()
	original := text
	carryToLegacy := false
	if pkt.ID == PacketReliable && f.clientIsLegacy() {
		m, ok := pkt.Reliable()
		if !ok {
			return raw
		}
		// A legacy client cannot read reliable messages. Acknowledge on its
		// behalf so the upstream stops retransmitting, then carry the signal
		// to the client as a plain message. A repeat of a message the client
		// already has is dropped.
		if !f.carried(pkt.Sender, m.Token, m.Sequence) {
			return nil
		}
		// Acknowledge as the client, to the server: the acknowledgement names
		// the server's message by its token and sequence number.
		if _, err := f.conn.WriteToUDP(SealAck(m.Recipient, pkt.Sender, m.Token, m.Sequence), t.upAddr); err != nil && t.ctx.Err() == nil {
			t.log.Printf("nethernet lan tunnel: acknowledge for client %s: %v", f.client, err)
		}
		if !hasText {
			return nil
		}
		carryToLegacy = true
		f.logBridge(t, "down", "reliable messages to client %s acknowledged and carried as plain messages", f.client)
	}
	if t.assist && hasText {
		text = t.rewriteAnswer(text)
	}
	switch {
	case carryToLegacy:
		recipient, _ := pkt.Recipient()
		raw = SealMessage(pkt.Sender, recipient, ProtocolLegacy, text)
	case text != original:
		if rebuilt := pkt.WithSignalText(text); rebuilt != nil {
			raw = rebuilt
		}
	}
	if hasText {
		t.noteSignal(text)
	}
	return raw
}

// noteClient records what a client's packet shows and reports whether the
// upstream it is talking to is known to speak only the legacy protocol.
func (f *flow) noteClient(pkt DiscoveryPacket) (legacyUpstream bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notePeer(&f.clientVersion, &f.clientKnown, pkt.Version)
	return f.upstreamKnown && f.clientVersion != ProtocolLegacy && f.upstreamVersion == ProtocolLegacy
}

// noteUpstream records the protocol version of an upstream packet.
func (f *flow) noteUpstream(pkt DiscoveryPacket) {
	f.mu.Lock()
	f.notePeer(&f.upstreamVersion, &f.upstreamKnown, pkt.Version)
	f.mu.Unlock()
}

// notePeer records a peer's protocol version as the highest it has shown. A
// version 1 peer may still send plain, version 0 messages, and one of those
// must not make it look like a peer that cannot read anything else.
func (f *flow) notePeer(version *uint64, known *bool, seen uint64) {
	if !*known || seen > *version {
		*version = seen
	}
	*known = true
}

// clientIsLegacy reports whether the client has shown that it speaks only
// the legacy protocol.
func (f *flow) clientIsLegacy() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clientKnown && f.clientVersion == ProtocolLegacy
}

// carried records a reliable message delivered to a legacy client and reports
// whether it is new to this flow.
func (f *flow) carried(sender, token, seq uint64) bool {
	key := reliableKey{sender, token, seq}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, dup := f.delivered[key]; dup {
		return false
	}
	f.delivered[key] = struct{}{}
	f.deliveries = append(f.deliveries, key)
	if len(f.deliveries) > lanTunnelCarryLog {
		delete(f.delivered, f.deliveries[0])
		f.deliveries = f.deliveries[1:]
	}
	return true
}

// logBridge logs a flow's protocol bridge once per direction: "up" for
// messages carried from the client to the upstream, "down" the other way.
func (f *flow) logBridge(t *LANTunnel, direction, format string, args ...any) {
	var bit uint8 = 1
	if direction == "down" {
		bit = 2
	}
	f.mu.Lock()
	first := f.bridged&bit == 0
	f.bridged |= bit
	f.mu.Unlock()
	if first {
		t.log.Printf("nethernet lan tunnel: "+format, args...)
	}
}

// rewriteAnswer applies media assist to a signal text when it is a session
// answer, returning the text to deliver.
func (t *LANTunnel) rewriteAnswer(text string) string {
	sig := &nethernet.Signal{}
	if err := sig.UnmarshalText([]byte(text)); err != nil || sig.Type != nethernet.SignalTypeAnswer || len(sig.Data) > maxBodySize {
		return text
	}
	rewritten, err := t.assistAnswer(sig.ConnectionID, sig.Data)
	if err != nil {
		t.log.Printf("nethernet lan tunnel: connection %d media assist failed (%v); passing answer through", sig.ConnectionID, err)
		return text
	}
	return (&nethernet.Signal{Type: sig.Type, ConnectionID: sig.ConnectionID, Data: rewritten}).String()
}

// noteSignal keeps a connection's route in step with its signaling: any
// signal of that connection marks it active and an error closes it.
func (t *LANTunnel) noteSignal(text string) {
	sig := &nethernet.Signal{}
	if err := sig.UnmarshalText([]byte(text)); err != nil {
		return
	}
	t.mu.Lock()
	r, ok := t.routes[sig.ConnectionID]
	if ok {
		r.lastSeen = time.Now()
	}
	failed := ok && sig.Type == nethernet.SignalTypeError
	if sig.Type == nethernet.SignalTypeError {
		delete(t.routes, sig.ConnectionID)
	}
	t.mu.Unlock()
	if failed {
		r.assist.close()
	}
}

// noteUnknown reports, once per packet type and side, that the tunnel is
// relaying a packet type it does not read. Forwarding needs no understanding
// of a packet; the report shows that a game version has added one.
func (t *LANTunnel) noteUnknown(pkt DiscoveryPacket, fromClient bool) {
	switch pkt.ID {
	case PacketRequest, PacketResponse, PacketMessage, PacketReliable, PacketAck:
		return
	}
	key := fmt.Sprintf("%d/%v", pkt.ID, fromClient)
	t.mu.Lock()
	known := t.unknown[key]
	t.unknown[key] = true
	t.mu.Unlock()
	if !known {
		side := "the upstream"
		if fromClient {
			side = "the client"
		}
		t.log.Printf("nethernet lan tunnel: relaying packet type %d from %s which this proxy does not read; it is passed on as received",
			pkt.ID, side)
	}
}

// noteAdvertisement logs an upstream's advertisement when it changes. The
// player counts are left out of the comparison so a join or leave does not
// log a line.
func (t *LANTunnel) noteAdvertisement(pkt DiscoveryPacket) {
	data, ok := pkt.Advertisement()
	if !ok {
		return
	}
	var ad discovery.ServerData
	if err := ad.UnmarshalBinary(data); err != nil {
		return
	}
	summary := fmt.Sprintf("%s, protocol %d %s, nonce %q", ad.ServerName, ad.Protocol, ad.Version, ad.Nonce)
	t.mu.Lock()
	known, seen := t.ads[pkt.Sender]
	t.ads[pkt.Sender] = summary
	t.mu.Unlock()
	if !seen || known != summary {
		t.log.Printf("nethernet lan tunnel: upstream %d (%s) answers discovery, protocol version %d",
			pkt.Sender, summary, pkt.Version)
	}
}

// assistAnswer rewrites the answer's ICE candidates to a per-connection UDP
// socket on this proxy and returns the rewritten SDP. Media for that socket is
// forwarded to the upstream host at the advertised candidate port (peer-IP
// targeting), which reaches Docker-bridged upstreams through published ports.
func (t *LANTunnel) assistAnswer(connID uint64, answer string) (string, error) {
	// The answer can arrive more than once: a reliable message is repeated
	// until its recipient acknowledges it. Every copy must advertise the same
	// socket, because the client may act on the first one, so a live relay
	// for the same upstream port is reused rather than replaced.
	_, candidates, err := rewriteCandidates(answer, t.advertise.String(), 0)
	if err != nil {
		return "", err
	}
	target := &net.UDPAddr{IP: t.upAddr.IP, Port: candidates[0].Port}
	t.mu.Lock()
	if existing := t.routes[connID]; existing != nil && existing.assist != nil &&
		!existing.assist.isClosed() && existing.assist.target.Port == target.Port {
		port := existing.assist.conn.LocalAddr().(*net.UDPAddr).Port
		t.mu.Unlock()
		rewritten, _, err := rewriteCandidates(answer, t.advertise.String(), port)
		return rewritten, err
	}
	t.mu.Unlock()

	addr, err := net.ResolveUDPAddr("udp4", t.mediaBind)
	if err != nil {
		return "", err
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return "", err
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	rewritten, _, err := rewriteCandidates(answer, t.advertise.String(), port)
	if err != nil {
		_ = conn.Close()
		return "", err
	}
	a := &assistRelay{conn: conn, target: target, log: t.log, closed: make(chan struct{})}
	a.touch = func() { t.touchRoute(connID) }
	t.mu.Lock()
	if old := t.routes[connID]; old != nil && old.assist != nil {
		old.assist.close()
	}
	t.routes[connID] = &route{assist: a, lastSeen: time.Now()}
	t.mu.Unlock()
	go a.pump(t.mediaTTL)
	t.log.Printf("nethernet lan tunnel: connection %d media via %s:%d -> %s (advertised %s)",
		connID, t.advertise, port, target, candidates[0].String())
	return rewritten, nil
}

// touchRoute marks a connection's route as active. Media traffic calls this
// through the assist relay so live sessions are never reaped as idle.
func (t *LANTunnel) touchRoute(id uint64) {
	t.mu.Lock()
	if r, ok := t.routes[id]; ok {
		r.lastSeen = time.Now()
	}
	t.mu.Unlock()
}

// sweepLoop retires idle flows and assist relays.
func (t *LANTunnel) sweepLoop() {
	ticker := time.NewTicker(lanTunnelSweep)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
			t.sweep()
		}
	}
}

// sweep closes flows idle for ten minutes and assist relays idle for
// RouteTTL. An idle flow costs nothing to recreate on the client's next
// packet, and live media through an assist relay keeps its route active.
func (t *LANTunnel) sweep() {
	now := time.Now()
	t.mu.Lock()
	var idleFlows []*flow
	for key, f := range t.flows {
		f.mu.Lock()
		idle := now.Sub(f.lastSeen) > lanTunnelFlowTTL
		f.mu.Unlock()
		if idle {
			delete(t.flows, key)
			delete(t.own, f.conn.LocalAddr().(*net.UDPAddr).Port)
			idleFlows = append(idleFlows, f)
		}
	}
	var idleRelays []*assistRelay
	for id, r := range t.routes {
		if now.Sub(r.lastSeen) > t.routeTTL {
			delete(t.routes, id)
			if r.assist != nil {
				idleRelays = append(idleRelays, r.assist)
			}
		}
	}
	t.mu.Unlock()
	for _, f := range idleFlows {
		_ = f.conn.Close()
	}
	for _, a := range idleRelays {
		a.close()
	}
}

// Close stops the tunnel and every flow and assist relay.
func (t *LANTunnel) Close() error {
	t.cancel()
	errDown := t.down.Close()
	// Only once the downstream loop has exited is it certain that no flow
	// will be created.
	<-t.downDone
	t.mu.Lock()
	flows := make([]*flow, 0, len(t.flows))
	for _, f := range t.flows {
		flows = append(flows, f)
	}
	t.flows = make(map[string]*flow)
	t.own = make(map[int]bool)
	relays := make([]*assistRelay, 0, len(t.routes))
	for id, r := range t.routes {
		if r.assist != nil {
			relays = append(relays, r.assist)
		}
		delete(t.routes, id)
	}
	t.mu.Unlock()
	for _, f := range flows {
		_ = f.conn.Close()
	}
	t.wg.Wait()
	for _, a := range relays {
		a.close()
	}
	return errDown
}
