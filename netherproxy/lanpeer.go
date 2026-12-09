package netherproxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/df-mc/go-nethernet"
)

// Reliable message timing, matching what Bedrock 1.26.70 was observed doing:
// a message is sent, repeated after 100ms, 100ms and 200ms, then every 500ms,
// and abandoned after eight sends. Variables so tests can shorten them.
var (
	lanPeerFirstRetry   = 100 * time.Millisecond
	lanPeerMaxRetry     = 500 * time.Millisecond
	lanPeerSendAttempts = 8
)

const (
	lanPeerRequestEvery = 2 * time.Second
	lanPeerAddressTTL   = 15 * time.Second
	lanPeerSeenLimit    = 256
)

// LanPeerConfig configures a LanPeer.
type LanPeerConfig struct {
	// NetworkID is this peer's network ID; 0 chooses one at random.
	NetworkID uint64
	// BindAddr is the UDP address to listen on; "" listens on a random port.
	BindAddr string
	// BroadcastAddress, when set, names a server whose discovery is requested
	// every two seconds. Its advertisement is then available from Responses
	// and the peer can signal it without further setup.
	BroadcastAddress *net.UDPAddr
	// Log receives receive-loop errors; nil discards them.
	Log *slog.Logger
}

// LanPeer is a NetherNet signaling implementation for LAN discovery. It
// implements nethernet.Signaling, so the go-nethernet Dialer and Listener can
// run over it, and it speaks protocol version 1: every signal it sends is a
// reliable message, retransmitted until the recipient acknowledges it, while
// plain legacy messages are still accepted. PongData turns it into a
// discovery responder, which is the server role.
//
// go-nethernet's own discovery listener stops at legacy packets and drops the
// packet types Bedrock 1.26.70 added; this peer exists to talk to that and
// later versions.
type LanPeer struct {
	conn   net.PacketConn
	conf   LanPeerConfig
	id     uint64
	token  uint64
	log    *slog.Logger
	pong   atomic.Pointer[[]byte]
	ctx    context.Context
	cancel context.CancelFunc

	notifiersMu sync.RWMutex
	notifiers   map[uint32]nethernet.Notifier
	// notifyCount numbers notifiers; it only grows, so indices are reused
	// never, and it is guarded by notifiersMu.
	notifyCount uint32

	mu        sync.Mutex
	addresses map[uint64]lanAddress
	responses map[uint64]lanResponse
	seq       uint64
	pending   map[uint64]chan struct{}
	seen      map[lanSeenKey]struct{}
	seenOrder []lanSeenKey
}

type lanAddress struct {
	addr    net.Addr
	t       time.Time
	version uint64 // protocol version of the last packet from this address
}

type lanResponse struct {
	advertisement []byte
	version       uint64
}

type lanSeenKey struct {
	sender, token, seq uint64
}

// NewLanPeer starts a peer listening immediately. Call Close to stop it.
func NewLanPeer(cfg LanPeerConfig) (*LanPeer, error) {
	if cfg.NetworkID == 0 {
		cfg.NetworkID = binary.LittleEndian.Uint64(randomBytes(8))
	}
	if cfg.BindAddr == "" {
		cfg.BindAddr = ":0"
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(discardWriter{}, nil))
	}
	conn, err := net.ListenPacket("udp", cfg.BindAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &LanPeer{
		conn:      conn,
		conf:      cfg,
		id:        cfg.NetworkID,
		token:     binary.LittleEndian.Uint64(randomBytes(8)),
		log:       cfg.Log,
		ctx:       ctx,
		cancel:    cancel,
		notifiers: make(map[uint32]nethernet.Notifier),
		addresses: make(map[uint64]lanAddress),
		responses: make(map[uint64]lanResponse),
		pending:   make(map[uint64]chan struct{}),
		seen:      make(map[lanSeenKey]struct{}),
	}
	go p.listen()
	if cfg.BroadcastAddress != nil {
		go p.background()
	}
	return p, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

type discardWriter struct{}

func (discardWriter) Write(b []byte) (int, error) { return len(b), nil }

// NetworkID returns this peer's network ID in decimal.
func (p *LanPeer) NetworkID() string { return strconv.FormatUint(p.id, 10) }

// Context is canceled when the peer closes.
func (p *LanPeer) Context() context.Context { return p.ctx }

// LocalAddr returns the UDP address the peer listens on.
func (p *LanPeer) LocalAddr() net.Addr { return p.conn.LocalAddr() }

// Credentials returns none: LAN discovery authenticates nobody.
func (p *LanPeer) Credentials(context.Context) (*nethernet.Credentials, error) {
	return nil, nil
}

// PongData sets the advertisement the peer answers discovery requests with.
// A peer without one ignores requests.
func (p *LanPeer) PongData(b []byte) {
	if b == nil {
		p.pong.Store(nil)
		return
	}
	p.pong.Store(&b)
}

// Notify registers n to receive incoming signals.
func (p *LanPeer) Notify(n nethernet.Notifier) func() {
	if n == nil {
		panic("netherproxy: LanPeer.Notify: nil Notifier")
	}
	p.notifiersMu.Lock()
	i := p.notifyCount
	p.notifyCount++
	p.notifiers[i] = n
	p.notifiersMu.Unlock()
	return sync.OnceFunc(func() {
		p.notifiersMu.Lock()
		delete(p.notifiers, i)
		p.notifiersMu.Unlock()
	})
}

// Responses returns the advertisements received from each network ID.
func (p *LanPeer) Responses() map[uint64][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[uint64][]byte, len(p.responses))
	for id, r := range p.responses {
		out[id] = r.advertisement
	}
	return out
}

// ProtocolVersion returns the protocol version carried by packets received
// from a network ID, and whether any have been received.
func (p *LanPeer) ProtocolVersion(id uint64) (uint64, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Any packet records the address; only responses record the version, so
	// look there first and fall back to the last packet otherwise.
	if r, ok := p.responses[id]; ok {
		return r.version, true
	}
	a, ok := p.addresses[id]
	return a.version, ok
}

// Signal sends a signal as a reliable message and waits for the recipient to
// acknowledge it, retransmitting meanwhile. It returns an error if the
// recipient is unknown or the message goes unacknowledged.
func (p *LanPeer) Signal(ctx context.Context, signal *nethernet.Signal) error {
	select {
	case <-p.ctx.Done():
		return context.Cause(p.ctx)
	default:
	}
	recipient, err := strconv.ParseUint(signal.NetworkID, 10, 64)
	if err != nil {
		return fmt.Errorf("parse network ID as uint64: %w", err)
	}
	raw, seq, wait := p.enqueue(recipient, signal.String())
	// An acknowledgement arriving after this call has given up is ignored.
	defer p.forget(seq)
	delay := lanPeerFirstRetry
	for attempt := 1; attempt <= lanPeerSendAttempts; attempt++ {
		if err := p.write(raw, recipient); err != nil {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-wait:
			timer.Stop()
			return nil
		case <-ctx.Done():
			timer.Stop()
			return context.Cause(ctx)
		case <-p.ctx.Done():
			timer.Stop()
			return context.Cause(p.ctx)
		case <-timer.C:
		}
		delay = min(2*delay, lanPeerMaxRetry)
	}
	return fmt.Errorf("no acknowledgement of reliable message %d from network ID %d after %d sends",
		seq, recipient, lanPeerSendAttempts)
}

// enqueue prepares a reliable message and returns its datagram, its sequence
// number and a channel closed when it is acknowledged.
func (p *LanPeer) enqueue(recipient uint64, text string) (raw []byte, seq uint64, wait <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	seq = p.seq
	acked := make(chan struct{})
	p.pending[seq] = acked
	return SealReliable(p.id, recipient, p.token, seq, text), seq, acked
}

// forget stops tracking a message, so a late acknowledgement is ignored.
func (p *LanPeer) forget(seq uint64) {
	p.mu.Lock()
	delete(p.pending, seq)
	p.mu.Unlock()
}

// acknowledge resolves the pending message an acknowledgement names.
func (p *LanPeer) acknowledge(token, seq uint64) {
	if token != p.token {
		return
	}
	p.mu.Lock()
	acked, ok := p.pending[seq]
	delete(p.pending, seq)
	p.mu.Unlock()
	if ok {
		close(acked)
	}
}

// write sends a datagram to the address last seen for a network ID.
func (p *LanPeer) write(raw []byte, recipient uint64) error {
	p.mu.Lock()
	a, ok := p.addresses[recipient]
	p.mu.Unlock()
	if !ok {
		return fmt.Errorf("no address found for network ID: %d", recipient)
	}
	if _, err := p.conn.WriteTo(raw, a.addr); err != nil {
		if errors.Is(err, net.ErrClosed) {
			return net.ErrClosed
		}
		return fmt.Errorf("write to network ID %d: %w", recipient, err)
	}
	return nil
}

// listen reads datagrams and handles them until the peer closes.
func (p *LanPeer) listen() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := p.conn.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.log.Error("error reading from conn", slog.Any("error", err))
			}
			_ = p.Close()
			return
		}
		if err := p.handle(buf[:n], addr); err != nil && !errors.Is(err, net.ErrClosed) {
			p.log.Error("error handling packet", slog.Any("error", err), "from", addr)
		}
	}
}

// handle processes one datagram.
func (p *LanPeer) handle(data []byte, addr net.Addr) error {
	pkt, err := OpenDiscovery(data)
	if err != nil {
		return nil // other UDP traffic on this port; not discovery
	}
	if pkt.Sender == p.id {
		return nil
	}
	p.remember(pkt, addr)
	switch pkt.ID {
	case PacketRequest:
		if pong := p.pong.Load(); pong != nil {
			_, err = p.conn.WriteTo(SealResponse(p.id, ProtocolReliable, *pong), addr)
			return err
		}
	case PacketResponse:
		if ad, ok := pkt.Advertisement(); ok {
			p.mu.Lock()
			p.responses[pkt.Sender] = lanResponse{advertisement: ad, version: pkt.Version}
			p.mu.Unlock()
		}
	case PacketMessage:
		recipient, text, ok := messageText(pkt.Body)
		if !ok || recipient != p.id || !isSignal(text) {
			return nil
		}
		return p.deliver(pkt.Sender, text)
	case PacketReliable:
		m, ok := pkt.Reliable()
		if !ok || m.Recipient != p.id {
			return nil
		}
		// Acknowledge before anything else: the sender keeps retransmitting
		// until this arrives, even for a message that turns out unusable.
		if _, err := p.conn.WriteTo(SealAck(p.id, pkt.Sender, m.Token, m.Sequence), addr); err != nil {
			return err
		}
		if !p.markSeen(pkt.Sender, m.Token, m.Sequence) {
			return nil // a retransmission of a message already delivered
		}
		frame, ok := m.Framed()
		if !ok || frame.ID != PacketMessage {
			return nil
		}
		_, text, ok := messageText(frame.Body)
		if !ok || !isSignal(text) {
			return nil
		}
		return p.deliver(pkt.Sender, text)
	case PacketAck:
		a, ok := pkt.Ack()
		if !ok || a.Recipient != p.id {
			return nil
		}
		p.acknowledge(a.Token, a.Sequence)
	}
	return nil
}

// isSignal reports whether a message text is a signal rather than the empty
// keepalive vanilla sends to legacy peers.
func isSignal(text string) bool { return text != "" && text != "Ping" }

// remember records where to reach a network ID and, for peers that never
// answered discovery, which protocol version they speak.
func (p *LanPeer) remember(pkt DiscoveryPacket, addr net.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.addresses[pkt.Sender] = lanAddress{addr: addr, t: time.Now(), version: pkt.Version}
}

// markSeen records a delivered reliable message and reports whether it is
// new. Only a bounded history is kept.
func (p *LanPeer) markSeen(sender, token, seq uint64) bool {
	key := lanSeenKey{sender, token, seq}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, dup := p.seen[key]; dup {
		return false
	}
	p.seen[key] = struct{}{}
	p.seenOrder = append(p.seenOrder, key)
	if len(p.seenOrder) > lanPeerSeenLimit {
		delete(p.seen, p.seenOrder[0])
		p.seenOrder = p.seenOrder[1:]
	}
	return true
}

// deliver decodes a signal text and passes it to the notifiers.
func (p *LanPeer) deliver(sender uint64, text string) error {
	signal := &nethernet.Signal{}
	if err := signal.UnmarshalText([]byte(text)); err != nil {
		return fmt.Errorf("decode signal: %w", err)
	}
	signal.NetworkID = strconv.FormatUint(sender, 10)
	p.notifiersMu.RLock()
	notifiers := make([]nethernet.Notifier, 0, len(p.notifiers))
	for _, n := range p.notifiers {
		notifiers = append(notifiers, n)
	}
	p.notifiersMu.RUnlock()
	for _, n := range notifiers {
		_ = n.NotifySignal(signal)
	}
	return nil
}

// background requests discovery and expires stale addresses every two
// seconds, as vanilla clients do. The first request goes out at once.
func (p *LanPeer) background() {
	p.request()
	ticker := time.NewTicker(lanPeerRequestEvery)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			p.request()
			cutoff := time.Now().Add(-lanPeerAddressTTL)
			p.mu.Lock()
			for id, a := range p.addresses {
				if a.t.Before(cutoff) {
					delete(p.addresses, id)
				}
			}
			p.mu.Unlock()
		}
	}
}

// request asks the configured server for its advertisement. Discovery
// requests stay legacy packets: every server generation answers them.
func (p *LanPeer) request() {
	if _, err := p.conn.WriteTo(SealRequest(p.id, ProtocolLegacy), p.conf.BroadcastAddress); err != nil && !errors.Is(err, net.ErrClosed) {
		p.log.Error("error broadcasting request", slog.Any("error", err))
	}
}

// Close stops the peer. Notifiers remain registered, as on a closed
// nethernet listener; the context they can observe is canceled.
func (p *LanPeer) Close() error {
	p.cancel()
	return p.conn.Close()
}
