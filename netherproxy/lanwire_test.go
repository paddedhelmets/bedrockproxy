package netherproxy

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/df-mc/go-nethernet/discovery"
)

// Authentic packets captured from a Bedrock 1.26.70 dedicated server. They
// carry nothing but network IDs and a token that died with that server
// process, and they pin this file's reading of the wire to the real thing.
const (
	// serverAck is the server acknowledging a client's reliable message.
	serverAck = "8dddfd059d68ffac8143ee2fa0b7d86d415bc128be0bcb77bb07269a10edcd90" +
		"d3a101fe8f49481da7706337c0395972bbef8faac433610c243bd422cc4e8caed19315383034672786fc68aa5e1264e2"
	// serverLegacyAck is how version 1 acknowledges a legacy client's offer:
	// an empty plain message from network ID 0.
	serverLegacyAck = "89515a85ddb667d4c0cddcb4f18ec6f08cf1e6a1d37522c981e035c41d8db2d7" +
		"7c5beb0f13f54f00f4f25b3746bf2afcb95bb16f75f02a9ef9b047731a8a711516b068801060a3aa8ddf5c00d45f5592"
)

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustOpen(t *testing.T, datagram []byte) DiscoveryPacket {
	t.Helper()
	pkt, err := OpenDiscovery(datagram)
	if err != nil {
		t.Fatalf("open datagram: %v", err)
	}
	return pkt
}

func TestOpenDiscoveryReadsServerAcknowledgement(t *testing.T) {
	pkt := mustOpen(t, mustHex(t, serverAck))
	if pkt.ID != PacketAck || pkt.Sender != 2338068738939517157 || pkt.Version != ProtocolReliable {
		t.Fatalf("packet = ID %d from %d version %d, want an acknowledgement from the server at version 1",
			pkt.ID, pkt.Sender, pkt.Version)
	}
	if recipient, ok := pkt.Recipient(); !ok || recipient != 9841315254374975365 {
		t.Fatalf("recipient = %d, %v", recipient, ok)
	}
	ack, ok := pkt.Ack()
	if !ok || ack.Recipient != 9841315254374975365 || ack.Token != 11906218327778182616 || ack.Sequence != 1 {
		t.Fatalf("acknowledgement = %+v, %v", ack, ok)
	}
	// It names a message, so it carries no signal text.
	if _, ok := pkt.SignalText(); ok {
		t.Fatal("an acknowledgement decoded as carrying a signal")
	}
}

func TestOpenDiscoveryReadsLegacyAcknowledgement(t *testing.T) {
	pkt := mustOpen(t, mustHex(t, serverLegacyAck))
	text, ok := pkt.SignalText()
	if pkt.ID != PacketMessage || pkt.Sender != 0 || pkt.Version != ProtocolReliable || !ok || text != "" {
		t.Fatalf("packet = %+v text %q, %v; want an empty version 1 message from network ID 0", pkt, text, ok)
	}
	if recipient, _ := pkt.Recipient(); recipient != 9063448059284024043 {
		t.Fatalf("recipient = %d", recipient)
	}
}

func TestOpenDiscoveryRejectsOtherTraffic(t *testing.T) {
	authentic := mustHex(t, serverAck)
	flipped := bytes.Clone(authentic)
	flipped[len(flipped)-1] ^= 0x01
	cases := map[string][]byte{
		"empty":       nil,
		"too short":   authentic[:63],
		"odd blocks":  authentic[:70],
		"truncated":   authentic[:40],
		"corrupted":   flipped,
		"random":      bytes.Repeat([]byte{0xA5}, len(authentic)),
		"raknet ping": []byte{0x01, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78},
		"plain text":  []byte("CONNECTREQUEST 7 v=0"),
	}
	for name, datagram := range cases {
		if _, err := OpenDiscovery(datagram); err == nil {
			t.Errorf("%s: opened a datagram that is not a discovery packet", name)
		} else if _, ok := err.(ErrNotDiscovery); !ok {
			t.Errorf("%s: error %T is not ErrNotDiscovery", name, err)
		}
	}
}

// TestSealMatchesLegacyLibrary checks that this file's encoder produces the
// same bytes as go-nethernet's, which vanilla clients and servers have
// accepted all along, for every legacy packet type.
func TestSealMatchesLegacyLibrary(t *testing.T) {
	const sender = 0x0123456789abcdef
	cases := []struct {
		name string
		want []byte
		got  []byte
	}{
		{"request", discovery.Marshal(&discovery.RequestPacket{}, sender), SealRequest(sender, ProtocolLegacy)},
		{"response", discovery.Marshal(&discovery.ResponsePacket{ApplicationData: []byte("advertisement")}, sender),
			SealResponse(sender, ProtocolLegacy, []byte("advertisement"))},
		{"message", discovery.Marshal(&discovery.MessagePacket{RecipientID: 42, Data: "CONNECTREQUEST 7 v=0\r\noffer"}, sender),
			SealMessage(sender, 42, ProtocolLegacy, "CONNECTREQUEST 7 v=0\r\noffer")},
		{"empty message", discovery.Marshal(&discovery.MessagePacket{RecipientID: 42}, sender),
			SealMessage(sender, 42, ProtocolLegacy, "")},
	}
	for _, c := range cases {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s: this file's bytes differ from the library's:\n got %x\nwant %x", c.name, c.got, c.want)
		}
	}
	// And the other way: the library's reader accepts this file's packets.
	for _, c := range cases {
		pk, id, err := discovery.Unmarshal(c.got)
		if err != nil || id != sender {
			t.Errorf("library reading our %s: %T from %d, %v", c.name, pk, id, err)
		}
	}
}

// TestReliableMessageLayout pins a reliable message to the layout a 1.26.70
// server was captured using. A rebuild of a captured server message with its
// own text reproduced it byte for byte.
func TestReliableMessageLayout(t *testing.T) {
	const sender, recipient, token, seq = 0x1111, 0x2222, 0x3333, 4
	text := "CONNECTRESPONSE 7 v=0\r\nanswer"
	pkt := mustOpen(t, SealReliable(sender, recipient, token, seq, text))

	if pkt.ID != PacketReliable || pkt.Sender != sender || pkt.Version != ProtocolReliable {
		t.Fatalf("header = %+v", pkt)
	}
	m, ok := pkt.Reliable()
	if !ok {
		t.Fatal("reliable message did not decode")
	}
	if m.Recipient != recipient || m.Token != token || m.Sequence != seq {
		t.Fatalf("envelope = %+v", m)
	}

	// The frame is the signal's own complete legacy packet, with the
	// protocol version in its header.
	legacy := discovery.Marshal(&discovery.MessagePacket{RecipientID: recipient, Data: text}, sender)
	frame, ok := m.Framed()
	if !ok {
		t.Fatal("frame did not decode")
	}
	if frame.ID != PacketMessage || frame.Sender != sender || frame.Version != ProtocolReliable {
		t.Fatalf("frame header = %+v", frame)
	}
	if got := binary.LittleEndian.Uint16(m.Frame); int(got) != len(m.Frame) || frame.declared != int(got) {
		t.Fatalf("frame's length prefix = %d, frame is %d bytes and claims %d; the prefix counts itself",
			got, len(m.Frame), frame.declared)
	}
	if pkt.declared != headerLength+len(pkt.Body) {
		t.Fatalf("packet claims %d bytes, payload is %d", pkt.declared, headerLength+len(pkt.Body))
	}
	// Body = recipient, token, sequence, then the frame; nothing else.
	if len(pkt.Body) != 24+len(m.Frame) {
		t.Fatalf("body is %d bytes, want 24 + frame (%d)", len(pkt.Body), len(m.Frame))
	}
	// The frame's bytes before and after the version field are those of the
	// legacy packet the library would send for the same signal; the version
	// field is the one difference.
	legacyPlaintext := legacyFrameOf(t, legacy)
	if !bytes.Equal(m.Frame[:12], legacyPlaintext[:12]) || !bytes.Equal(m.Frame[20:], legacyPlaintext[20:]) {
		t.Fatalf("frame differs from a legacy packet beyond its version:\n got %x\nwant %x", m.Frame, legacyPlaintext)
	}
	if got := binary.LittleEndian.Uint64(m.Frame[12:20]); got != ProtocolReliable {
		t.Fatalf("frame version = %d", got)
	}

	if got, ok := pkt.SignalText(); !ok || got != text {
		t.Fatalf("signal text = %q, %v", got, ok)
	}
	if r, ok := pkt.Recipient(); !ok || r != recipient {
		t.Fatalf("recipient = %d, %v", r, ok)
	}
}

// legacyFrameOf returns the plaintext payload of a legacy datagram, which is
// the frame a reliable message carries for the same signal.
func legacyFrameOf(t *testing.T, datagram []byte) []byte {
	t.Helper()
	pkt := mustOpen(t, datagram)
	out := binary.LittleEndian.AppendUint16(nil, uint16(headerLength+len(pkt.Body)))
	out = binary.LittleEndian.AppendUint16(out, pkt.ID)
	out = binary.LittleEndian.AppendUint64(out, pkt.Sender)
	out = binary.LittleEndian.AppendUint64(out, pkt.Version)
	return append(out, pkt.Body...)
}

func TestWithSignalTextKeepsThePacketsIdentity(t *testing.T) {
	const sender, recipient, token, seq = 7, 9, 11, 13
	for _, version := range []uint64{ProtocolLegacy, ProtocolReliable} {
		original := mustOpen(t, SealMessage(sender, recipient, version, "CONNECTREQUEST 1 v=0\r\nold"))
		replaced := mustOpen(t, original.WithSignalText("CONNECTREQUEST 1 v=0\r\nnew"))
		if replaced.ID != PacketMessage || replaced.Sender != sender || replaced.Version != version {
			t.Errorf("version %d: message identity changed: %+v", version, replaced)
		}
		if r, _ := replaced.Recipient(); r != recipient {
			t.Errorf("version %d: recipient = %d", version, r)
		}
		if text, _ := replaced.SignalText(); text != "CONNECTREQUEST 1 v=0\r\nnew" {
			t.Errorf("version %d: text = %q", version, text)
		}
		// Rebuilding with the same text gives the same bytes.
		if again := original.WithSignalText("CONNECTREQUEST 1 v=0\r\nold"); !bytes.Equal(again, SealMessage(sender, recipient, version, "CONNECTREQUEST 1 v=0\r\nold")) {
			t.Errorf("version %d: rebuilding a message with its own text changed it", version)
		}
	}

	original := mustOpen(t, SealReliable(sender, recipient, token, seq, "CONNECTRESPONSE 1 v=0\r\nold"))
	replaced := mustOpen(t, original.WithSignalText("CONNECTRESPONSE 1 v=0\r\nnew and longer"))
	m, ok := replaced.Reliable()
	if !ok || replaced.ID != PacketReliable || replaced.Sender != sender || replaced.Version != ProtocolReliable {
		t.Fatalf("reliable message identity changed: %+v %v", replaced, ok)
	}
	// The token and sequence number survive, so an acknowledgement of the
	// original acknowledges the replacement.
	if m.Recipient != recipient || m.Token != token || m.Sequence != seq {
		t.Fatalf("envelope changed: %+v", m)
	}
	if frame, _ := m.Framed(); frame.Version != ProtocolReliable {
		t.Fatalf("frame version = %d", frame.Version)
	}
	if text, _ := replaced.SignalText(); text != "CONNECTRESPONSE 1 v=0\r\nnew and longer" {
		t.Fatalf("text = %q", text)
	}
	if again := original.WithSignalText("CONNECTRESPONSE 1 v=0\r\nold"); !bytes.Equal(again, SealReliable(sender, recipient, token, seq, "CONNECTRESPONSE 1 v=0\r\nold")) {
		t.Fatal("rebuilding a reliable message with its own text changed it")
	}

	// Packets that carry no signal text cannot be given one.
	for name, datagram := range map[string][]byte{
		"request":  SealRequest(sender, ProtocolReliable),
		"response": SealResponse(sender, ProtocolReliable, nil),
		"ack":      SealAck(sender, recipient, token, seq),
		"unknown":  seal(77, sender, ProtocolReliable, []byte("future")),
	} {
		if got := mustOpen(t, datagram).WithSignalText("anything"); got != nil {
			t.Errorf("%s: produced a rewritten packet %x", name, got)
		}
	}
}

func TestSealAcknowledgementRoundTrips(t *testing.T) {
	pkt := mustOpen(t, SealAck(7, 9, 11, 13))
	ack, ok := pkt.Ack()
	if pkt.ID != PacketAck || pkt.Sender != 7 || pkt.Version != ProtocolReliable || !ok {
		t.Fatalf("packet = %+v, %v", pkt, ok)
	}
	if ack != (Acknowledgement{Recipient: 9, Token: 11, Sequence: 13}) {
		t.Fatalf("acknowledgement = %+v", ack)
	}
}

func TestOpenDiscoveryKeepsUnknownPacketTypes(t *testing.T) {
	// A packet type this program does not know is still a valid packet. It
	// must come back whole, so a relay can forward what a later game version
	// adds.
	for _, version := range []uint64{ProtocolLegacy, ProtocolReliable, 2} {
		body := []byte("some future body")
		pkt := mustOpen(t, seal(77, 4242, version, body))
		if pkt.ID != 77 || pkt.Sender != 4242 || pkt.Version != version || !bytes.Equal(pkt.Body, body) {
			t.Errorf("version %d: packet = %+v", version, pkt)
		}
		if line := DescribeDiscovery(pkt); !bytes.Contains([]byte(line), []byte("UNKNOWN 736f6d65")) {
			t.Errorf("version %d: trace line %q hides the unknown body", version, line)
		}
		if _, ok := pkt.SignalText(); ok {
			t.Errorf("version %d: an unknown packet decoded as carrying a signal", version)
		}
	}
}
