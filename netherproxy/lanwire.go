package netherproxy

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// LAN discovery carries NetherNet signaling between a Bedrock client and a
// server on one network. The wire format is fixed and public: a well-known
// key, an HMAC and AES-ECB. This file implements it directly so the proxy can
// read and rebuild packets itself, including packet types that newer game
// versions add, instead of depending on a library that only knows the types
// that existed when it was written.
//
//	datagram = HMAC-SHA256(key, payload)[32] || AES-256-ECB/PKCS7(payload)
//	key      = SHA256(uint64 LE 0xdeadbeef)
//	payload  = uint16 LE total length | uint16 LE packet ID | uint64 LE sender
//	          | uint64 LE protocol version | body
//
// The total length counts the whole payload, the two length bytes included,
// and padding is always added, a full block when the payload is already
// aligned.
//
// Every packet before Bedrock 1.26.70 carries protocol version 0. Version 1,
// introduced by 1.26.70, adds reliable messages (PacketReliable) and their
// acknowledgements (PacketAck); the other packet types are unchanged.
var lanWireKey = sha256.Sum256(binary.LittleEndian.AppendUint64(nil, 0xdeadbeef))

// LAN discovery protocol versions, carried in every packet header.
const (
	// ProtocolLegacy is the version of every packet before Bedrock 1.26.70.
	ProtocolLegacy uint64 = 0
	// ProtocolReliable is the version introduced by Bedrock 1.26.70. It adds
	// reliable messages, which the sender retransmits until acknowledged.
	ProtocolReliable uint64 = 1
)

// LAN discovery packet IDs.
const (
	// PacketRequest is broadcast by clients to find servers. It has no body.
	PacketRequest uint16 = 0
	// PacketResponse is a server's answer to a request: its advertisement.
	PacketResponse uint16 = 1
	// PacketMessage carries one signal from one peer to another.
	PacketMessage uint16 = 2
	// PacketReliable carries one signal and is retransmitted until the
	// recipient acknowledges it with PacketAck. Version 1 only.
	PacketReliable uint16 = 3
	// PacketAck names a reliable message by its sender's token and sequence
	// number. Version 1 only.
	PacketAck uint16 = 4
)

// headerLength is the length of a packet header, length prefix included.
const headerLength = 20

// DiscoveryPacket is a decoded LAN discovery datagram.
type DiscoveryPacket struct {
	// ID is the packet ID.
	ID uint16
	// Sender is the network ID the packet was sent from.
	Sender uint64
	// Version is the protocol version in the packet header.
	Version uint64
	// Body is everything after the header.
	Body []byte
	// declared is the total length the packet claims for itself.
	declared int
}

// ErrNotDiscovery is returned for datagrams that are not valid LAN discovery
// packets, which includes any whose HMAC does not verify.
type ErrNotDiscovery string

func (e ErrNotDiscovery) Error() string { return string(e) }

const (
	errShort          ErrNotDiscovery = "datagram shorter than an HMAC and one block"
	errBlockLength    ErrNotDiscovery = "ciphertext is not a whole number of blocks"
	errPadding        ErrNotDiscovery = "invalid padding"
	errHMAC           ErrNotDiscovery = "HMAC mismatch"
	errHeader         ErrNotDiscovery = "payload shorter than a packet header"
	errDeclaredLength ErrNotDiscovery = "payload shorter than its declared length"
)

// OpenDiscovery verifies and decrypts a LAN discovery datagram. It succeeds
// for every packet ID: a packet with an ID this program does not know is
// still a valid packet and is returned with its ID and body intact. The HMAC
// covers the plaintext, so the datagram is decrypted before it is verified.
func OpenDiscovery(b []byte) (DiscoveryPacket, error) {
	if len(b) < 32+aes.BlockSize {
		return DiscoveryPacket{}, errShort
	}
	ct := b[32:]
	if len(ct)%aes.BlockSize != 0 {
		return DiscoveryPacket{}, errBlockLength
	}
	block, _ := aes.NewCipher(lanWireKey[:])
	pt := make([]byte, len(ct))
	for i := 0; i < len(ct); i += aes.BlockSize {
		block.Decrypt(pt[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
	}
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(pt) {
		return DiscoveryPacket{}, errPadding
	}
	payload := pt[:len(pt)-pad]
	mac := hmac.New(sha256.New, lanWireKey[:])
	mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), b[:32]) {
		return DiscoveryPacket{}, errHMAC
	}
	if len(payload) < headerLength {
		return DiscoveryPacket{}, errHeader
	}
	declared := int(binary.LittleEndian.Uint16(payload))
	if len(payload) < declared {
		return DiscoveryPacket{}, errDeclaredLength
	}
	return DiscoveryPacket{
		ID:       binary.LittleEndian.Uint16(payload[2:]),
		Sender:   binary.LittleEndian.Uint64(payload[4:]),
		Version:  binary.LittleEndian.Uint64(payload[12:]),
		Body:     bytes.Clone(payload[headerLength:]),
		declared: declared,
	}, nil
}

// seal encrypts, authenticates and frames a payload: the header fields
// followed by the body.
func seal(id uint16, sender, version uint64, body []byte) []byte {
	payload := make([]byte, headerLength, headerLength+len(body))
	binary.LittleEndian.PutUint16(payload[2:], id)
	binary.LittleEndian.PutUint64(payload[4:], sender)
	binary.LittleEndian.PutUint64(payload[12:], version)
	payload = append(payload, body...)
	binary.LittleEndian.PutUint16(payload, uint16(len(payload)))

	block, _ := aes.NewCipher(lanWireKey[:])
	pad := aes.BlockSize - len(payload)%aes.BlockSize
	padded := append(payload, bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
	}
	mac := hmac.New(sha256.New, lanWireKey[:])
	mac.Write(payload)
	return append(mac.Sum(nil), out...)
}

// messageBody is the body of a signal-carrying Message packet.
func messageBody(recipient uint64, text string) []byte {
	body := binary.LittleEndian.AppendUint64(nil, recipient)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(text)))
	return append(body, text...)
}

// SealRequest builds a discovery request.
func SealRequest(sender, version uint64) []byte { return seal(PacketRequest, sender, version, nil) }

// SealResponse builds a discovery response carrying a server advertisement.
func SealResponse(sender, version uint64, advertisement []byte) []byte {
	// The advertisement travels as lowercase hex behind a byte count, which
	// counts the hex digits.
	body := make([]byte, 4+hex.EncodedLen(len(advertisement)))
	binary.LittleEndian.PutUint32(body, uint32(hex.EncodedLen(len(advertisement))))
	hex.Encode(body[4:], advertisement)
	return seal(PacketResponse, sender, version, body)
}

// SealMessage builds a packet carrying one signal text as a plain message.
func SealMessage(sender, recipient, version uint64, text string) []byte {
	return seal(PacketMessage, sender, version, messageBody(recipient, text))
}

// SealAck builds a version 1 packet acknowledging a reliable message.
func SealAck(sender, recipient, token, seq uint64) []byte {
	body := binary.LittleEndian.AppendUint64(nil, recipient)
	body = binary.LittleEndian.AppendUint64(body, token)
	body = binary.LittleEndian.AppendUint64(body, seq)
	return seal(PacketAck, sender, ProtocolReliable, body)
}

// SealReliable builds a version 1 packet carrying one signal text as a
// reliable message, to be retransmitted by the caller until acknowledged.
func SealReliable(sender, recipient, token, seq uint64, text string) []byte {
	return sealReliable(sender, recipient, token, seq, ProtocolReliable, ProtocolReliable, text)
}

// sealReliable is SealReliable with the protocol version of both the packet
// and its frame chosen by the caller.
func sealReliable(sender, recipient, token, seq, version, frameVersion uint64, text string) []byte {
	body := binary.LittleEndian.AppendUint64(nil, recipient)
	body = binary.LittleEndian.AppendUint64(body, token)
	body = binary.LittleEndian.AppendUint64(body, seq)
	// The frame is a complete Message packet payload, length prefix included.
	frame := make([]byte, headerLength, headerLength+12+len(text))
	binary.LittleEndian.PutUint16(frame[2:], PacketMessage)
	binary.LittleEndian.PutUint64(frame[4:], sender)
	binary.LittleEndian.PutUint64(frame[12:], frameVersion)
	frame = append(frame, messageBody(recipient, text)...)
	binary.LittleEndian.PutUint16(frame, uint16(len(frame)))
	return seal(PacketReliable, sender, version, append(body, frame...))
}

// Recipient returns the network ID a packet is addressed to. Request and
// Response packets are addressed by the socket they travel on and carry none.
func (p DiscoveryPacket) Recipient() (uint64, bool) {
	switch p.ID {
	case PacketMessage, PacketReliable, PacketAck:
		if len(p.Body) >= 8 {
			return binary.LittleEndian.Uint64(p.Body), true
		}
	}
	return 0, false
}

// Advertisement returns the server advertisement carried by a Response.
func (p DiscoveryPacket) Advertisement() ([]byte, bool) {
	if p.ID != PacketResponse || len(p.Body) < 4 {
		return nil, false
	}
	data, err := hex.DecodeString(string(p.Body[4:]))
	if err != nil {
		return nil, false
	}
	return data, true
}

// ReliableMessage is the decoded body of a reliable message. The frame is the
// signal's own packet, complete with its length prefix, exactly as it would
// have traveled on its own:
//
//	recipient | token | sequence | frame
//
// A reliable message is identified by its sender's token and sequence number,
// which is what an acknowledgement names.
type ReliableMessage struct {
	Recipient uint64 // network ID of the peer the message is for
	Token     uint64 // the sender's per-process token
	Sequence  uint64 // the message's sequence number, counted by the sender
	Frame     []byte // the framed packet: length | ID | sender | version | body
}

// Framed returns the reliable message's frame as a packet. ok is false when
// the frame is too short to hold a header.
func (m ReliableMessage) Framed() (DiscoveryPacket, bool) {
	if len(m.Frame) < headerLength {
		return DiscoveryPacket{}, false
	}
	return DiscoveryPacket{
		ID:       binary.LittleEndian.Uint16(m.Frame[2:]),
		Sender:   binary.LittleEndian.Uint64(m.Frame[4:]),
		Version:  binary.LittleEndian.Uint64(m.Frame[12:]),
		Body:     m.Frame[headerLength:],
		declared: int(binary.LittleEndian.Uint16(m.Frame)),
	}, true
}

// Reliable decodes a reliable message. ok is false for packets that are not
// PacketReliable or whose envelope is incomplete.
func (p DiscoveryPacket) Reliable() (ReliableMessage, bool) {
	if p.ID != PacketReliable || len(p.Body) < 26 {
		return ReliableMessage{}, false
	}
	return ReliableMessage{
		Recipient: binary.LittleEndian.Uint64(p.Body),
		Token:     binary.LittleEndian.Uint64(p.Body[8:]),
		Sequence:  binary.LittleEndian.Uint64(p.Body[16:]),
		Frame:     p.Body[24:],
	}, true
}

// Acknowledgement is the decoded body of an acknowledgement.
type Acknowledgement struct {
	Recipient uint64 // network ID of the peer whose message is acknowledged
	Token     uint64 // that peer's token, as the reliable message carried it
	Sequence  uint64 // sequence number of the acknowledged message
}

// Ack decodes an acknowledgement. ok is false for packets that are not
// PacketAck or are too short.
func (p DiscoveryPacket) Ack() (Acknowledgement, bool) {
	if p.ID != PacketAck || len(p.Body) < 24 {
		return Acknowledgement{}, false
	}
	return Acknowledgement{
		Recipient: binary.LittleEndian.Uint64(p.Body),
		Token:     binary.LittleEndian.Uint64(p.Body[8:]),
		Sequence:  binary.LittleEndian.Uint64(p.Body[16:]),
	}, true
}

// messageText decodes the text of a Message packet body: a recipient, a
// length and the text. Vanilla can write a length that undercounts its own
// text, so everything after the length is the text.
func messageText(body []byte) (recipient uint64, text string, ok bool) {
	if len(body) < 12 {
		return 0, "", false
	}
	return binary.LittleEndian.Uint64(body), string(body[12:]), true
}

// SignalText returns the signal text a packet carries, for both plain and
// reliable messages. ok is false for packets that carry no signal text.
func (p DiscoveryPacket) SignalText() (text string, ok bool) {
	switch p.ID {
	case PacketMessage:
		_, text, ok = messageText(p.Body)
		return text, ok
	case PacketReliable:
		m, valid := p.Reliable()
		if !valid {
			return "", false
		}
		frame, valid := m.Framed()
		if !valid || frame.ID != PacketMessage {
			return "", false
		}
		_, text, ok = messageText(frame.Body)
		return text, ok
	}
	return "", false
}

// WithSignalText returns the packet with its signal text replaced, keeping
// the sender, recipient, protocol version and, for a reliable message, the
// token and sequence number, so that an acknowledgement of the original still
// acknowledges the replacement. It returns nil for packets that carry no
// signal text.
func (p DiscoveryPacket) WithSignalText(text string) []byte {
	switch p.ID {
	case PacketMessage:
		if recipient, _, ok := messageText(p.Body); ok {
			return SealMessage(p.Sender, recipient, p.Version, text)
		}
	case PacketReliable:
		if m, ok := p.Reliable(); ok {
			if frame, valid := m.Framed(); valid && frame.ID == PacketMessage {
				return sealReliable(p.Sender, m.Recipient, m.Token, m.Sequence, p.Version, frame.Version, text)
			}
		}
	}
	return nil
}

// DescribeDiscovery renders a packet as one line for a trace. Known packet
// types are shown structurally and any other body is shown as hex, so a
// packet type this program does not know stays visible.
func DescribeDiscovery(p DiscoveryPacket) string {
	var b strings.Builder
	fmt.Fprintf(&b, "id=%d from=%d v=%d len=%d", p.ID, p.Sender, p.Version, len(p.Body))
	if p.declared != headerLength+len(p.Body) {
		fmt.Fprintf(&b, " declared=%d", p.declared)
	}
	if recipient, ok := p.Recipient(); ok {
		fmt.Fprintf(&b, " to=%d", recipient)
	}
	switch p.ID {
	case PacketRequest:
		b.WriteString(" REQUEST")
	case PacketResponse:
		if data, ok := p.Advertisement(); ok {
			fmt.Fprintf(&b, " RESPONSE advertisement=%d bytes", len(data))
		} else {
			fmt.Fprintf(&b, " RESPONSE (malformed) %x", p.Body)
		}
	case PacketMessage:
		if _, text, ok := messageText(p.Body); ok {
			if text == "" {
				b.WriteString(" EMPTY-MESSAGE")
			} else {
				fmt.Fprintf(&b, " MESSAGE %q", truncate(text, 70))
			}
		} else {
			fmt.Fprintf(&b, " MESSAGE (malformed) %x", p.Body)
		}
	case PacketReliable:
		if m, ok := p.Reliable(); ok {
			fmt.Fprintf(&b, " RELIABLE token=%016x seq=%d", m.Token, m.Sequence)
			if frame, valid := m.Framed(); valid {
				if _, text, ok := messageText(frame.Body); ok {
					fmt.Fprintf(&b, " %q", truncate(text, 70))
				} else {
					fmt.Fprintf(&b, " frame id=%d (no text) %x", frame.ID, frame.Body)
				}
			} else {
				fmt.Fprintf(&b, " (short frame) %x", m.Frame)
			}
		} else {
			fmt.Fprintf(&b, " RELIABLE (short) %x", p.Body)
		}
	case PacketAck:
		if a, ok := p.Ack(); ok {
			fmt.Fprintf(&b, " ACK token=%016x acks-seq=%d", a.Token, a.Sequence)
		} else {
			fmt.Fprintf(&b, " ACK (short) %x", p.Body)
		}
	default:
		fmt.Fprintf(&b, " UNKNOWN %x", p.Body)
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
