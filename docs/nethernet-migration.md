# Bedrock 26.60 NetherNet Migration

## Finding

Bedrock 26.60 removed RakNet client support. `bedrockproxy` currently implements
RakNet discovery and a transparent RakNet UDP relay, so it cannot carry a 26.60
client session. Changing the advertised MOTD protocol number cannot fix this:
the client now expects NetherNet signaling followed by WebRTC data channels. HTTP
signaling and LAN discovery/signaling are distinct paths.

Evidence:

- Minecraft Wiki: https://minecraft.wiki/w/NetherNet
- Mojang protocol guide: https://mojang.github.io/bedrock-protocol-docs/guides/nether-net-onboarding-guide/
- Geyser migration guide: https://geysermc.org/blog/preparing-for-nethernet/

The legacy path remains healthy. On this host, the proxy's unit tests and build
pass, and a loopback proxy relays discovery to the local BDS 1.26.45 instance,
which reports protocol `2169`.

## Symptoms

- `Terracotta` through the old proxy is expected: the proxy answers/relays RakNet,
  while a 26.60 client no longer uses RakNet for the join.
- `Door` on a direct Tailnet connection means the NetherNet path is failing
  separately. The likely causes are unavailable signaling, unreachable ICE
  candidates, or a missing WebRTC UDP port.

## Server-side Checks

Run these on the updated BDS host without restarting the world:

1. Confirm the BDS version is 1.26.60 or newer and that startup logs say NetherNet
   is enabled.
2. Query the signaling endpoint locally:

   ```text
   curl -i http://127.0.0.1:19132/v1/join
   ```

   It must return HTTP 2xx, `application/json`, and server metadata including
   protocol/version. A 404, connection refusal, or RakNet-only listener confirms
   signaling is not available.
3. From the Windows Tailnet client, query the same endpoint through the Tailnet
   address and test the TCP port:

   ```powershell
   curl.exe -v http://<tailnet-ip>:<signaling-port>/v1/join
   Test-NetConnection <tailnet-ip> -Port <signaling-port>
   ```

4. Verify the WebRTC gameplay UDP port is also reachable through the Tailnet and
   host firewall. NetherNet needs TCP signaling plus UDP ICE/WebRTC traffic; the
   ports may be the same or separate depending on the BDS configuration.
5. Inspect the SDP answer/logs for an ICE candidate that contains the Tailnet
   address. A server advertising only a private LAN address will pass signaling
   but fail the WebRTC connectivity checks.
6. Preserve the NetherNet server identity key across restarts. Replacing it causes
   client trust-on-first-use changes and can present as a connection failure.

## v0.2 Implementation

The v0.2 code adds:

- `--protocol raknet|nethernet`, defaulting to `nethernet`;
- `--protocol-version` for the old RakNet MOTD override;
- `--remote-signal-url` for an explicit NetherNet upstream;
- a TCP signaling relay for `GET /v1/join` and
  `POST /v1/join/{networkID}`;
- a per-client encrypted UDP ICE relay that rewrites only candidate addresses.

NetherNet mode also requires `--media-client-address` (the address visible to
Bedrock clients) and `--media-upstream-address` (the address visible to the remote
server). `--media-bind` controls the local UDP relay socket; `:0` allocates a
port per client, while a fixed port is useful for a one-client lab test.

The relay preserves identity and DTLS fingerprints, rewrites the candidate
addresses to the proxy's client/upstream interfaces, and forwards encrypted UDP
packets without inspecting Bedrock payloads. ICE checks are inspected for routing.
The intended configuration does not require clients to have Tailnet access, but
real-client connectivity has not been verified. Restrict signaling to a trusted LAN;
it is unauthenticated and can be abused to send UDP checks to candidate addresses.

## Proxy Implication

Supporting current clients requires a NetherNet transport path, not a small
RakNet patch. The experimental HTTP relay does not implement LAN discovery or
LAN signaling, so it cannot yet deliver the console LAN-game workflow. In
addition to real-client testing, future work needs to:

- validate client identity assertions at the proxy boundary;
- support external STUN/TURN and IPv6 candidate mappings;
- bridge LAN discovery and trickle-ICE signaling to the HTTP endpoint;
- validate ICE routing and multihomed source addresses in the intended topology.

## Per-Client Upstream Identity (2026-11-26)

The LAN tunnel originally relayed every client's signaling through one shared
upstream listener, so the BDS saw all concurrent players as a single network
ID. WebRTC tolerates this (two sessions through one identity connect fine),
but two real clients could not stay connected through the tunnel, while two
clients through the HTTP relay (which carries each client's own network ID in
the request path) and a direct-plus-tunneled pair both worked. The tunnel now
gives each client a dedicated upstream listener that presents the client's own
network ID, matching vanilla. A fresh identity needs one discovery round trip
(~2s) before it can signal, so a client's first join is slightly slower;
identities are kept warm for ten minutes after use. Confirmed on hardware
(2026-11-26): a PC and a PS5 on separate accounts joined the same BDS
simultaneously through the tunnel on the first attempt.

The dedicated listeners are gone as of 2026-12-08 (next section): each client
now has its own socket to the upstream and its packets pass unaltered, so it
appears under its own network ID with no discovery round trip first. The
property this section established is unchanged.

## Protocol Version 1 and the Transparent Tunnel (2026-12-08)

### Symptom

Bedrock 1.26.70 clients could not join through the LAN tunnel. Discovery
worked; the join failed; the proxy logged `decode: unknown packet ID: 3`
eight times per attempt.

### Finding

1.26.70 moved LAN signaling to **protocol version 1**. Everything below was
read off the wire by relaying datagrams between a 1.26.70 dedicated server and
an older-protocol client with a decrypted trace of both directions, then
confirmed by sending synthesized packets to the server:

- **Header.** `uint16 total length | uint16 packet ID | uint64 sender |
  uint64 protocol version | body`. The last field was padding, zero, in every
  packet before 1.26.70 and is 1 in every 1.26.70 packet. A reliable message
  in a version 0 header is silently ignored.
- **Packet IDs 0, 1 and 2** (request, response, message) are unchanged.
- **ID 3, reliable message:** `recipient | token | sequence | frame`. The
  frame is the signal's own complete legacy message packet, length prefix
  included, at version 1. `token` is a random per-process value of the sender;
  `sequence` counts that sender's reliable messages.
- **ID 4, acknowledgement:** `recipient | token | acknowledged sequence`.
- **Retransmission:** a reliable message is repeated after 0.1s, 0.1s and
  0.2s, then every 0.5s, and abandoned after eight sends. An acknowledgement
  stops it at once.
- **Legacy peers still work:** the server accepts a legacy offer and legacy
  candidates, answers them with a reliable message, and acknowledges a legacy
  offer with an empty plain message from network ID 0.

The tunnel could not carry any of this because it was built on go-nethernet's
discovery listener, which decodes packet IDs 0 to 2 and drops the rest. That
is a property of any decoder: it goes stale each time Mojang adds a packet
type.

### Change

The tunnel no longer decodes in order to forward. It is a transparent
datagram relay:

- Each LAN client gets its own socket to the upstream, and every datagram is
  forwarded as received, discovery included. The client sees the upstream
  under the upstream's own network ID, and the upstream sees the client as on
  a direct connection.
- The tunnel has no network ID of its own and rewrites no addresses, so packet
  types it does not know, including ones added by later versions, pass.
- It reads a packet only where it must act on it: to relay a connection's
  media (`--lan-media assist`), which now finds the answer's candidates inside
  a reliable message too, and to bridge protocol versions.
- **Protocol bridge.** A reliable message that reaches a legacy peer is
  carried to it as a plain message and acknowledged on its behalf, so the
  sender stops repeating it. Since version 1 still accepts plain messages,
  every pairing of legacy and version 1 client and server connects through the
  tunnel.
- Two earlier gaps close as a side effect: a client's first join no longer
  waits on a discovery round trip for a fresh identity, and an advertisement
  is never stale, because none is stored. The per-request `application data
  not set yet` log noise is gone with the stored advertisement.

### Validation

Against a 1.26.70.3 dedicated server: an older-protocol client and a version 1
client each connect through the tunnel in about 0.2s, directly and through the
proxy binary with media assist. In-process tests cover all four pairings of
legacy and version 1 client and server with real WebRTC connections, the
packet-level bridge in both directions, and unknown packet types both ways.
A reliable message captured from the server, rebuilt with its own text, is
reproduced byte for byte, which is what makes rewriting an assisted answer
safe. Confirmed on hardware (2026-12-09): the operator ran the new build on
real client hardware and 1.26.70 clients joined a 1.26.70 server through the
tunnel.

### Tooling

- `landial -protocol 1` dials with version 1 signaling.
- `lanrelay` is a transparent relay that prints a decrypted trace of both
  directions and can write every datagram as hex, for reading a protocol
  change off the wire.
- `NETHERPROXY_LAB_UPSTREAM=host:port go test ./netherproxy -run TestLab`
  runs the tunnel against a real server; without the variable those tests
  skip.

## LAN Bridge Status (2026-10-31 hardware test)

The experimental LAN bridge (`--lan-discover`) was validated on real clients up
to the upstream identity wall:

- Discovery advertisement works: a LAN client sees the bridged world and
  attempts to join (client and proxy coexist on UDP 7551; only hosts bind it).
- Offer translation works: the client's LAN offer (trickled candidates merged)
  reaches the upstream HTTP endpoint intact through the relay.
- **Blocked at upstream policy:** LAN clients do not attach an `a=identity`
  GameServerToken assertion to their SDP offers (LAN uses the nonce/auth-flag
  identity model instead). Mojang BDS rejects assertion-less offers with
  NetherNet error 37 (`IdentityNotAllowed`), observed in a packet capture as a
  2-byte `37` response body. The onboarding guide makes acceptance a server
  policy decision; no server.properties knob relaxes it, and the bridge cannot
  mint the player's assertion (it never holds player keys).

Consequence: LAN-discovery bridging via HTTP translation is blocked for Mojang
BDS upstreams. However, a LAN→LAN signaling tunnel (`--lan-upstream`) bypasses
the wall entirely: the proxy relays discovery and signaling transparently,
so the upstream experiences a vanilla LAN join with no HTTP signaling and no
SDP identity assertions. Validated on hardware
(2026-10-31): a LAN client discovered, joined, and played on the remote BDS
through the tunnel, with media flowing directly between the client and the
upstream's public ICE candidates. Tailnet-topology upstreams whose candidates
are not client-reachable still need answer-candidate rewriting plus a media
relay on the proxy. Clients that do their own HTTP signaling (manual server
entry on Win/mobile) also work through the relay. The Switch featured-server
DNS redirect path (`--dns-listen`, transport-independent) was subsequently
validated in production (2026-11-01): multiple Switch consoles join
through the DNS pin and HTTP relay, minting identity assertions on the HTTP
path with no operator intervention.

Candidate implementation references include `df-mc/go-nethernet` (Go, MIT) and
`PrismarineJS/node-nethernet` (Node, MIT). Both are active but NetherNet support
is still newer than the old RakNet stack.
