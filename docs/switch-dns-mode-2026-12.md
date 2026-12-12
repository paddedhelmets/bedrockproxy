# Switch DNS mode and certificate checking (December 2026)

Status: the DNS redirect method stops working on consoles running Bedrock
1.26.70. This note records what changed, what it means for this proxy, and
what other projects are doing instead. Researched 2026-12-12 from the
BedrockConnect issue tracker; recheck it before relying on it, since the
situation is moving.

## What changed

From 1.26.70, a console requires the *signaling* server it connects to to
speak HTTPS. The featured-server menu entry a console picks is a hostname
(for example `nethernet.playhive.com`), and the console now opens TLS to that
hostname and validates the certificate against it.

Evidence:

- BedrockConnect's maintainer, 2026-12-09 ([issue #730](https://github.com/Pugmatt/BedrockConnect/issues/730)):
  "there does indeed appear to be a change in 26.70 ... attempting a join via
  custom DNS through the featured server menu appears to be attempting HTTPS
  with a certificate which is resulting in a failed connection."
- A PS5 capture test: the console sent a TLS ClientHello, the server answered
  with a self-signed certificate, and the console returned a fatal TLS alert,
  "Unknown CA".
- A BedrockDNS user was told by that project's staff that 1.26.70 "introduced
  encrypted connections and certificate checks for featured servers, breaking
  the DNS redirect method" ([issue #746](https://github.com/Pugmatt/BedrockConnect/issues/746)).
- drewtoto, 2026-12-11, in the same issue: "1.26.70 made a change that *only*
  affects consoles where they are now requiring signaling servers to
  communicate over HTTPS."

## Why the DNS method cannot be repaired

The certificate a console demands is one for a hostname owned by somebody
else: The Hive's, Enchanted's, Lifeboat's. A private operator cannot obtain
it, and cannot make the console trust their own authority. Pointing DNS at a
local server therefore leads to a certificate the console rejects, whatever
the local server says afterwards.

This proxy's DNS mode (`--dns-listen`) has the same problem: it pins the
featured-server names to the proxy's LAN address, and the console then
expects a valid certificate for those names. The proxy's signaling listener
speaks plain HTTP, so on a 1.26.70 console the attempt fails before any
signaling happens.

## What works instead

- **Xbox-Live "Add Friend" method.** The console is signed in to Xbox Live
  and joins a server through a friend or a bot, so the server's address
  arrives from Xbox services rather than from a hijacked featured-server
  name. BedrockConnect's maintainer now recommends this (2026-12-10), and its
  public bots are back. MCXboxBroadcast is the open bot.
- **HTTPS signaling for the destination server.** drewtoto's working Switch
  setup (2026-12-11): Geyser behind nginx with a Let's Encrypt certificate on
  a DuckDNS domain, plus BedrockConnect in Add Friend mode. The console
  reaches a hostname the operator owns, so the certificate is one they can
  legitimately have.

## What this would take for us

1. A domain we own, with a certificate (ACME, e.g. Let's Encrypt), and TLS on
   the proxy's signaling listener (`--bind` currently serves plain HTTP).
2. A way for the console to be directed to that domain. DNS hijacking cannot
   do it for a console on 1.26.70; the Xbox friend/transfer path can, as in
   the setups above.

Neither is small, and the second is a different mechanism from the LAN spoof
this project is built around: it needs an Xbox-Live account and its services,
not a DNS answer.

## What still works unchanged

LAN discovery (the proxy's main mode) is unaffected: a console that sees the
world as a LAN game does not use HTTP signaling at all. The Switch is the
problem, because it does not do LAN discovery of this kind, which is why DNS
mode existed for it in the first place.
