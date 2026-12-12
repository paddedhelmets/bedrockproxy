# Getting Switches back to the servers (December 2026)

The DNS method for Switch consoles stops working on Bedrock 1.26.70 (see
`switch-dns-mode-2026-12.md`). Nearly all the kids play on Switches, so this
document works out what a replacement needs, what this repository provides,
and what the server side has to run and maintain. It is a plan, not a record
of something tested: the parts marked **to verify** need a console.

## The shape of the problem

A Switch can't see LAN games the way Xbox and PlayStation can, so it has
always needed something to tell it where the server is. Until 1.26.70 that was
DNS: point the console's resolver at the proxy, and the console's request for a
featured server is answered with the proxy's address. Now the console checks
the TLS certificate of the featured-server name it asked for, and nobody but
Mojang's partner can have that certificate. The redirect cannot be repaired.

What remains is the path through **Xbox Live**, which the console already
trusts: the console joins a session belonging to an Xbox account it is
friends with, and that session says where to connect. BedrockConnect moved to
this ("Add Friend" method) on 2026-12-10, and its maintainer recommends it.

## The pieces

1. **A session bot** per place that plays: MCXboxBroadcast (or BCMain, the
   hosted equivalent) runs an Xbox account, keeps a session in the Xbox
   session directory, and accepts friend requests. The console sees a friend
   playing Minecraft, joins it, and is sent to the address the bot advertises.
   It is the only part that has to be "always on".
2. **The proxy** (`bedrockproxy`), which the console actually connects to,
   and which relays to the family server. Its signaling endpoint is
   `--bind`, now HTTPS-capable with `--tls-cert`/`--tls-key`.
3. **The LAN tunnel** to the family server (`--lan-upstream`), unchanged: the
   server stays at Dad/Grandpa's place on the Tailnet, and the proxy reaches
   it.
4. **Xbox accounts** as perma-bots. Both households have spares.

## Two ways to place the bot

### Option A: a bot in each household, on the Pi (recommended)

The bot runs beside the proxy on the household's Pi and advertises the Pi's
LAN address, for example `192.168.0.20:19132`. The console joins its friend
and connects to the Pi over the local network, and the Pi relays to the server
over the Tailnet.

- No port forwarding, no public exposure, and no certificate: the console
  never resolves or checks a featured-server name, and the join path over
  HTTP is what BedrockConnect's own menu server uses today.
- One spare Xbox account per household, since an account can only be in one
  session at a time.
- Maintenance: the bot runs as a service beside the proxy, updated like it.

**To verify:** whether the console accepts a bot session whose advertised
address is a private LAN address. The bot sets the address, so the test is
cheap.

### Option B: one central bot with a public endpoint

One bot, hosted on a machine with a public address (the VPS), advertising that address. Consoles reach it from anywhere.

- The VPS is not on the Tailnet, so it needs a path to the server: either the
  VPS joins the Tailnet, or a Pi there opens a reverse tunnel to it.
- The public endpoint is the natural place for HTTPS: a domain we own with a
  real certificate, served by `--tls-cert`/`--tls-key`. The VPS is already
  public, so an ACME challenge (HTTP-01 or DNS-01) is easy.
- More moving parts to keep alive, and the media relay's UDP range must be
  reachable from every household.

## What each side delivers

**This repository (agent-minecraft):**

- HTTPS signaling on the NetherNet relay: `--tls-cert`, `--tls-key` (done).
- Plain HTTP kept as the default, since the join path does not appear to
  require TLS.
- Documentation of the bot pairing, in this file, and a test procedure.
- Later, if it helps: a small "session bot" guide, or a wrapper that runs the
  bot and the proxy as one service.

**The server side (Dad, with Claude):**

- One spare Xbox account per household (or one for Option B), signed in once
  and kept signed in by the bot; its credentials stored like any secret.
- The bot installed, running and updated on each Pi (Option A) or on the VPS
  (Option B).
- The Tailnet kept up, and the server's media ports published
  (`server-udp-ports=<ip>:49152-49200:49152-49200`) as before.
- For Option B only: a domain, a certificate, and a route from the VPS to the
  server.

## Test order

1. One Switch, one bot, one Pi, Option A. Set the console's DNS back to
   automatic first, so the old redirect is out of the way.
2. If the console refuses the private address from the bot's session, try the
   Pi's Tailnet address, then Option B.
3. With a join working, check that a second Switch and a PC can join at the
   same time, which the tunnel already supports.

## Open questions

- Does the Xbox session join path require HTTPS, or only the server-list
  transfer? Evidence so far (BedrockConnect's menu server over HTTP) says the
  join path does not.
- Which bot to standardise on: MCXboxBroadcast is open and runs anywhere;
  BCMain is hosted and managed for you but belongs to someone else.
- Whether the console accepts a bot that advertises a private address.
