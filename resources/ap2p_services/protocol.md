# Signaling protocol — the `/ws` wire contract

Protocol version: **1**

The relay behind `wss://<your-app-hostname>/ws` is a **blind room fan-out**:
it groups WebSocket connections into rooms, forwards opaque payloads
between peers, and understands nothing else. It never reads your payloads
— end-to-end encryption, identity, and application protocol are entirely
client-side, and this document is the complete relay-side contract.

> Building on **js-libp2p, Helia or OrbitDB**? Skip to
> [libp2p circuit relay](#libp2p-circuit-relay) — your app gets a
> dedicated circuit-relay-v2 peer on the same hostname, and the `/ws`
> contract below is not involved.

Every frame is a JSON text message with a `t` field. Binary frames are
not used. Frames over the node's frame cap close the connection (64 KiB
by default; SDP runs 2–8 KiB, encrypted application blobs should stay
far below the cap).

## Discovery

Every app hostname serves a machine-readable descriptor:

- `GET https://<your-app-hostname>/.well-known/ap2p` — JSON: protocol
  version, endpoint URLs (`ws`, `turn_credentials`, compat endpoints), your
  app's actual limits, and — when they are enabled — the `relay`,
  `mailbox`, and `pins` blocks. Feature-detect from this rather than
  probing: a `mailbox` or `pins` block is present only when the route
  is configured.
- `GET https://<your-app-hostname>/.well-known/ap2p/protocol.md` — this
  document.

Both are public (CORS `*`). Point an agent or a generic client at the
descriptor instead of hardcoding paths.

## Identifiers

| Thing | Shape | Note |
|---|---|---|
| `room` | 43 chars of `[A-Za-z0-9_-]` — base64url of 32 bytes | Derive it from a secret (e.g. HKDF of an invite key + app salt) — the room id is the only thing guarding who can join, and the relay stores it only in memory |
| `peer` | 32 lowercase hex chars — 16 bytes | Self-chosen per connection; rejoining with the same id replaces the old connection (zombie sockets after mobile sleep) |

## Client → relay

| Frame | Fields | Effect |
|---|---|---|
| `{"t":"join","room":R,"peer":P}` | room, peer | Enter the room. Response: a `peers` roster; everyone else gets `peer-joined` |
| `{"t":"signal","to":P,"payload":…}` | to, payload | Forward `payload` (opaque JSON) to peer P in your room. Arrives as a `signal` frame with `from` stamped **by the relay** — a peer cannot spoof its sender |
| `{"t":"leave"}` | — | Leave the room (closing the socket does the same) |
| `{"t":"ping"}` | — | Liveness; answered with `pong`. Send every ~20s — intermediaries drop quiet connections |

## Relay → client

| Frame | Fields | When |
|---|---|---|
| `{"t":"peers","peers":[P…]}` | peers | Reply to your `join` — who is already in the room |
| `{"t":"peer-joined","peer":P}` | peer | Someone joined your room |
| `{"t":"peer-left","peer":P}` | peer | Someone left or disconnected |
| `{"t":"signal","from":P,"payload":…}` | from, payload | A forwarded payload; `from` is relay-stamped |
| `{"t":"pong"}` | — | Reply to `ping` |
| `{"t":"error","code":C}` | code | See codes below; the connection stays open unless noted |

**Error codes**: `bad-message` (malformed frame, bad ids, a second `join`
on the same socket, or a `signal` with a missing `payload`; a `signal`
after `join` to a valid peer id no longer in the room is dropped
silently), `not-joined` (`signal` before `join`),
`too-many-rooms` (per-app room cap, default 500), `room-full` (per-room
peer cap, default 16), `rate-limited` (per-connection message budget,
6000/s with burst 12000 unless your app sets its own, plus a byte budget — default 1 MiB/s sustained
with a 4× burst, each frame counting at least 32 bytes — all within your app's budget
on its node). Only the first refused frame of a run answers `rate-limited`;
the next ones are dropped, and 100 refused in a row close the connection.
`app-rate-limited` (your app's budget on its node, or its share of the
node's, is spent: see below) only throttles: the frame is dropped, the
first of a run is answered, the connection stays open. A connection over
either budget is not read for a moment (until the budget refills, at most
a second).

## Origins and limits

Your app's **origins allowlist** (empty = any origin — an explicit
choice) gates both the WebSocket upgrade and `GET /turn-credentials`.
Entries are exact origins (`https://app.example.com`) or wildcard hosts
(`*.example.com`: its subdomains, not `example.com` itself, which is listed
on its own when it connects too). Per-app limits (`max_rooms`, `max_room_peers`,
`max_conns_per_ip`, `max_bytes_per_sec`, plus the message rate
`messages_per_sec` and its burst `message_burst`) are configured per app in
`ap2p.json` (or the per-service config file when running standalone). An app
that sets no message rate runs at 6000/s with a burst of 12000; a rate set
without a burst gets a burst of 2× the rate. Each node caps per-connection
signaling rates (100000/s and 100000 burst unless the operator sets a lower
node cap): the app's own value applies up to the node's cap, never above it,
and on a node with a configured rate an app that sets none runs at that node
rate. The frame cap (64 KiB) stays node-wide.

The per-connection limits apply within an **app-wide budget per node**:
all your app's connections on a node together may have 30000 frames a
second relayed (burst 60000); a frame published to several receivers (a
y-webrtc topic, tracker offers, the peer-joined and peer-left notices of
a room) counts one per receiver. And all apps on a node together share
the node's budget, 36000 frames a second, fairly: each app sending gets
an equal share and may use more only while the others leave theirs
unused. Beyond either every connection of the app gets `app-rate-limited`
until the budget refills. A node also caps an app at 10000 WebSocket
connections, a client address (an IPv6 /64) at 50 WebSocket upgrades a
second, and PeerJS messages waiting for an offline peer at 64 per peer
and 128 peers per app. A receiver that stops reading is disconnected once
4 MiB (64 frames at the frame cap) wait for it. The operator may set these
per node. The `/.well-known/ap2p` descriptor publishes your app's effective
values under its `limits` object (`limits.messages_per_sec`,
`limits.message_burst`, `limits.max_bytes_per_sec`, `limits.max_frame_bytes`,
`limits.app_messages_per_sec` and `limits.node_messages_per_sec`, alongside
`limits.max_rooms`, `limits.max_room_peers` and `limits.max_conns_per_ip`) —
read them from there rather than hardcoding them.

## TURN credentials

`GET https://<your-app-hostname>/turn-credentials` (same origin rules)
returns:

```json
{
  "username": "<unix-expiry>:<app-id>:<nonce>",
  "credential": "<base64 HMAC>",
  "ttl": 3600,
  "urls": ["stun:turn.example.com:3478",
           "turn:turn.example.com:3478?transport=udp",
           "turn:turn.example.com:3478?transport=tcp"]
}
```

Feed `urls` + `username` + `credential` straight into `RTCPeerConnection`'s
`iceServers`. Credentials expire after `ttl` seconds — re-fetch a few
minutes before expiry, and degrade gracefully to an empty `iceServers`
list if the fetch fails (direct connections still work; only relayed
fallback is lost). For non-browser peers, mint credentials server-side with
the shared node `secret` using the same HMAC-SHA1 scheme:
`username = "<unix-expiry>:<app-id>:<nonce>"`,
`credential = base64(HMAC-SHA1(secret, username))`.

## Framework compatibility

Apps built on existing P2P frameworks don't need the `/ws` protocol —
the same hostname speaks their native signaling dialects (all gated by
the same origin allowlist and limits, all namespaced per app):

| Endpoint | Speaks | Point here |
|---|---|---|
| `wss://<host>/y-webrtc` | the y-webrtc signaling protocol | Yjs: `new WebrtcProvider(room, doc, { signaling: ["wss://<host>/y-webrtc"] })` |
| `wss://<host>/tracker` | the WebTorrent WebSocket tracker protocol | Trystero: `joinRoom({ appId, trackerUrls: ["wss://<host>/tracker"] }, room)`; also P2PT and WebTorrent clients |
| `wss://<host>/peerjs` | the PeerJS PeerServer protocol (key `peerjs`, path `/`; id allocation at `GET /peerjs/id`) | PeerJS: `new Peer({ host: "<host>", port: 443, secure: true })` |

Limit mapping: `/ws` rooms, y-webrtc topics, tracker swarms, and
concurrent PeerJS clients all draw from one shared per-app `max_rooms`
pool — spreading across protocols does not multiply the cap. y-webrtc
subscribers and tracker swarm peers count against `max_room_peers`
per topic/swarm. TURN is not automatic in any of these frameworks — fetch
`/turn-credentials` yourself and pass it in (`peerOpts.config` for y-webrtc,
`rtcConfig` for Trystero, `config.iceServers` for PeerJS).

## libp2p circuit relay

Apps built on **js-libp2p, Helia or OrbitDB** skip the signaling
endpoints entirely: each app (when its relay is enabled in `ap2p.json` —
the default) gets a dedicated **circuit-relay-v2** peer on its own hostname,
with a stable peer id. Browser peers connect to it over WSS, take a relay
reservation, discover each other through GossipSub, and upgrade to
direct WebRTC — the relay is both the signaling channel and the
bandwidth-limited fallback path.

The relay's peer id and multiaddr are in the `relay` block of
`GET https://<host>/.well-known/ap2p`. The multiaddr shape is:

```
/dns4/<your-app-hostname>/tcp/443/tls/ws/p2p/<relay-peer-id>
```

A browser peer that wants to be reachable listens on the relay
(multiaddr + `/p2p-circuit`) and announces WebRTC:

```js
import { createLibp2p } from 'libp2p'
import { webSockets } from '@libp2p/websockets'
import { webRTC } from '@libp2p/webrtc'
import { circuitRelayTransport } from '@libp2p/circuit-relay-v2'
import { noise } from '@chainsafe/libp2p-noise'
import { yamux } from '@libp2p/yamux'
import { gossipsub } from '@libp2p/gossipsub'
import { pubsubPeerDiscovery } from '@libp2p/pubsub-peer-discovery'
import { identify } from '@libp2p/identify'
import { multiaddr } from '@multiformats/multiaddr'

const RELAY = '/dns4/<host>/tcp/443/tls/ws/p2p/<relay-peer-id>'

const node = await createLibp2p({
  addresses: { listen: [`${RELAY}/p2p-circuit`, '/webrtc'] },
  transports: [webSockets(), webRTC(), circuitRelayTransport()],
  connectionEncrypters: [noise()],
  streamMuxers: [yamux()],
  peerDiscovery: [pubsubPeerDiscovery()],
  services: { identify: identify(), pubsub: gossipsub() },
})
await node.dial(multiaddr(RELAY))
```

Peers of the same app find each other because the relay subscribes to
the default pubsub-peer-discovery topic (`_peer-discovery._p2p._pubsub`)
and each app's relay is an isolated libp2p host — discovery never leaks
across apps. OrbitDB/Helia work unchanged on top of such a node (the
relay carries pubsub for database sync while peers are connecting, and
WebRTC takes over for the data).

Relay limits (see `ap2p.json`): `max_reservations` concurrent reservations
(default 128), `max_circuits` concurrent relayed connections (default 64),
each circuit capped at `circuit_data_mb` (default 512) / `circuit_duration_sec`
(default 3600 — a peer just re-dials through a fresh circuit; these are
generous relay-as-transport defaults, not the stock libp2p hole-punching
ones), and `max_bytes_per_sec` per connection (default 256 KiB/s). The
relay's WS endpoint sits at the vhost **root** (`wss://<host>/`) — the
signaling endpoints keep their paths.

### libp2p relay FAQ

**Is my app isolated from other apps on the node?** Yes, structurally:
your relay is a dedicated libp2p host exclusive to your app, with its
own peer id. The `_peer-discovery._p2p._pubsub` topic on it only ever
carries *your* app's peers — your PeerIDs are never gossiped to other
apps, and no topic namespacing on your side is needed for isolation.

**Does the relay forward arbitrary gossipsub topics?** No — it
participates only in the discovery topic above. Use the default topic
for bootstrap discovery (it is already app-private); any other topic —
room topics, database sync, whatever your app defines — propagates
directly between your peers once they are connected to each other,
over the relayed circuit or the upgraded WebRTC connection, where
gossipsub actually carries it. A custom *discovery* topic will not
propagate through the relay.

**Do the signaling limits apply to the relay?** No — the two sides are
limited independently. `max_rooms`, `max_room_peers`, the frame cap and
the message rate are signaling-only. The relay side has:
`max_bytes_per_sec` per connection (default 256 KiB/s),
`max_conns_per_ip` per client IP (default 20; over-limit upgrades get
HTTP 429), the reservation/circuit caps above, and the same per-app
**origin allowlist** as `/ws` (disallowed Origin gets 403). There are no
message-rate or frame-size caps on the relay — libp2p streams are opaque
bytes, only throughput is limited. Relay usage does not count against
`max_rooms`/`max_room_peers`.

**Can I fetch the descriptor from a browser?** Yes —
`GET /.well-known/ap2p` sends `Access-Control-Allow-Origin: *` and is
rate-limited per IP, so fetch it once at boot (from your own hostname):
it always reflects the current `relay.peer_id`, `relay.multiaddrs` and
your app's actual limits, so a relay identity rotation never requires a
client release. The descriptor is **host-aware**: fetched from a custom
domain it returns multiaddrs for *that* hostname, so a branded domain
advertises branded multiaddrs.

## Offline mailbox

Both peers have to be online at once for anything above this line to work.
The mailbox is the catch-up path: a peer deposits an encrypted payload for
a room, and a peer that shows up later replays it. Nothing here replaces
live delivery — it is a short-TTL cache, not a source of truth.

For an OrbitDB or Helia app this is the useful shape: deposit your
encrypted log entries and the head CIDs, keyed by the database address, and
a peer whose only other replica is offline can still catch up. Payloads are
opaque to the node, which has no keys and stores exactly the bytes you
send.

Enable it per app in `ap2p.json` (`"mailbox": {"enabled": true}`), and the
descriptor's `mailbox` block appears.

### Getting a token

Every mailbox call carries `Authorization: Bearer <token>`. Two ways to get
one, and which you use depends on what kind of peer you are:

- **Browser peers** — `GET https://<host>/mailbox-credentials?room=<room>&ttl=<sec>`
  from a page your origin allowlist admits. This is the open mint, on by
  default; it is what lets an app with no backend work at all.
- **Everything else** — mint tokens server-side using the node's shared
  `secret` with the HMAC-SHA1 format:
  `message = "<unix-expiry>:<app-id>:<nonce>:<base64url room>"`
  (empty room segment for an app-scoped token),
  `token = message + "." + base64(HMAC-SHA1(secret, message))`.
  Node, Go, and backend peers send no `Origin` header, and the origin
  allowlist is a browser control, so this is their only path. It is also
  the path to use when `open_mint` is set to `false` to keep minting inside
  your own invite flow.

Omit `room` for a token good in every room of the app; pass one to scope
the token to it. Tokens expire after `ttl` seconds, 1h by default and
capped at 24h on both paths — they verify offline, so there is no
revocation short of rotating the node secret.

The open mint is rate limited (429 when exceeded): per client IP and per
app, both sliding one-minute windows. The budgets are per-app settings
(`mint_ip_per_min`, default 10; `mint_app_per_min`, default 600) and the
effective values are published as `mint_ip_per_min` / `mint_app_per_min`
in the descriptor's `mailbox` block — read them from there rather than
hardcoding. Mint one token and reuse it for its whole `ttl` instead of
minting per request or per room: an app-scoped token (no `room`) covers
every room in one mint.

### Deposit and replay

```
POST /mailbox/v1/rooms/<room>/messages        body = your opaque bytes
  → 201 {"seq","id","expires_at","deduped":false}
  → 200 same shape with "deduped":true — this exact payload is already
        stored for this room; nothing new was written
  400 empty body · 401 bad or expired token · 402 app suspended
  403 token out of scope or origin refused · 413 over max_message_kb
  429 rate limited · 507 the node is out of disk

GET /mailbox/v1/rooms/<room>/messages?after=<seq>&limit=100    replay forward
GET /mailbox/v1/rooms/<room>/messages?before=<seq>&limit=100   scroll back
  → {"messages":[{"seq","id","ts","payload"}],
     "has_more", "oldest_seq", "latest_seq"}
  400 bad cursor or limit · 401/402/403 as above · 429 rate limited
```

`<room>` is percent-encoded in the path. Room ids are yours and may contain
slashes — `/orbitdb/zdpu...` is fine — so encode the whole id as one path
segment.

`payload` comes back base64. `seq` is a **string** (an unpadded
unsigned 64-bit decimal integer), deliberately: it packs a millisecond
clock into its high bits and is far past what a JavaScript `Number`
(`2^53 - 1`) preserves cleanly. Compare seqs as `BigInt`
(`BigInt(a) < BigInt(b)`) or 64-bit integers — never parse them into
JS `Number`s, and do not compare them with plain lexicographic string
order.

Deduplication is per room, computed from the first 16 bytes of the
payload's SHA-256 inside the retention window. Deposit the same block
from five peers and you store it once — which is exactly what you want
for content-addressed data, and needs nothing from your client.

### Knowing when history was dropped

Storage is bounded two ways: messages expire after `ttl_hours`, and each app
has a `max_mb` ring buffer that drops the oldest messages first. Both are
per-app settings you control.

Compare your saved cursor against `oldest_seq` on every replay (using
`BigInt`). When a room holds no live messages, `oldest_seq` and
`latest_seq` are `"0"`: if your saved cursor is non-zero and either
`oldest_seq === "0"` or `BigInt(cursor) < BigInt(oldest_seq)`, messages
expired or were evicted between your visits and you have a gap — show
"history truncated" rather than pretending the room was quiet.
`has_more` tells you to keep paging.

### What the node sees

The node sees room ids, timing, payload sizes and the deposit order. It
cannot read what it stores. Encrypt before you deposit — the same
honest-but-curious assumption the rest of this document asks for.

## Encrypted pin store

For large encrypted blobs and snapshots that exceed the mailbox's message
cap, an app can enable an app-scoped CIDv1/CARv1 pin store. It is
**off by default** and attaches directly to the P2P app.

Clients encrypt data client-side before chunking into raw SHA-256 CIDv1
blocks (`0x01 0x55 0x12 0x20 <32-byte digest>`, multibase `b` base32lower)
and **push** verified CARv1 bundles or single blocks directly over HTTPS.
Every block is hashed and verified before storage. CIDs are never announced
to any public DHT (`announce: false`), and there is no unauthenticated
public gateway.

### Getting a pin token

Every `/pins/v1/*` request requires `Authorization: Bearer <token>` on
both uploads and downloads.

- **Browser peers** — `GET` or `POST https://<host>/pin-credentials?ttl=<sec>`
  from an allowed origin (when `open_mint` is true). Open-minted tokens
  carry the `rw` scope: they authorize upload, download, and status
  checks, not `DELETE` and not overwriting an existing pin with a
  different block set.
- **Operator-minted tokens** — legacy 4-part tokens or 5-part `rwd`-scoped
  tokens authorize upload, download, status checks, repair/overwrite, and
  `DELETE`. Derive the pin HMAC secret as lowercase hex
  `HMAC-SHA256(secret, "ap2p-pin-secret/v1")` (or use `pin_secret` directly
  when running standalone). Format the token as
  `pin:<unix-expiry>:<app-id>:<nonce-hex>[:<scope>].<sig>`, where
  `<scope>` is `rw` or `rwd` (4-part tokens without `:<scope>` default to
  `rwd`) and `<sig>` is standard Base64 of
  `HMAC-SHA256(pin_secret, "ap2p-pin-token/v1|" + message)` over the UTF-8
  text before `.`.

Tokens expire after `ttl` seconds (1h default, 24h max). Responses include
`token`, `ttl`, `expires_at`, `endpoint` (`https://<host>/pins/v1`), and
`announce: false`, served with `Cache-Control: private, no-store` and
`X-Content-Type-Options: nosniff`.

### Endpoints

```
POST /pins/v1/car                body = canonical CARv1 (raw SHA-256 CIDv1 blocks)
  → 201 {"cid","bytes","blocks","deduped":false,"expires_at"}
  → 200 same shape with "deduped":true
GET  /pins/v1/car/<cid>          → 200 application/vnd.ipld.car
  (413 car_too_large when the stored pin exceeds max_car_mb)

PUT  /pins/v1/blocks/<cid>       body = raw block bytes (<= 1 MiB + 4 KiB)
  → 201 {"cid","bytes","deduped":false} (or 200 when deduped)
GET  /pins/v1/blocks/<cid>       → 200 application/octet-stream
HEAD /pins/v1/blocks/<cid>       → 200 or 404

POST /pins/v1/pins/<cid>         body = canonical AP2B BlobManifest JSON (<= 1 MiB + 4 KiB)
  → 201 {"cid","bytes","blocks","deduped":false,"expires_at"}
  → 200 same shape with "deduped":true
  → 400 {"error":"missing_blocks","missing":[...]} when any chunk CID is missing
GET    /pins/v1/pins/<cid>       → 200 {"cid","bytes","blocks","expires_at"}
DELETE /pins/v1/pins/<cid>       → 200 {"cid","deleted":true}
```

Fast peers use single-shot `POST /pins/v1/car` and `GET /pins/v1/car/<cid>`
for bundles within `max_car_mb` (up to `64 MiB`, `64 KiB/s` upload floor,
`30s` idle timeout). Slow or interrupted links and encrypted blobs from `64 MiB`
up to `256 MiB` upload individual blocks via `PUT /pins/v1/blocks/<cid>`
(resuming via `HEAD`, `1 KiB/s` progress floor, `30s` idle timeout, separate
block request-count limits) and finalize atomically with
`POST /pins/v1/pins/<cid>`. Committing a manifest verifies every chunk exists
and is unexpired, collapses temporary single-block self-pins for those chunks
so quota is not double-counted, and leaves the pin readable via either
`GET /pins/v1/car/<cid>` (when total CAR size fits `max_car_mb`) or
block-by-block `GET /pins/v1/blocks/<cid>`.

Error codes match the mailbox surface: `400` bad CID/CAR/manifest/digest
mismatch/missing blocks, `401` missing/invalid/expired token, `402` app
suspended (data preserved), `403` origin or token out of scope
(`token_out_of_scope`), `404` unknown app/CID, `408` upload timeout
(`body_timeout`), `409` pin already exists with different blocks (`pin_exists`
for `rw` tokens), `413` body exceeds `max_car_mb`, block cap, or `max_mb`,
`429` rate limited, and `507` node storage full.

## What the relay can and cannot see

The relay sees room ids (which carry no content), peer ids, timing, and
payload *sizes*. It cannot read the payloads it forwards, and rooms are
namespaced per app — two apps using the same room id never meet. Anything
stronger — encrypting payloads end-to-end, authenticating peers, binding
messages to rooms — is your client's job on top of this contract; treat
the relay as an honest-but-curious message board and design accordingly.
