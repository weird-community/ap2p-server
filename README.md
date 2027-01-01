> **Warranty Disclaimer:** This software is provided **"AS IS"**, without warranty
> of any kind, express or implied, including but not limited to merchantability,
> fitness for a particular purpose, and non-infringement. It has **not** undergone
> an independent security audit, may contain bugs, and is published with no support
> guarantee or SLA. See [LICENSE](LICENSE) (Apache License 2.0).

# ap2p-server

Standalone, self-hosted, white-label AP2P community node combining:

- Blind WebSocket room signaling (`/ws`) and compatibility dialects (`/y-webrtc`, `/tracker`, `/peerjs`)
- Discovery descriptor (`/.well-known/ap2p`) and wire contract (`/.well-known/ap2p/protocol.md`)
- TURN credential minting (`/turn-credentials`, `coturn` REST HMAC-SHA1)
- Offline encrypted mailbox (`/mailbox/v1/rooms/<room>/messages`, SQLite WAL)
- App-scoped encrypted CARv1/CIDv1 pin store (`/pins/v1/*`, SQLite WAL, `announce: false`)
- Per-app lazy `libp2p` circuit-relay-v2 host spliced at the vhost root (`/`)

All ClojureScript library dependencies are vendored locally under `vendor/` and
`test-vendor/` with zero external git dependencies.

## Quick Start (Docker Compose)

1. Copy the example environment file, generate a random secret, and derive the
   isolated `coturn` secret file (`0600`):

```sh
cd deploy
cp .env.example .env
# Edit .env: set AP2P_HOST, AP2P_TURN_REALM, AP2P_TURN_URLS, and AP2P_SECRET
# (generated via: openssl rand -hex 32)
umask 077
printf 'static-auth-secret=%s\n' \
  "$(docker compose run --rm --no-deps --env-file .env ap2p-server -print-turn-secret)" \
  > turn-secret.conf
```

2. Start `ap2p-server`, `caddy` (automatic TLS), and `coturn`:

```sh
docker compose up -d --build
```

3. Verify health:

```sh
curl -fsS "https://$AP2P_HOST/healthz"
curl -fsS "https://$AP2P_HOST/.well-known/ap2p"
```

## Quick Start (Local Node.js)

Requirements: Node.js 22+, Java 17+, Clojure CLI.

```sh
npm ci
npx shadow-cljs release server
AP2P_HOST=127.0.0.1 AP2P_SECRET=$(openssl rand -hex 32) \
  node target/ap2p-server.js -listen 127.0.0.1:9020 -data /tmp/ap2p-data
```

Standalone split binaries (`target/signal.js`, `target/relay.js`, `target/mailbox.js`, `target/pin.js`)
can also be built via:

```sh
npm run build
```

## Single-Port Routing

| Path | Protocol | Handler |
|---|---|---|
| `/healthz` | HTTP `GET` | Unified JSON health status (`signal`, `relay`, `mailbox`, `pins`) |
| `/.well-known/ap2p` | HTTP `GET` | App discovery descriptor (CORS `*`) |
| `/.well-known/ap2p/protocol.md` | HTTP `GET` | Transport v1 wire contract |
| `/turn-credentials` | HTTP `GET` | HMAC-SHA1 TURN REST credentials (origin-gated) |
| `/mailbox-credentials` | HTTP `GET` | Mailbox bearer token mint (origin-gated) |
| `/pin-credentials` | HTTP `GET` | Pin store `rw` bearer token mint (origin-gated) |
| `/peerjs/id` | HTTP `GET` | PeerJS client ID allocator |
| `/mailbox/v1/rooms/<room>/messages` | HTTP `POST`/`GET` | Encrypted mailbox deposit / replay |
| `/pins/v1/car` | HTTP `POST` | Verified CARv1 upload (default `32 MiB`, max `64 MiB` via `max_car_mb`, `64 KiB/s` floor) |
| `/pins/v1/car/<cid>` | HTTP `GET` | Verified CARv1 download |
| `/pins/v1/blocks/<cid>` | HTTP `PUT`/`GET`/`HEAD` | Verified raw block upload / fetch / resume check (`1 KiB/s` floor) |
| `/pins/v1/pins/<cid>` | HTTP `GET`/`POST`/`DELETE` | Pin inspect / atomic manifest commit (`<= 256 MiB`) / delete (`rwd`) |
| `/ws`, `/y-webrtc`, `/tracker`, `/peerjs` | WebSocket | Signaling & compat fan-out |
| `/` | WebSocket | App's lazy `libp2p` circuit-relay-v2 host |

## Configuration (`ap2p.json`)

See [`deploy/ap2p.example.json`](deploy/ap2p.example.json). The file is hot-reloaded
automatically within 5 seconds on mtime/size change and immediately on `SIGHUP`.
When `apps` is omitted/empty and `AP2P_HOST` is set, a `default` app is synthesized
with signaling, relay, and mailbox enabled (and pins when `AP2P_PINS_ENABLED=true`).

Environment overrides:

| Variable | Overrides |
|---|---|
| `AP2P_SECRET` | Top-level `secret` |
| `AP2P_TURN_REALM` | `turn.realm` |
| `AP2P_TURN_URLS` | `turn.urls` (comma-separated) |
| `AP2P_HOST` | Synthesized `default` app hostname |
| `AP2P_ORIGINS` | Synthesized `default` app origin allowlist (comma-separated; empty admits every origin, so set explicit origins before enabling `AP2P_OPEN_MINT` or `AP2P_PIN_OPEN_MINT`) |
| `AP2P_OPEN_MINT` | Open anonymous mailbox minting for synthesized `default` app (default: `false`) |
| `AP2P_PINS_ENABLED` | Enable encrypted CAR/CID pin store for synthesized `default` app (default: `false`) |
| `AP2P_PIN_OPEN_MINT` | Open anonymous `rw` pin token minting for synthesized `default` app (default: `false`) |
| `AP2P_TRUSTED_PROXIES` | Comma-separated proxy IPs/ranges permitted to set `X-Real-IP` (`private`, `*`, or exact IP) |
| `AP2P_LISTEN` / `PORT` | Default `-listen` address (`127.0.0.1:9020`) |
| `AP2P_CONFIG` | Default `-config` path (`/etc/ap2p/ap2p.json`) |
| `AP2P_DATA` | Default `-data` path (`/var/lib/ap2p/data`) |

The master `secret` (minimum 32 bytes, placeholder values rejected) derives
domain-separated subkeys via HMAC-SHA256:
- TURN REST secret: `HMAC-SHA256(secret, "ap2p-turn-secret/v1")`
- Mailbox token secret: `HMAC-SHA256(secret, "ap2p-mailbox-secret/v1")`
- Pin store token secret: `HMAC-SHA256(secret, "ap2p-pin-secret/v1")`
- App relay Ed25519 seed (when omitted): `HMAC-SHA256(secret, "ap2p-relay-seed/v1|" + app-id)`

## Security & Privacy Hardening

- **Zero client-IP logging:** `ap2p-server` never writes client IP addresses to logs;
  the bundled `Caddyfile` discards both default/error and access logs
  (`log default { output discard }`); `coturn` enables `no-stdout-log`, `simple-log`,
  and `log-file=/dev/null`; Compose disables container logs (`logging: driver: "none"`).
  Client IPs are used strictly in-memory for sliding-window rate limiting and connection caps,
  and `X-Real-IP` is honoured only from loopback or explicitly configured `trusted_proxies`.
- **SQLite deletion hygiene:** Each app mailbox database (`mailbox.sqlite`) and pin store
  database (`pins.sqlite`) sets `PRAGMA auto_vacuum = INCREMENTAL` before switching to WAL
  and enables `PRAGMA secure_delete = ON`. Opening and closing run
  `PRAGMA wal_checkpoint(TRUNCATE)`; sweeps run `PRAGMA incremental_vacuum` (for
  `pins.sqlite`, when rows are evicted) and `PRAGMA wal_checkpoint(TRUNCATE)`. Removed apps
  delete rows and checkpoint before unlinking their `.ap2p-mailbox`- or `.ap2p-pins`-marked
  directory. Note that filesystem-level truncation does not guarantee physical flash block
  overwriting on SSDs/COW filesystems; payloads are encrypted client-side before deposit.
- **Public health endpoint:** Public requests to `/healthz` return only `{"ok":true}`.
  Detailed counters are returned strictly to direct loopback requests without `X-Real-IP`.
- **Container hardening:** Non-root UID/GID `10001` for `ap2p-server`, read-only root
  filesystems, `cap_drop: [ALL]` (plus `NET_BIND_SERVICE` only for `caddy`), and
  `no-new-privileges:true`.
- **TURN SSRF protection:** `deploy/turnserver.conf` disables TCP relay (`no-tcp-relay`),
  enforces per-user/total quotas and bitrate caps, blocks multicast peers, and denies
  loopback, RFC1918 private, link-local, CGNAT, multicast, reserved, and IPv6 transition ranges.

## Verification

```sh
./run-tests.sh
```

`run-tests.sh` runs the publicity gate (`test/publicity_gate.sh`) first, then compiles
and runs the full `cljs.test` suite against loopback sockets and local SQLite files.
