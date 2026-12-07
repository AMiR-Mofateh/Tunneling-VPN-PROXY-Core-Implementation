# Changelog

All notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [2.0.0] "Aurora" — 2026-12-07

A rebuild of the data plane, a new control panel and the course bonus
features, with v1 kept intact under the `v1.0.0` tag and the `v1` branch.

### Added

- **Authenticated encryption** (`cipher.py`, `protocol.py`): ephemeral
  Diffie-Hellman (RFC 3526 group 14) authenticated with a pre-shared key,
  HKDF-SHA256 key schedule, SHAKE-256 stream cipher with a BLAKE2b-128 MAC
  (encrypt-then-MAC) and per-direction sequence numbers. Tampered, replayed or
  reordered records are rejected; both ends show the same session fingerprint.
  Standard library only. Wire format in [docs/PROTOCOL.md](docs/PROTOCOL.md).
- **Multiplexing** (`mux.py`): every SOCKS5 connection of a proxy client is a
  stream inside one authenticated tunnel, with stream ids, half-close, resets
  and credit-based flow control.
- **Heartbeat / keep-alive**: PING/PONG frames, a live RTT per session,
  dead-peer detection on both sides, suspend/resume detection.
- **Fragmentation and reassembly** in user space (`VPN_FRAGMENT_SIZE`).
- **Load balancer** (`load_balancer.py`, `client.py --lb`): polls
  `/api/health` of every server and hands out the least-loaded healthy one.
- **Client**: `--server`, `--port`, `--lb`, `--psk`, `--cipher`, `--no-mux`,
  `--no-reconnect`, `--socks-port`; automatic reconnection with exponential
  backoff; live status line; colour output.
- **Server**: brute-force lockout for tunnel and panel logins, live
  throughput metrics, an audit/event log, persisted close reasons (kicked,
  quota, timeout, blocked, client exit), graceful shutdown, start-up warnings
  while the default PSK or admin password are in use.
- **Firewall**: CIDR blocks, port ranges, domain rules (subdomains included),
  per-user overrides, a hot-path cache and `explain()` for the packet tracer.
- **Database**: schema migrations (`PRAGMA user_version`), events table,
  batched usage writes, stale-session cleanup.
- **Control panel "Aurora"**: new design system with self-hosted fonts and
  icons; live Overview (tunnel-core visualisation, KPI sparklines, live
  throughput chart, network constellation, security posture, top
  destinations, protocol mix, flows per hour, activity feed); live session
  cards with kick; traffic log with filters, live tail and CSV export; user
  cards and drawer (block, quota packs, live speed-cap slider, password,
  delete); firewall evaluation chain with an animated packet tracer; Activity
  page; redesigned portal; command palette (`Ctrl+K`), `g`-shortcuts, toasts
  and four accent themes.
- **JSON API**: `/api/health`, `/api/live`, `/api/overview`, `/api/traffic`,
  `/api/events`, `/api/sessions/<id>/kick`, `/api/firewall/trace`, `/api/me`.
- **Configuration**: every setting can be overridden with a `VPN_*`
  environment variable.
- **Tooling**: GitHub Actions CI (unit tests on Linux and Windows, Python 3.9
  to 3.14, plus a real-TUN end-to-end test in a network namespace),
  `tools/benchmark.py`, `tools/seed_demo.py`, `tools/screenshots.py`,
  `tools/terminal_shot.py`.
- Tests: from 161 to 303.

### Changed

- The default cipher suite is `aead`; the v1 Caesar suite remains only as a
  legacy option (`VPN_CIPHER_SUITE=caesar`).
- Proxy mode multiplexes by default (`--no-mux` restores v1 behaviour).
- Usage accounting is batched in memory and flushed once a second, the flow
  log is written asynchronously and tunnel sockets disable Nagle — bulk proxy
  throughput went from 0.5 MB/s to 110.9 MB/s in the local benchmark.
- `static/style.css` was replaced by `static/css/aurora.css` and new templates.
- The server terminal shows a banner and colour-coded log lines; the
  dashboard's once-a-second polling no longer floods it with access-log lines
  (`VPN_WEB_ACCESS_LOG`).

### Fixed

- Server and client crashed on Windows/macOS even in proxy mode (`fcntl` was
  imported before the platform guard).
- Full-tunnel routing no longer risks routing the tunnel's own connection
  into `tun0` (the `/32` route to the server is pinned first).
- Rate limiter: switching a live session to unlimited crashed (HTTP 500), an
  unlimited session ignored a new limit, and chunks larger than the bucket
  stalled forever.
- Sessions left `active` by a crash are closed on start-up.
- Blocking a user disconnects their live sessions immediately.
- Two panel logins in the same second no longer get identical tokens.
- On a Windows server, kicks and heartbeat timeouts now end sessions whose
  client ignores the notice.

### Security

- Credentials only travel inside the authenticated, encrypted channel, after
  both sides proved knowledge of the PSK.
- Panel: CSRF tokens, Content-Security-Policy and other security headers, a
  random JWT secret persisted next to the database, token ids (`jti`), login
  lockout, audit events, constant-time handling of unknown usernames.

### Upgrade notes

1. Back up `vpn_service.db`; it is migrated automatically on the first start.
2. Choose a pre-shared key and set the same `VPN_TUNNEL_PSK` on the server
   and on every client (or pass `--psk`).
3. v1 clients are refused by default because they cannot encrypt properly.
   Update them, or start the server with `VPN_ALLOW_LEGACY_CLIENTS=1` during
   the transition.
4. Change the default admin password (`ChangeMeAdmin123`) after the first login.

## [1.0.0] — original course submission

Userspace VPN with TUN (full tunnel) and SOCKS5 proxy modes over a custom,
length-prefixed and Caesar-encrypted TCP framing; server-side NAT and IP
forwarding; SQLite-backed AAA with PBKDF2 passwords, quotas, token-bucket
rate limits, a firewall and passive DNS sniffing; a Flask panel for admins and
users; 161 tests. Preserved as the `v1.0.0` tag and the `v1` branch.

[2.0.0]: https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/v1.0.0
