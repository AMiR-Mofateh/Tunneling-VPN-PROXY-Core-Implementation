<div align="center">

<img src="images/v2/banner.png" alt="Aurora VPN: a from-scratch userspace VPN and SOCKS5 proxy, v2.0" width="100%">

[![CI](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation?style=flat-square&color=7c5cff&label=release)](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/releases)
[![Python](https://img.shields.io/badge/python-3.9%20%E2%86%92%203.14-3776AB?style=flat-square&logo=python&logoColor=white)](#-quick-start)
[![Tests](https://img.shields.io/badge/tests-303%20passing-34f5a2?style=flat-square&logo=pytest&logoColor=white)](#-testing--ci)
[![Tunnel](https://img.shields.io/badge/tunnel-TUN%20%C2%B7%20SOCKS5-22e4ff?style=flat-square&logo=wireshark&logoColor=white)](#-how-it-works)
[![Crypto](https://img.shields.io/badge/crypto-stdlib%20only-ff3dc8?style=flat-square&logo=letsencrypt&logoColor=white)](docs/PROTOCOL.md)
[![License](https://img.shields.io/badge/license-MIT-a9b3d1?style=flat-square)](LICENSE)

**A from-scratch userspace VPN and multiplexed SOCKS5 proxy in pure Python** —
raw TCP sockets, a Linux `TUN` device, a hand-built authenticated-encryption
record layer and a live, animated control panel. No OpenVPN, no WireGuard, no VPN libraries.

[What's new](#-whats-new-in-v20-aurora) ·
[Quick start](#-quick-start) ·
[Screenshots](#-screenshots) ·
[Protocol](docs/PROTOCOL.md) ·
[Benchmark](#-benchmark) ·
[Changelog](CHANGELOG.md) ·
[v1.0 (original)](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/v1.0.0)

<img src="images/v2/overview-live.gif" alt="Live overview: tunnel core, KPIs and throughput chart" width="100%">

<sub>The v2 control panel, live — three real proxy clients pushing traffic through the encrypted, multiplexed tunnel.</sub>

<sub>6,200 lines of Python in 24 modules · 3,000 lines of hand-written HTML/CSS/JS · 8 panel pages · 303 automated tests · real-TUN end-to-end test in CI · 0 third-party VPN or crypto libraries</sub>

</div>

---

## 📖 Overview

This project implements a **secure tunneling service** — the core idea behind
commercial VPNs — completely from scratch, as a Computer Networks course project.
Every layer of the tunnel is hand-written on top of the standard `socket` module
and the Linux `TUN` interface: message framing over the TCP byte stream, the
key exchange and record encryption, keep-alives, fragmentation, multiplexing,
NAT and routing. Around it sits a real **control plane**: accounts, quotas,
speed caps, a firewall, an audit log and a web panel to run it like a service.

| Mode | What it does |
|---|---|
| 🌍 **Full tunnel** (`--mode tun`, Linux) | Routes **all** of the OS's IP traffic through the server, like a commercial VPN |
| 🧦 **SOCKS5 proxy** (`--mode proxy`, any OS) | A local SOCKS5 port; every app connection becomes a stream inside **one** encrypted tunnel |

> **Two releases live in this repository.** `v2.0.0 "Aurora"` (this README) and the
> original course submission `v1.0.0`, preserved untouched as the tag
> [`v1.0.0`](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/v1.0.0) and the branch [`v1`](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/v1).
> The v1 lab screenshots are kept below, followed by the v2 screenshots.

---

## ✨ What's new in v2.0 "Aurora"

| | v1.0 | v2.0 "Aurora" |
|---|---|---|
| **Encryption** | Caesar byte shift (one known byte reveals the key) | Ephemeral **DH-2048** + PSK → **HKDF-SHA256** → SHAKE-256 stream + **BLAKE2b MAC** (encrypt-then-MAC) |
| **Integrity / replay** | none | every record authenticated with a per-direction sequence number — tampered, replayed or reordered records are rejected |
| **Server authentication** | none | both sides prove knowledge of the PSK before any password is sent; session fingerprint shown on both ends |
| **Proxy mode** | a new TCP connection + full login (200,000 PBKDF2 rounds) for **every** browser connection | **one** tunnel, many streams — multiplexing with stream ids and credit-based flow control |
| **Keep-alive** | none | PING/PONG heartbeat, live RTT per session, dead-peer detection, sleep/resume aware |
| **Big frames** | — | user-space **fragmentation & reassembly** (`VPN_FRAGMENT_SIZE`) |
| **Scaling** | one server | health-checked, least-load **load balancer** (`load_balancer.py`, `client.py --lb`) |
| **Client** | hard-coded settings, exits on any drop | CLI flags, auto-reconnect with backoff, live status line, colour output |
| **Accounting** | two SQLite commits per 4 KB chunk | in-memory batches flushed once a second, asynchronous flow log |
| **Firewall** | exact IP / port | CIDR blocks, port ranges, domains (incl. subdomains), per-user overrides, cached hot path, **packet tracer** |
| **Web panel** | 6 static pages | "Aurora" design system: live dashboard, wormhole tunnel view, command palette (Ctrl+K), drawers, live tails, CSV export, audit log, 4 colour themes |
| **Panel security** | SameSite cookie | CSRF tokens, CSP + security headers, login lockout, random persisted JWT secret, audit events |
| **Tests** | 161 (on Windows: 3 failing, 2 modules not importable) | **303** on Linux (Python 3.9 → 3.14) and Windows + a **real TUN end-to-end test** in CI |
| **Proxy throughput** (localhost) | 0.5 MB/s | **110.9 MB/s** — see [Benchmark](#-benchmark) |

### Course bonus items (section 6 of the project brief)

| # | Bonus item | Where it lives |
|---|---|---|
| 6.1 | GitHub workflow — incremental, meaningful commits | one commit per feature/fix since v1 ([history](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/commits/main)), CI on every push |
| 6.2 | Several tunnels over one TCP connection, separated by an id | [`mux.py`](mux.py) — stream ids, OPEN/DATA/FIN/RESET/WINDOW frames, flow control |
| 6.3 | Heartbeat and keep-alive | [`protocol.py`](protocol.py) PING/PONG + RTT, reaper in [`server.py`](server.py), reconnect in [`client.py`](client.py) / [`proxy_client.py`](proxy_client.py) |
| 6.4 | Fragmentation and reassembly in user space | [`protocol.py`](protocol.py) FRAGMENT frames — verified live in CI with `VPN_FRAGMENT_SIZE=600` |
| 6.5 | Load balancing | [`load_balancer.py`](load_balancer.py) — health checks via `/api/health`, least-load + round-robin |

### Bugs fixed from v1

- **Crash on Windows/macOS even in proxy mode** — `tun_manager` imported `fcntl` before its platform guard.
- **Full-tunnel mode could cut its own connection** — the `/32` route that pins the VPN server was commented out, so switching the default route could send the tunnel's TCP stream into `tun0`.
- **Rate limiter** — setting a connected user to *unlimited* crashed the request (`float(None)`, HTTP 500); an unlimited session ignored a newly set limit; chunks larger than the bucket waited forever.
- **Ghost sessions** — sessions left `active` by a crash haunted the Active Sessions page forever; they are closed on start-up now.
- **Blocking a user did not disconnect them** — the live session kept running until the client left.
- **Identical session tokens** — two logins in the same second produced the same JWT (no `jti`).
- **Kicks on a Windows server** — `shutdown()` does not wake a blocked `recv()` there, so a kicked client that ignored the message stayed connected.

---

## 🧠 How it works

```text
            client.py                                          server.py
 ┌──────────────────────────────┐            ┌─────────────────────────────────────────────┐
 │ TUN mode    tun0 (10.8.0.x)  │            │ TUN     tun0 10.8.0.1 -> NAT -> internet    │
 │ Proxy mode  SOCKS5 :1080     │            │ proxy   stream -> firewall -> upstream TCP  │
 ├──────────────────────────────┤            ├─────────────────────────────────────────────┤
 │ mux: streams + flow control  │            │ AAA, quotas, speed caps, flow log, audit    │
 ├──────────────────────────────┤  one TCP   ├─────────────────────────────────────────────┤
 │ Channel: AEAD records,       │<==========>│ Channel: AEAD records, fragments,           │
 │ fragments, PING/PONG         │ port 4444  │ PING/PONG, dead-peer reaper                 │
 └──────────────────────────────┘            ├─────────────────────────────────────────────┤
                                             │ metrics -> Flask panel :8080 + JSON API     │
                                             └──────────────────────┬──────────────────────┘
                                                                    │
                                                  SQLite: users, sessions, traffic, rules, events
```

1. The client connects over TCP and runs the **v2 handshake**: ephemeral Diffie-Hellman,
   keys derived together with the pre-shared key, and mutual key-confirmation proofs.
2. Inside the encrypted channel it **authenticates** with a username and password
   (PBKDF2-HMAC-SHA256 in SQLite). Blocked, out-of-quota and brute-forcing clients are refused.
3. **TUN mode:** the client gets a virtual IP, brings up its own `tun0` and routes all traffic
   into it (the route to the server itself stays pinned). The server forwards the packets
   through NAT and sniffs DNS answers to name the destinations.
   **Proxy mode:** every SOCKS5 connection becomes a stream of the same tunnel; the server
   resolves the name, checks the firewall and connects upstream.
4. Every packet / stream passes the **firewall, quota and speed cap** of its user;
   usage is batched into SQLite once a second and shown live on the panel.
5. Heartbeats keep NAT mappings alive, measure the RTT and detect dead peers; the client
   reconnects on its own. An admin can watch and steer everything live from the browser.

The full wire format — handshake, key schedule, records, frames, fragments,
heartbeat, multiplexing and the load-balancer protocol — is in
**[docs/PROTOCOL.md](docs/PROTOCOL.md)**.

### Security model, honestly

- The tunnel uses only primitives from Python's standard library (`hashlib`, `hmac`, `secrets`),
  combined in well-known patterns. It is a **learning implementation that nobody has audited** —
  use WireGuard or OpenVPN when privacy really matters.
- Server and clients share one **pre-shared key**. Set your own with `VPN_TUNNEL_PSK`; the server
  warns at start-up while the public default is in use, and also while the admin account still
  has its default password.
- TUN mode tunnels IP over **TCP**, which suffers on lossy links (TCP-over-TCP).
- The panel runs on Flask's built-in server. Keep it on the lab network or put it behind a
  TLS reverse proxy.

---

## 🚀 Quick start

**Requirements:** Python 3.9+. The tunnel itself (`client.py`) needs only the
standard library; the server's panel needs `flask` and `pyjwt`. Full-tunnel
mode needs Linux, `root`, `iproute2` and `iptables`; proxy mode runs on any OS.

### 1 · Server (Linux)

```bash
git clone https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation.git
cd Tunneling-VPN-PROXY-Core-Implementation
sudo pip3 install -r requirements.txt --break-system-packages

export VPN_TUNNEL_PSK='a long random secret shared with your clients'
sudo -E python3 server.py
```

This brings up `tun0` (`10.8.0.1/24`), enables IP forwarding, adds the NAT and
`FORWARD` rules, migrates/creates the SQLite database and starts the panel on port `8080`.
A Windows/macOS server works too, for proxy-mode clients only.

### 2 · Client

```bash
# full tunnel — all traffic of this machine (Linux, root)
sudo -E python3 client.py --mode tun --server 192.168.56.101 --username student

# SOCKS5 proxy — any OS, no root, no third-party packages
VPN_TUNNEL_PSK='...' python3 client.py --mode proxy --server 192.168.56.101 --username student
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

On Windows PowerShell: `$env:VPN_TUNNEL_PSK='...'; python client.py --mode proxy --server 192.168.56.101`.
For a browser, set a SOCKS v5 proxy `127.0.0.1:1080` with *Proxy DNS when using SOCKS v5* enabled.

| Flag | Meaning |
|---|---|
| `--mode tun\|proxy` | full tunnel or local SOCKS5 proxy |
| `--server HOST` · `--port N` | VPN server (default `VPN_SERVER_IP`, `4444`) |
| `--lb HOST[:PORT]` | ask a load balancer which server to use |
| `--username` · `--password` | account (the password is prompted when omitted and no default is configured) |
| `--psk KEY` | tunnel pre-shared key (default `VPN_TUNNEL_PSK`) |
| `--socks-port N` | local SOCKS5 port (default `1080`) |
| `--no-mux` | proxy mode: one tunnel per connection, like v1 |
| `--no-reconnect` | exit instead of reconnecting automatically |
| `--cipher caesar` | talk to a v1 server (legacy, insecure, demo only) |

### 3 · Panel

Open `http://<server-ip>:8080` and sign in as `admin` / `ChangeMeAdmin123`
(or the `VPN_ADMIN_PASSWORD` set before the first start) — then change the password.
Members sign in to their own portal with their tunnel credentials.

**Keyboard:** `Ctrl+K` or `/` command palette · `g` then `o` `s` `t` `u` `f` `a` `m` to jump
between pages · the palette button cycles the four accent themes.

### 4 · Load balancer (optional)

```bash
python3 load_balancer.py --backends 10.0.0.5:4444:8080,10.0.0.6:4444:8080   # host:vpn_port:web_port
python3 client.py --mode proxy --lb 10.0.0.2:4443
```

### Configuration

Every setting in [`config.py`](config.py) can be overridden with an environment variable `VPN_<NAME>`:

| Variable | Default | |
|---|---|---|
| `VPN_TUNNEL_PSK` | public lab default | pre-shared key — **set it**, same value on server and clients |
| `VPN_SERVER_IP` · `VPN_BIND_IP` · `VPN_SERVER_PORT` | `192.168.56.101` · `0.0.0.0` · `4444` | where clients connect / what the server binds |
| `VPN_ADMIN_PASSWORD` | `ChangeMeAdmin123` | admin password used when the database is created |
| `VPN_DB_PATH` | `vpn_service.db` | SQLite file (v1 databases are migrated in place) |
| `VPN_WEB_HOST` · `VPN_WEB_PORT` | `0.0.0.0` · `8080` | panel address |
| `VPN_WEB_ACCESS_LOG` | `actions` | `all`, `actions` (hide the dashboard's polling) or `off` |
| `VPN_CIPHER_SUITE` · `VPN_ALLOW_LEGACY_CLIENTS` | `aead` · `0` | `caesar` / `1` only to demo v1 compatibility |
| `VPN_FRAGMENT_SIZE` | `4096` | largest plaintext per record; `0` disables fragmentation |
| `VPN_HEARTBEAT_INTERVAL` · `VPN_HEARTBEAT_TIMEOUT` | `10` · `35` s | keep-alive period, dead-peer timeout |
| `VPN_MUX_ENABLED` · `VPN_MUX_INITIAL_WINDOW` · `VPN_MUX_MAX_STREAMS` | `1` · `262144` · `512` | multiplexing |
| `VPN_AUTH_MAX_FAILURES` · `VPN_AUTH_FAILURE_WINDOW` · `VPN_AUTH_LOCKOUT_SECONDS` | `5` · `300` · `60` | brute-force lockout (tunnel and panel) |
| `VPN_LB_BACKENDS` · `VPN_LB_PORT` | `192.168.56.101:4444:8080` · `4443` | load balancer (`host:vpn_port:web_port`, comma-separated) |
| `VPN_MTU` · `VPN_TUN_NAME` · `VPN_PROXY_LISTEN_PORT` | `1400` · `tun0` · `1080` | interfaces |
| `VPN_JWT_SECRET` | random, saved in `.jwt_secret` | panel session signing key |

---

## 📈 Benchmark

Proxy mode, everything on `127.0.0.1`, same Windows 11 laptop (Intel Core, Python 3.14), the
test user's speed cap and quota lifted so the tunnel software itself is measured:

| | v1.0.0 | v2.0.0 | |
|---|---:|---:|---|
| Bulk download, one connection | 0.5 MB/s | **110.9 MB/s** | ≈ 220× |
| New connection (SOCKS5 handshake + 1 KB response) | 77.6 ms | **1.1 ms** | ≈ 70× faster |
| 16 parallel downloads, aggregate | 0.6 MB/s | **94.2 MB/s** | ≈ 150× |

**Why:** v1 committed to SQLite twice for every 4 KB chunk (≈ 5 ms per chunk on this machine)
and ran a full 200,000-round PBKDF2 login for every proxied connection. v2 counts usage in
memory and flushes once a second, writes the flow log asynchronously, disables Nagle on tunnel
sockets and multiplexes all connections over one authenticated tunnel — while also encrypting
*and* authenticating every record.

<sub>Reproduce: `python tools/benchmark.py` for this checkout and
`python tools/benchmark.py --repo <v1 checkout> --v1 --bulk-mb 8 --parallel-mb 1` for v1
(smaller transfers because v1 is slow; the rates are comparable). MB = 10⁶ bytes; bulk = median
of 3 runs, setup = median of 40 connections. Loopback numbers measure CPU cost, not a network.</sub>

---

## 🧪 Testing & CI

```bash
pip install -r requirements-dev.txt
pytest                      # 303 tests on Linux; on Windows/macOS the TUN module tests skip
```

Every push runs [GitHub Actions](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/actions/workflows/ci.yml): the unit tests on
Ubuntu with Python 3.9, 3.10, 3.12 and 3.14 and on Windows with 3.13 — then a **real end-to-end
test** ([`tools/e2e_tunnel.sh`](tools/e2e_tunnel.sh)) that starts `server.py` with a real `tun0`,
puts `client.py` in a network namespace that has **no route to the internet** (like the host-only
lab VM), and checks:

```text
== TUN client
  [PASS] client authenticated (AEAD handshake) and brought up tun0 = 10.8.0.2
  [PASS] ICMP to the server's tun address through the tunnel
  [PASS] HTTP to 1.1.1.1 through the tunnel + server NAT (HTTP 301)
  [PASS] DNS (8.8.8.8) + HTTPS to example.com through the tunnel (HTTP 200)
== control plane checks
  [PASS] live API: TUN session, AEAD, fragments reassembled: 2 / fragmented: 101
  [PASS] traffic log has 1.1.1.1 and example.com (domain learned from sniffed DNS)
== admin kick
  [PASS] kick from the panel reached the client, which exited
  [PASS] client restored its routing table
== multiplexed proxy client
  [PASS] SOCKS5 requests share one encrypted multiplexed tunnel (HTTP 200)
  [PASS] server registered the client as PROXY·MUX
```

The unit tests use real sockets wherever possible (handshakes, tampering and replay, fragment
reassembly, mux flow control, full server sessions over socket pairs, the panel through Flask's
test client); only the kernel-facing calls (`ioctl`, `ip`, `iptables`) are mocked. See
[`tests/README.md`](tests/README.md).

---

## 📸 Screenshots

The original v1 screenshots come first, exactly as they were submitted, followed by the new ones:
**[v1.0 — original release](#-v10-screenshots--original-release-lab-vms)** · **[v2.0 — Aurora](#-v20-screenshots--aurora)** · **[side by side](#-v1--v2-side-by-side)**

## 📜 v1.0 screenshots — original release (lab VMs)

All v1 tests ran in an isolated lab: two Ubuntu VMs (**Server** `192.168.56.101`, **Client**
`192.168.56.102`) on a VirtualBox host-only network, with Wireshark on the host. The text below is
the v1 README's, unchanged.

### 🚧 Firewall Bypass Test

To prove the tunnel isn't just "working" but actually solving a real connectivity problem, a dedicated adversarial test was run:

1. A **third VM** acting as the destination server has a firewall rule that **explicitly blocks** the client's real IP (`iptables` DROP/REJECT).
2. With the tunnel **off**, the client attempts a direct `ping`/`curl` to that machine → ❌ blocked, request times out / is rejected.
3. The secure tunnel is then started between client and server — **the firewall rule on the destination is never touched.**
4. The exact same request is sent again from the client, now routed through the tunnel.

**✅ Pass criteria (all met):**
- Direct client → destination connectivity is impossible while the firewall rule is active.
- The *same* request succeeds once routed through the tunnel.
- The destination machine sees the request coming from the **server's IP**, not the client's real IP — proving genuine NAT-based masquerading, not a fluke.

---

### 🔬 Proof of Work — Testing & Verification

All tests below were run in an isolated lab environment: two Ubuntu VMs (**Server** `192.168.56.101` and **Client** `192.168.56.102`) on a VirtualBox **Host-Only** network, with Wireshark capturing on the host's `Host-Only` adapter for independent, tamper-proof verification.

#### 🛠️ Test 1 — Full-Tunnel Mode

**Goal:** prove that with the tunnel active, the client's OS-level traffic (ICMP pings, in this case) is transparently routed through the server, with zero direct internet access on the client otherwise.

**① Server: bringing up the tunnel**

The server starts, brings up `tun0` (`10.8.0.1/24`, MTU 1400), enables IP forwarding, configures the NAT/masquerade rule on `enp0s3`, and accepts the client's connection — assigning it `10.8.0.2`.

![Server bringing up the VPN tunnel](images/server_tun_startup.png)

**② Server: watching the virtual interface with `tcpdump`**

In parallel, `sudo tcpdump -i tun0 -n` is run on the server so we can watch raw IP traffic arrive from the client in real time.

![tcpdump listening on tun0](images/server_tcpdump_tun0.png)

**③ Client: connecting and testing connectivity**

The client authenticates, gets assigned `10.8.0.2` on its own `tun0`, and reconfigures its default route so **all** system traffic flows through the tunnel. `ping 8.8.8.8` and `ping 1.1.1.1` are then run to prove live connectivity through the VPN.

![Client establishing the TUN tunnel and pinging external hosts](images/client_tun_ping.png)

> 💡 At this exact moment, the `tcpdump` window on the server (step ②) lights up with the corresponding ICMP echo request/reply packets passing through `tun0` — visual, side-by-side proof that the client's ping is genuinely being routed *through* the tunnel and not out its own NIC.

**④ Independent verification with Wireshark (on the physical network)**

Capturing on the *physical* Host-Only interface with the filter `ip.addr == 192.168.56.101` shows only the **encrypted TCP tunnel traffic on port 4444** between client and server — no ICMP, no DNS, no HTTP is visible in the clear. This confirms the ping traffic seen inside the tunnel is fully encapsulated before it ever touches the wire.

![Wireshark capturing only encapsulated TCP traffic on port 4444](images/wireshark_tun_traffic.png)

✅ **Result:** the client had no direct route to the internet, yet successfully reached `8.8.8.8` and `1.1.1.1` — with the only externally visible traffic being a single opaque TCP stream to the server.

---

#### 🌐 Test 2 — SOCKS5 Proxy Mode

**Goal:** prove that individual applications (here, Firefox) can be selectively tunneled via SOCKS5, that the server correctly proxies and logs each destination, and that no plaintext HTTP/DNS ever hits the physical network.

**① Client: starting the proxy**

The client is launched in proxy mode, opening a local SOCKS5 listener on `127.0.0.1:1080`.

![Client starting SOCKS5 proxy mode](images/client_proxy_startup.png)

**② Client: browsing through the proxy**

Firefox — pre-configured to use `127.0.0.1:1080` as its SOCKS5 proxy, with *"Proxy DNS when using SOCKS v5"* enabled — successfully loads `example.com` with zero direct internet access on the VM.

<sub>(The Firefox screenshot for this step was never uploaded in v1; the server logs and Wireshark capture below show the same browsing session.)</sub>

**③ Server: live proxy logs**

The server's log stream shows each SOCKS5 connection being accepted from the `student` client and forwarded to its real destination in real time — including the page itself and background requests like Mozilla's telemetry/settings/push endpoints.

![Server logging live SOCKS5 connections and destinations](images/server_proxy_logs.png)

**④ Independent verification with Wireshark**

Despite a full webpage loading in the client's browser, capturing on the physical Host-Only adapter shows **no plaintext HTTP or DNS packets whatsoever** — only the same encapsulated, encrypted TCP stream to the server. This is the strongest evidence the proxy mode is doing real traffic tunneling and not just local forwarding.

![Wireshark showing no plaintext HTTP/DNS despite active browsing](images/wireshark_proxy_traffic.png)

✅ **Result:** application-level traffic was selectively and transparently tunneled, correctly proxied and logged server-side, and fully invisible to network-level inspection.

---

#### 🔐 Test 3 — Control Plane: AAA, Live Rate Limiting & Admin Actions

**Goal:** prove the control plane isn't cosmetic — wrong credentials are genuinely rejected, a per-user speed cap genuinely throttles real throughput, and an action taken in the browser genuinely reaches an already-running client with no restart.

**① Authentication: wrong password rejected, correct password accepted**

The client is launched with a wrong password first — the server logs the rejection (`Authentication failed for user 'student'`) and the client exits immediately with `Error: Authentication failed: invalid_credentials`. The exact same client, run again with the correct password, connects normally and is assigned `10.8.0.2`.

![Server and client side-by-side: a rejected login attempt followed by a successful one](images/aaa_auth_test.png)

**② The tunnel itself, end-to-end**

With the tunnel established, `ping -c 4 8.8.8.8` comes back 4/4 (0% loss) and `curl -I https://digikala.com` completes a full HTTPS request through the tunnel with a real server response.

![ping and curl succeeding through the established tunnel](images/tunnel_ping_curl_success.png)

**③ Rate limit set live from the panel — and it's real, not decorative**

From the Users page, `student`'s rate limit is set to `20 KB/s`. The server's access log (left) shows the exact requests landing — `POST /admin/users/create` (creating a `test` account), then `POST /admin/users/2/rate-limit` — while the client (right), mid-download of a real file from `ir.archive.ubuntu.com`, caps out around `13 KB/s` average: in the same neighborhood as the `20 KB/s` ceiling just set (some variance from TCP ramp-up and the token bucket's burst allowance is expected — the point is it's genuinely throttled, not unlimited).

![Server access log showing the admin's requests landing, alongside a client download visibly throttled](images/rate_limit_test.png)

![Users page confirming the change: 3 accounts, a "Rate limit saved" banner, student capped at 20 KB/s](images/users_live_ratelimit.png)

**④ Traffic log capturing real background noise, not just the request you made**

Browsing to `digikala.com` doesn't just log that one destination — the traffic log also captures every NTP time-sync and DNS query the OS made along the way, each correctly tagged with protocol and, where resolvable, domain.

![Traffic log showing NTP, DNS, and HTTPS traffic all correctly captured](images/traffic_log_ntp_dns.png)

✅ **Result:** authentication genuinely gates access, the rate limiter measurably throttles real throughput, and admin actions taken in a browser reach an already-running client with no restart required.

---

### 📋 Summary of Evidence

| Test | What was proven | Verified via |
|---|---|---|
| Full-Tunnel Mode | All OS traffic (ICMP) routed via `tun0` through the server | Client ping success + server `tcpdump` + Wireshark |
| SOCKS5 Proxy Mode | Selective app-level traffic proxied & logged correctly | Firefox browsing + server logs + Wireshark |
| Traffic Confidentiality | No plaintext HTTP/DNS/ICMP visible on the physical network in either mode | Wireshark capture on Host-Only adapter, filtered to server IP |
| AAA | Wrong credentials rejected instantly; correct credentials succeed and get a virtual IP | Test 3, step ① — side-by-side reject/accept screenshot |
| Rate Limiting | A configured per-user speed cap measurably throttles a real download | Test 3, step ③ — live `curl` throughput vs. configured limit |
| Live Admin Actions | A change made in the browser (rate limit) is confirmed server-side and reflected instantly, no restart | Test 3, step ③ — access log + panel confirmation |
| Quota | Account auto-locks on exhaustion; self-service purchase reopens it with no client-side change | Portal quota request + reconnect test |
| Firewall | A blocked destination times out immediately; removing the rule restores it instantly | `ping`/`curl` to a rule'd destination, before/after |
| Automated logic tests | Every framing/AAA/firewall/rate-limit/SOCKS5/web-panel code path holds up under 161 automated tests, incl. concurrency & SQL-injection checks | `pytest` — see [Testing in the v1 README](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/v1.0.0#-testing) |

### 🖥️ v1.0 web panel

The v1 control panel ("VPN Control") as it shipped in v1.0.0.

<table>
<tr>
<td width="50%"><img src="images/webapp_users.png" alt="v1 users page"><br><sub><b>Users</b> — quota, rate limit, block, password reset</sub></td>
<td width="50%"><img src="images/webapp_traffic.png" alt="v1 traffic log"><br><sub><b>Traffic log</b> — most recent 300 records</sub></td>
</tr>
<tr>
<td width="50%"><img src="images/webapp_portal.png" alt="v1 user portal"><br><sub><b>User portal</b> — usage, sessions, quota requests</sub></td>
<td width="50%"><img src="images/users_live_ratelimit.png" alt="v1 users page after a live rate-limit change"><br><sub><b>Users</b> — rate limit applied live to a connected client</sub></td>
</tr>
</table>

---

## 🌌 v2.0 screenshots — Aurora

Captured from a running v2 server with three real proxy clients connected
([`tools/screenshots.py`](tools/screenshots.py)); accounts and 24 h of history were seeded with
[`tools/seed_demo.py`](tools/seed_demo.py), while the live numbers, sessions and new traffic rows
come from real traffic through the tunnel.

### Sign in

<img src="images/v2/login.png" alt="Login page with warp-field background and a live handshake terminal" width="100%">

<sub>Warp-field background and a terminal that types out the v2 handshake.</sub>

### Overview

<img src="images/v2/overview.png" alt="Overview dashboard" width="100%">

<sub>KPI tiles with sparklines, the <b>tunnel core</b> (a wormhole whose speed follows the real throughput),
the live throughput chart, the network constellation (clients → core → destinations) and the security posture.</sub>

<details>
<summary><b>Full overview page</b> — top destinations, protocol mix, flows per hour, live activity</summary>
<br>
<img src="images/v2/overview-full.png" alt="Full overview page" width="100%">
</details>

<img src="images/v2/themes.png" alt="The overview in the four accent themes" width="100%">

<sub>Four accent themes — Aurora, Matrix, Sunset, Glacier — switchable live; charts and canvases follow.</sub>

### Live sessions

<img src="images/v2/sessions.png" alt="Active sessions page" width="100%">

<sub>One card per tunnel: live upload/download rate and sparkline, RTT from the heartbeat, open mux streams,
speed cap, AEAD fingerprint and a one-click kick — plus why every recent session ended.</sub>

### Traffic, users and firewall

<table>
<tr>
<td width="50%"><img src="images/v2/traffic.png" alt="Traffic log"><br><sub><b>Traffic log</b> — search, filters, live tail, CSV export</sub></td>
<td width="50%"><img src="images/v2/users.png" alt="Users"><br><sub><b>Users</b> — quota rings, status, live presence</sub></td>
</tr>
<tr>
<td width="50%"><img src="images/v2/user-drawer.png" alt="User drawer"><br><sub><b>User drawer</b> — kick, block, quota packs, live speed-cap slider, password, delete</sub></td>
<td width="50%"><img src="images/v2/command-palette.png" alt="Command palette"><br><sub><b>Command palette</b> (<code>Ctrl+K</code>) — fuzzy search over pages and actions</sub></td>
</tr>
</table>

<img src="images/v2/firewall-tracer.png" alt="Firewall evaluation chain and packet tracer" width="100%">

<sub><b>Firewall</b> — the evaluation chain exactly as the server walks it (per-user rules first, first match wins),
rules that do not apply to the traced user dimmed, and a packet tracer that animates the decision.</sub>

### Activity and user portal

<table>
<tr>
<td width="50%"><img src="images/v2/activity.png" alt="Activity log"><br><sub><b>Activity</b> — audit trail of sessions, logins, lockouts, rejected handshakes and admin actions</sub></td>
<td width="50%"><img src="images/v2/portal.png" alt="User portal"><br><sub><b>Portal</b> — quota gauge, live status, copy-ready connect commands, data packs</sub></td>
</tr>
</table>

### Terminal

<img src="images/v2/cli.png" alt="Server and client terminal output" width="100%">

<sub>Real output of <code>server.py</code> and <code>client.py --mode proxy</code> (captured by
<a href="tools/terminal_shot.py"><code>tools/terminal_shot.py</code></a>): gradient banner, colour-coded log,
a refused wrong password, the AEAD fingerprint, a firewall block and the live status line with RTT.</sub>

---

## 🔁 v1 → v2, side by side

<table>
<tr><th width="50%">v1.0</th><th width="50%">v2.0 "Aurora"</th></tr>
<tr>
<td><img src="images/webapp_users.png" alt="v1 users"></td>
<td><img src="images/v2/users.png" alt="v2 users"></td>
</tr>
<tr>
<td><img src="images/webapp_traffic.png" alt="v1 traffic"></td>
<td><img src="images/v2/traffic.png" alt="v2 traffic"></td>
</tr>
<tr>
<td><img src="images/webapp_portal.png" alt="v1 portal"></td>
<td><img src="images/v2/portal.png" alt="v2 portal"></td>
</tr>
</table>

---

## 📁 Project structure

```text
.
├── server.py            # server: handshake, AAA, TUN forwarding + NAT, heartbeat reaper, live snapshot, panel thread
├── client.py            # client CLI: TUN mode (routing, select loop) and proxy mode, auto-reconnect
├── client_core.py       # shared client logic: load-balancer lookup, connect, handshake, login, backoff
├── protocol.py          # records, frame types, fragmentation, PING/PONG, v2 handshake (see docs/PROTOCOL.md)
├── cipher.py            # DH group 14, HKDF, SHAKE-256 + BLAKE2b record sealing; legacy Caesar
├── mux.py               # stream multiplexer with credit-based flow control
├── proxy_client.py      # local SOCKS5 listener: multiplexed (v2) or one tunnel per connection (v1)
├── proxy_server.py      # server side of proxy mode: firewall, accounting, upstream connects
├── socks5.py            # SOCKS5 (RFC 1928) parsing and replies
├── load_balancer.py     # health-checked least-load balancer
├── tun_manager.py       # Linux TUN device via /dev/net/tun + ioctl
├── routing.py           # full-tunnel routes: pin the server, swap the default route, restore
├── firewall.py          # CIDR / port-range / domain rules, per-user overrides, cache, explain()
├── dns_sniffer.py       # passive DNS answer parsing (domain names in TUN mode)
├── rate_limiter.py      # token buckets, live limited <-> unlimited switching
├── accounting.py        # batched usage accounting + asynchronous flow log
├── metrics.py           # live throughput history for the dashboard
├── auth_guard.py        # brute-force lockout (tunnel and panel)
├── database.py          # SQLite: migrations, users, sessions, traffic, rules, events
├── webapp.py            # Flask panel + JSON API (CSRF, CSP, audit)
├── webapp_auth.py       # JWT session cookies
├── cli_ui.py            # banner, colour log lines, live status line
├── config.py            # every setting, overridable with VPN_* environment variables
├── version.py           # 2.0.0 "Aurora", protocol version 2
├── templates/           # login, overview, sessions, traffic, users, firewall, activity, portal, error
├── static/              # Aurora design system: css/aurora.css, js/ (live poller, charts, tunnel canvas), fonts, icons
├── tests/               # 303 pytest tests — see tests/README.md
├── tools/               # e2e_tunnel.sh (CI), benchmark.py, seed_demo.py, screenshots.py, terminal_shot.py
├── docs/                # PROTOCOL.md, the project brief (PDF), banner source
├── images/              # v1 screenshots (unchanged) and images/v2/
└── .github/workflows/   # CI: unit tests (Linux + Windows) and the real-TUN end-to-end test
```

---

## 🗺️ Roadmap

- [x] ~~Real encryption~~ → authenticated encryption with forward secrecy (v2)
- [x] ~~Multiplexing, heartbeat, fragmentation, load balancing~~ (v2, course bonus items)
- [x] ~~CSRF protection on panel forms~~ → CSRF tokens + CSP (v2)
- [x] ~~Advanced firewall rules (domain filtering)~~ → domains, CIDR, port ranges (v2)
- [ ] UDP transport for TUN mode (avoid TCP-over-TCP)
- [ ] SOCKS5 `UDP ASSOCIATE` and IPv6
- [ ] Per-user keys or server certificates instead of a single PSK
- [ ] systemd units and a Docker-based lab

---

## 🔖 Versions

| Release | Where | |
|---|---|---|
| **v2.0.0 "Aurora"** | [`main`](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/main) · [release](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/releases/tag/v2.0.0) | this README |
| **v1.0.0** | tag [`v1.0.0`](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/v1.0.0) · branch [`v1`](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/tree/v1) · [release](https://github.com/AMiR-Mofateh/Tunneling-VPN-PROXY-Core-Implementation/releases/tag/v1.0.0) | the original course submission, untouched |

Upgrading from v1: the database is migrated automatically on the first start, but v1 clients are
refused by default (they cannot encrypt properly) — update the clients, or run the server with
`VPN_ALLOW_LEGACY_CLIENTS=1` during the transition. Details in [CHANGELOG.md](CHANGELOG.md).

---

## 📄 License

[MIT](LICENSE). Built for educational purposes as a Computer Networks course project: every network and
security layer of the tunnel is implemented from scratch; the control panel uses standard tools
(Flask, SQLite, JWT) the way a real service would. The panel fonts (Inter, Space Grotesk, JetBrains Mono)
are self-hosted under the [SIL Open Font License](static/fonts/OFL.txt).

<div align="center">

<br>

### ⭐ If this project helped you or you just think it's cool, consider giving it a star!

Made with 🐍 Python, 🔧 raw sockets, 🔐 a lot of reading about key schedules, and way too much `tcpdump`

</div>
