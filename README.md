<div align="center">

# 🛡️ Secure VPN & Proxy Tunnel

### 🔐 A from-scratch, userspace VPN & SOCKS5 proxy — built directly on raw TCP sockets and Linux `TUN`, with zero third-party VPN libraries — now with a full AAA/quota/firewall control plane and a live web dashboard.

<br/>

[![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)](#)
[![Platform](https://img.shields.io/badge/Platform-Linux%20(Ubuntu)-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)](#)
[![Network](https://img.shields.io/badge/Network-TUN%20%7C%20SOCKS5-2496ED?style=for-the-badge&logo=wireshark&logoColor=white)](#)
[![Security](https://img.shields.io/badge/Encryption-End--to--End-6f42c1?style=for-the-badge&logo=letsencrypt&logoColor=white)](#)
[![Auth](https://img.shields.io/badge/Auth-JWT-000000?style=for-the-badge&logo=jsonwebtokens&logoColor=white)](#)
[![Flask](https://img.shields.io/badge/Web%20Panel-Flask-000000?style=for-the-badge&logo=flask&logoColor=white)](#)
[![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](#)
[![Tests](https://img.shields.io/badge/Tests-161%20passing-2ea043?style=for-the-badge&logo=pytest&logoColor=white)](#-testing)
[![Status](https://img.shields.io/badge/Status-Tested%20%26%20Verified-2ea043?style=for-the-badge&logo=checkmarx&logoColor=white)](#)

<br/>

🔐 **AAA** &nbsp;·&nbsp; 🚦 **Rate Limiting** &nbsp;·&nbsp; 📊 **Quotas** &nbsp;·&nbsp; 🧱 **Firewall** &nbsp;·&nbsp; 🔍 **DNS Sniffing** &nbsp;·&nbsp; 🖥️ **Admin Dashboard** &nbsp;·&nbsp; 👤 **User Portal**

<br/>

**No OpenVPN. No WireGuard. No IPsec. Just raw sockets, `TUN`, and hand-rolled encryption —
built entirely in userspace from the ground up — plus a real Authentication/Authorization/
Accounting layer, per-user quotas and rate limits, a dynamic firewall, and a web dashboard
to run the whole thing like an actual service instead of a one-off script.**

<br/>

<sub>2,495 lines of Python across 15 files · 7 web-panel pages · 161 automated tests · 0 third-party VPN libraries</sub>

</div>

---

## 📖 Overview

This project implements a **Secure Tunneling Service** — the same core idea behind commercial VPNs — completely from scratch in Python, with **no pre-built VPN frameworks or protocols** allowed. Every layer was implemented manually: raw `TCP` socket programming, custom message framing over the TCP byte stream, `TUN` virtual interface management, End-to-End encryption, and server-side `NAT`/routing.

The project is split into two halves:

| Layer | What it is |
|---|---|
| 🧵 **Data Plane** (Phase 1) | The tunnel itself — TUN mode and SOCKS5 proxy mode, raw sockets, custom framing, encryption, NAT |
| 🧭 **Control Plane** (Phase 2) | Everything that turns the tunnel into an actual *service* — authentication against a real database, per-user quotas and speed limits, a live firewall, and a web dashboard for both admins and end users |

It runs in two distinct tunneling modes, both built on top of the Linux `TUN` virtual network interface and raw sockets:

| Mode | What it does |
|---|---|
| 🌍 **Full-Tunnel** (`--mode tun`) | Routes **all** OS-level `IP` traffic through the server — exactly like a commercial VPN |
| 🧦 **SOCKS5 Proxy** (`--mode proxy`) | Runs a local SOCKS5 proxy so individual apps (e.g. just the browser) can be tunneled selectively |

> 💡 The system was verified to intercept traffic transparently at the network interface level — **no manual proxy configuration required** in the OS or browser for TUN mode — and to keep working correctly through NAT/firewall-restricted destinations (see [Firewall Bypass Test](#-firewall-bypass-test)).

---

## 🚫 Built With Zero Shortcuts (Data Plane)

Per the project constraints, **no ready-made VPN tools, protocols, or OS-level VPN configs were used anywhere in the tunnel itself.** Specifically excluded:

| ❌ Not used | ✅ Used instead |
|---|---|
| OpenVPN / WireGuard / IPsec | Hand-written `TCP` socket client/server |
| OS VPN configs / services | Manually managed `TUN` interface (userspace) |
| Any pre-built tunneling library | Custom encryption + custom packet framing |

Everything on the tunnel path — connection setup, data transfer, packet management, encryption, and NAT — runs as **userspace code written for this project**, on top of nothing but the standard `socket` and `TUN`/`TAP` kernel interfaces.

The **control plane** (Phase 2 — the web dashboard, the database, the auth tokens) is a different kind of problem: it's a management layer *around* the tunnel, not the tunnel's data path itself, so it's built on ordinary, well-understood tools — `Flask` for the web app, `SQLite` for storage, `PyJWT` for session tokens — the same way a real product would, rather than reinventing a web framework for no reason.

---

## ✨ Features

**Data plane (tunnel):**
- **🔌 TUN Mode** — Creates a virtual `tun0` interface on both ends and transparently forwards every IP packet between client and server.
- **🧦 SOCKS5 Proxy Mode** — Implements the SOCKS5 protocol locally (`127.0.0.1:1080`) so any SOCKS-aware app can tunnel through the server, DNS included.
- **🔐 Encapsulated & Encrypted Transport** — All application-layer traffic (HTTP, DNS, ICMP, etc.) is wrapped inside a single encrypted TCP stream between client and server, so nothing leaks in plaintext on the wire.
- **🔁 Automatic IP Forwarding & NAT** — The server auto-configures `iptables` MASQUERADE rules and enables kernel IP forwarding so the client gets real internet access through it.

**Control plane (service):**
- **🔑 Real AAA** — Authentication, Authorization and Accounting against a SQLite-backed user database (PBKDF2-HMAC-SHA256 password hashing), not a hardcoded credentials dict.
- **🚦 Per-User Rate Limiting** — A token-bucket limiter applied independently to upload and download, live-adjustable from the admin panel with immediate effect on already-connected clients.
- **📈 Quota Management** — Real-time usage accounting, automatic disconnect + account lock on exhaustion, and a self-service "request more quota" flow (simulated purchase, auto-approved).
- **🧱 Dynamic Firewall** — Block/accept rules by destination IP/port, global or scoped to one user, enforced on every packet before it ever leaves the server, editable live from the web panel.
- **🔍 Passive Domain Detection** — SOCKS5 mode gets destination domains for free from the CONNECT request; TUN mode reconstructs them by passively parsing DNS responses flowing back through the tunnel.
- **🖥️ Live Web Dashboard** — Active sessions with one-click force-disconnect, full traffic history, user management (create/block/quota/rate-limit/password reset), and firewall rule management.
- **👤 Self-Service User Portal** — Any user can log in, see their own usage/quota/status, request more quota, and change their own password.
- **👥 Multi-Client Ready** — The server authenticates clients, hands out virtual IPs from a private pool (`10.8.0.0/24`), and tracks connected sessions live — across both TUN and Proxy mode.
- **📊 Live Session Logging** — Real-time server-side logs for every client connect/disconnect and every proxied destination.

---

## 🧠 How It Works (Architecture)

**Data plane** — the tunnel itself:

```
┌──────────────────┐        Encrypted TCP Tunnel        ┌────────────────────┐
│      CLIENT      │ ◄─────────(port 4444)────────────► │       SERVER       │
│                  │                                    │                    │
│  tun0: 10.8.0.2  │                                    │  tun0: 10.8.0.1    │
│  (all OS traffic │        raw IP packets in/out       │  IP Forwarding: ON │
│  or SOCKS5:1080) │                                    │  iptables NAT/MASQ │
└──────────────────┘                                    └──────────┬─────────┘
                                                                   │
                                                                   ▼
                                                           🌐 Real Internet
```

**Control plane** — everything runs as one process, one database:

```
┌───────────────────────────────────────────────────────────────┐
│                  server.py  (single process)                  │
│                                                               │
│   VPN Tunnel Core  ────────────►  AAA · Quota · Rate-Limit    │
│   (TUN + SOCKS5)                  Firewall · DNS sniffing     │
│         │                                   │                 │
│         ▼                                   ▼                 │
│              vpn_service.db  (SQLite)                         │
│         ▲                                   ▲                 │
│         │                                   │                 │
│         └───────────  Flask Web Panel  :8080 ─────────────────┤
│                  Admin Dashboard · User Portal                │
└──────────────────────────────┬────────────────────────────────┘
                               │  http://<server-ip>:8080
                               ▼
                     Admin / User (any browser)
```

1. The **server** brings up a `tun0` interface, enables IP forwarding, sets up NAT, initializes the SQLite database, and starts the Flask web panel in a background thread — all in the same process, so the panel can act on live sessions directly (e.g. force-disconnecting one).
2. The **client** connects over a TCP control/data channel, authenticates against the real user database (not a hardcoded list), and receives a virtual IP from the server's pool — rejected immediately if blocked or out of quota.
3. Depending on the mode:
   - **TUN mode** — the client also brings up its own `tun0` and rewrites its routing table so the OS sends traffic through the tunnel instead of the physical NIC.
   - **Proxy mode** — the client instead exposes a local SOCKS5 listener; only apps explicitly pointed at `127.0.0.1:1080` go through the tunnel.
4. Every packet/request is encapsulated and sent over the single encrypted TCP connection to the server, which checks it against the firewall, applies the rate limiter, forwards it out to the internet, and relays the response back the same way — while accounting usage against the user's quota in real time.
5. An admin (or the user themself) can watch and steer all of this live from a browser, at any point — no need to touch the terminal running the tunnel.

---

## ⚙️ Requirements

- Linux (tested on **Ubuntu**) — needed for `TUN`/`TAP`, `iproute2`, and `iptables` support.
- **`root` privileges** — required to create TUN interfaces and modify routing tables.
- **Python 3.x**
- For the control plane only: `flask` and `pyjwt` (`pip install -r requirements.txt`) — the tunnel itself (`client.py`) needs nothing beyond the standard library.

---

## 🚀 Getting Started

### 1. On the server

```bash
sudo pip3 install -r requirements.txt --break-system-packages   # one-time, control plane deps
sudo python3 server.py
```

This brings up `tun0`, enables IP forwarding, configures NAT, initializes the SQLite database (seeding a default `admin` account), and starts listening for client connections **and** the web panel on port `8080`.

### 2. On the client — pick a mode

**Full-tunnel:**
```bash
sudo python3 client.py --mode tun
```

**SOCKS5 proxy:**
```bash
sudo python3 client.py --mode proxy
```
Then point any SOCKS5-aware app at `127.0.0.1:1080`, e.g.:
```bash
curl --socks5 127.0.0.1:1080 https://example.com
```

### 3. Open the web panel

From any browser on the same network as the server:

```
http://<server-ip>:8080
```

Default login: `admin` / `ChangeMeAdmin123` — change it from the panel after the first login.

---

## 🧪 Testing

The project ships with **161 automated tests** (`pytest`) covering every
module whose logic doesn't strictly require `root` / a real Linux `TUN`
device / real `iptables` — i.e. everything *except* the literal act of
touching the kernel network stack, which is verified manually instead
(see [Proof of Work](#-proof-of-work--testing--verification) above).

```bash
pip install -r requirements.txt --break-system-packages
pip install -r requirements-dev.txt --break-system-packages
pytest
```

| Layer | Covered by |
|---|---|
| Framing / encryption (`protocol.py`, `cipher.py`) | Real connected sockets (`socket.socketpair()`), no mocking — partial-read reassembly, frame typing, control-vs-data disambiguation |
| SOCKS5 handshake (`proxy_server.py`, `proxy_client.py`) | Byte-for-byte RFC 1928 handshake tests, full relay end-to-end with a fake upstream |
| AAA / accounting (`database.py`) | Real SQLite against a throwaway temp file per test — password hashing/salting, quota exhaustion, SQL-injection resistance |
| Firewall (`firewall.py`) | Wildcard matching, user-scope-overrides-global priority, default-accept |
| DNS sniffing (`dns_sniffer.py`) | Hand-built raw DNS packets, including RFC 1035 name-compression pointers |
| Rate limiting (`rate_limiter.py`) | Token-bucket math against a fake clock (deterministic, no real `sleep`) |
| Server core (`server.py`) | `VirtualIPPool` (incl. a concurrent-thread race-condition check), connection table, IP-header parsing, session lifecycle, live rate-limit updates, `_authenticate` |
| Web panel (`webapp.py`, `webapp_auth.py`) | Every route via Flask's test client — cookie flags, role-based access control, stale-JWT-vs-fresh-DB-state |
| `TUN`/routing (`tun_manager.py`, `routing.py`) | `ioctl`/`ifreq` struct layout and `ip`/`iptables` command sequencing, with the actual system calls mocked out |

See [`tests/README.md`](tests/README.md) for the full breakdown and the
reasoning behind what's deliberately left to manual VM testing.

---

## 🔒 Transport Layer & Security Design

Since `TCP` is a **byte stream** with no built-in message boundaries, the protocol layer on top of it had to be designed manually to know where one packet ends and the next begins. This implementation handles:

- 📏 **Length-prefixing** — every message declares its size before the payload, so the receiver knows exactly how many bytes to read.
- ✂️ **Message boundary detection** — start/end of each logical packet is tracked explicitly, preventing multiple packets from blurring together in the stream.
- 🧩 **Partial-read handling** — the receiver correctly reassembles messages even when TCP delivers them in fragments across multiple `recv()` calls.
- 🔐 **End-to-End Encryption** — every packet is encrypted by the client *before* it touches the socket, and only decrypted by the server on the other end (and vice-versa for responses). Raw, unencrypted application data is **never** placed directly on the wire.
- 🏷️ **Frame typing** — every encrypted frame carries a one-byte tag (`CONTROL` vs `DATA`) so authentication messages, admin actions (like a forced disconnect), and quota notices can never be confused with an actual tunneled packet, even mid-session.

## 🖥️ Server Responsibilities

Beyond just forwarding packets, the server actively manages the whole tunnel lifecycle:

- 👥 **Live client monitoring** — tracks how many clients are connected in real time, updating on every connect/disconnect.
- 🗂️ **Port mapping table** — maintains a table of active connections (source port, destination port, owning client) so responses are routed back to the correct client without collisions.
- 🔑 **Client authentication** — validates each client against the SQLite user database before granting it a virtual IP and tunnel access, and rejects blocked or quota-exhausted accounts.
- 🌐 **NAT / Masquerading** — rewrites outgoing packets to use the server's own IP before sending them to their real destination, then reverses the process for the return trip.
- 🚦 **Rate limiting & quota enforcement** — every packet is checked against the user's token bucket and remaining quota before it's forwarded.
- 🧱 **Firewall enforcement** — every packet's destination is checked against live firewall rules before it leaves the server.

---

---

## 🚧 Firewall Bypass Test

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

## 🔬 Proof of Work — Testing & Verification

All tests below were run in an isolated lab environment: two Ubuntu VMs (**Server** `192.168.56.101` and **Client** `192.168.56.102`) on a VirtualBox **Host-Only** network, with Wireshark capturing on the host's `Host-Only` adapter for independent, tamper-proof verification.

### 🛠️ Test 1 — Full-Tunnel Mode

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

### 🌐 Test 2 — SOCKS5 Proxy Mode

**Goal:** prove that individual applications (here, Firefox) can be selectively tunneled via SOCKS5, that the server correctly proxies and logs each destination, and that no plaintext HTTP/DNS ever hits the physical network.

**① Client: starting the proxy**

The client is launched in proxy mode, opening a local SOCKS5 listener on `127.0.0.1:1080`.

![Client starting SOCKS5 proxy mode](images/client_proxy_startup.png)

**② Client: browsing through the proxy**

Firefox — pre-configured to use `127.0.0.1:1080` as its SOCKS5 proxy, with *"Proxy DNS when using SOCKS v5"* enabled — successfully loads `example.com` with zero direct internet access on the VM.

![Firefox loading a page through the local SOCKS5 proxy](images/client_firefox_proxy.png)

**③ Server: live proxy logs**

The server's log stream shows each SOCKS5 connection being accepted from the `student` client and forwarded to its real destination in real time — including the page itself and background requests like Mozilla's telemetry/settings/push endpoints.

![Server logging live SOCKS5 connections and destinations](images/server_proxy_logs.png)

**④ Independent verification with Wireshark**

Despite a full webpage loading in the client's browser, capturing on the physical Host-Only adapter shows **no plaintext HTTP or DNS packets whatsoever** — only the same encapsulated, encrypted TCP stream to the server. This is the strongest evidence the proxy mode is doing real traffic tunneling and not just local forwarding.

![Wireshark showing no plaintext HTTP/DNS despite active browsing](images/wireshark_proxy_traffic.png)

✅ **Result:** application-level traffic was selectively and transparently tunneled, correctly proxied and logged server-side, and fully invisible to network-level inspection.

---

### 🔐 Test 3 — Control Plane: AAA, Live Rate Limiting & Admin Actions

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

## 📋 Summary of Evidence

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
| Automated logic tests | Every framing/AAA/firewall/rate-limit/SOCKS5/web-panel code path holds up under 161 automated tests, incl. concurrency & SQL-injection checks | `pytest` — see [Testing](#-testing) above |

---

## 📁 Project Structure

```
.
├── server.py              # VPN/Proxy server — TUN setup, IP forwarding, NAT, AAA, accounting, control-message handling
├── client.py               # VPN/Proxy client — TUN mode & SOCKS5 proxy mode, control-message handling
├── protocol.py              # Length-prefixed, encrypted, typed (CONTROL/DATA) framing over TCP
├── cipher.py                 # Full-byte-range Caesar cipher
├── config.py                  # All tunable settings — network, DB, quota, rate limit, JWT, web panel
├── routing.py                  # Client-side routing table manipulation for Full-Tunnel mode
├── tun_manager.py                # Linux TUN interface creation via ioctl (Linux-only, guarded import)
├── proxy_server.py                # Server-side SOCKS5 handling, firewall + accounting per proxied connection
├── proxy_client.py                  # Client-side local SOCKS5 listener
│
├── database.py                       # SQLite data-access layer — users, sessions, traffic log, firewall rules, quota requests
├── rate_limiter.py                     # Token-bucket rate limiter (blocking + non-blocking variants)
├── firewall.py                          # Firewall rule matching engine
├── dns_sniffer.py                        # Passive DNS response parsing for domain detection in TUN mode
│
├── webapp.py                              # Flask app — every admin/portal route
├── webapp_auth.py                          # JWT-based session auth for the web panel
├── requirements.txt                         # flask, pyjwt
├── requirements-dev.txt                      # pytest (test-only, kept separate from runtime deps)
├── pytest.ini                                 # pytest config — run `pytest` from repo root
├── static/style.css                            # Web panel design system
├── templates/                                   # Web panel HTML (login, admin pages, user portal)
│
├── tests/                                        # 161 automated tests — see tests/README.md
│   ├── conftest.py                                 # shared fixtures (fresh temp DB, connected socket pairs)
│   ├── test_cipher.py
│   ├── test_protocol.py
│   ├── test_rate_limiter.py
│   ├── test_database.py
│   ├── test_firewall.py
│   ├── test_dns_sniffer.py
│   ├── test_server_core.py
│   ├── test_proxy_server.py
│   ├── test_proxy_client.py
│   ├── test_tun_manager.py
│   ├── test_routing.py
│   └── test_webapp.py
│
└── images/                                         # Screenshots referenced in this README
```

---

## 🗺️ Roadmap / Ideas

- [x] ~~Configurable server port & client credentials via `.env`/config file~~ → SQLite-backed user accounts + `config.py`
- [x] ~~Multi-client session tracking~~ → full AAA + live admin dashboard
- [x] ~~Automated test suite~~ → 161 `pytest` tests across every non-root-dependent module
- [ ] Man-in-the-Middle attack demonstration (plaintext HTTP vs. HTTPS)
- [ ] Advanced firewall rules (domain filtering, application-layer protocol filtering)
- [ ] UDP support alongside TCP tunneling
- [ ] Optional compression before encryption
- [ ] systemd service files for persistent server deployment
- [ ] CSRF token on web-panel forms (currently relying on `SameSite=Lax` + `HttpOnly` cookies only)

---

## 📄 License

This project was built for educational purposes as part of a networking/security coursework submission — every network and security layer implemented from scratch, with no VPN frameworks involved; the control-plane web panel uses standard, well-known tools (Flask, SQLite, JWT) the way a real service would. Feel free to fork and extend it.

---

<div align="center">

### ⭐ If this project helped you or you just think it's cool, consider giving it a star!

**It really helps and keeps this kind of from-scratch, no-shortcuts project going 🙌**

<br/>

Made with 🐍 Python, 🔧 raw sockets, 🗄️ SQLite, and way too much `tcpdump`

</div>
