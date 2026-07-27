<div align="center">

# 🛡️ Secure VPN & Proxy Tunnel

### 🔐 A from-scratch, userspace VPN & SOCKS5 proxy — built directly on raw TCP sockets and Linux `TUN`, with zero third-party VPN libraries.

<br/>

[![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)](#)
[![Platform](https://img.shields.io/badge/Platform-Linux%20(Ubuntu)-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)](#)
[![Network](https://img.shields.io/badge/Network-TUN%20%7C%20SOCKS5-2496ED?style=for-the-badge&logo=wireshark&logoColor=white)](#)
[![Security](https://img.shields.io/badge/Encryption-End--to--End-6f42c1?style=for-the-badge&logo=letsencrypt&logoColor=white)](#)
[![Status](https://img.shields.io/badge/Status-Tested%20%26%20Verified-2ea043?style=for-the-badge&logo=checkmarx&logoColor=white)](#)

<br/>

**No OpenVPN. No WireGuard. No IPsec. Just raw sockets, `TUN`, and hand-rolled encryption —
built entirely in userspace from the ground up.**

</div>

---

## 📖 Overview

This project implements a **Secure Tunneling Service** — the same core idea behind commercial VPNs — completely from scratch in Python, with **no pre-built VPN frameworks or protocols** allowed. Every layer was implemented manually: raw `TCP` socket programming, custom message framing over the TCP byte stream, `TUN` virtual interface management, End-to-End encryption, and server-side `NAT`/routing.

It runs in two distinct modes, both built on top of the Linux `TUN` virtual network interface and raw sockets:

| Mode | What it does |
|---|---|
| 🌍 **Full-Tunnel** (`--mode tun`) | Routes **all** OS-level `IP` traffic through the server — exactly like a commercial VPN |
| 🧦 **SOCKS5 Proxy** (`--mode proxy`) | Runs a local SOCKS5 proxy so individual apps (e.g. just the browser) can be tunneled selectively |

> 💡 The system was verified to intercept traffic transparently at the network interface level — **no manual proxy configuration required** in the OS or browser for TUN mode — and to keep working correctly through NAT/firewall-restricted destinations (see [Firewall Bypass Test](#-firewall-bypass-test)).

---

## 🚫 Built With Zero Shortcuts

Per the project constraints, **no ready-made VPN tools, protocols, or OS-level VPN configs were used anywhere in this implementation.** Specifically excluded:

| ❌ Not used | ✅ Used instead |
|---|---|
| OpenVPN / WireGuard / IPsec | Hand-written `TCP` socket client/server |
| OS VPN configs / services | Manually managed `TUN` interface (userspace) |
| Any pre-built tunneling library | Custom encryption + custom packet framing |

Everything — tunnel creation, data transfer, packet management, encryption, and NAT — runs as **userspace code written for this project**, on top of nothing but the standard `socket` and `TUN`/`TAP` kernel interfaces.

---

## ✨ Features

- **🔌 TUN Mode** — Creates a virtual `tun0` interface on both ends and transparently forwards every IP packet between client and server.
- **🧦 SOCKS5 Proxy Mode** — Implements the SOCKS5 protocol locally (`127.0.0.1:1080`) so any SOCKS-aware app can tunnel through the server, DNS included.
- **🔐 Encapsulated & Encrypted Transport** — All application-layer traffic (HTTP, DNS, ICMP, etc.) is wrapped inside a single encrypted TCP stream between client and server, so nothing leaks in plaintext on the wire.
- **🔁 Automatic IP Forwarding & NAT** — The server auto-configures `iptables` MASQUERADE rules and enables kernel IP forwarding so the client gets real internet access through it.
- **👥 Multi-Client Ready** — The server authenticates clients, hands out virtual IPs from a private pool (`10.8.0.0/24`), and tracks connected sessions live.
- **📊 Live Session Logging** — Real-time server-side logs for every client connect/disconnect and every proxied destination.

---

## 🧠 How It Works (Architecture)

```
┌──────────────────┐        Encrypted TCP Tunnel        ┌──────────────────┐
│      CLIENT       │ ◄─────────(port 4444)────────────► │       SERVER       │
│                    │                                    │                    │
│  tun0: 10.8.0.2    │                                    │  tun0: 10.8.0.1    │
│  (all OS traffic   │        raw IP packets in/out       │  IP Forwarding: ON │
│   or SOCKS5:1080)  │                                    │  iptables NAT/MASQ │
└──────────────────┘                                    └──────────┬─────────┘
                                                                     │
                                                                     ▼
                                                              🌐 Real Internet
```

1. The **server** brings up a `tun0` interface, enables IP forwarding, and sets up NAT so anything arriving on `tun0` can reach the real internet and come back.
2. The **client** connects over a TCP control/data channel, authenticates, and receives a virtual IP from the server's pool.
3. Depending on the mode:
   - **TUN mode** — the client also brings up its own `tun0` and rewrites its routing table so the OS sends traffic through the tunnel instead of the physical NIC.
   - **Proxy mode** — the client instead exposes a local SOCKS5 listener; only apps explicitly pointed at `127.0.0.1:1080` go through the tunnel.
4. Every packet/request is encapsulated and sent over the single encrypted TCP connection to the server, which unwraps it, forwards it out to the internet, and relays the response back the same way.

---

## ⚙️ Requirements

- Linux (tested on **Ubuntu**) — needed for `TUN`/`TAP`, `iproute2`, and `iptables` support.
- **`root` privileges** — required to create TUN interfaces and modify routing tables.
- **Python 3.x**

---

## 🚀 Getting Started

### 1. On the server

```bash
sudo python3 server.py
```

This brings up `tun0`, enables IP forwarding, configures NAT, and starts listening for client connections.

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

---

## 🔒 Transport Layer & Security Design

Since `TCP` is a **byte stream** with no built-in message boundaries, the protocol layer on top of it had to be designed manually to know where one packet ends and the next begins. This implementation handles:

- 📏 **Length-prefixing** — every message declares its size before the payload, so the receiver knows exactly how many bytes to read.
- ✂️ **Message boundary detection** — start/end of each logical packet is tracked explicitly, preventing multiple packets from blurring together in the stream.
- 🧩 **Partial-read handling** — the receiver correctly reassembles messages even when TCP delivers them in fragments across multiple `recv()` calls.
- 🔐 **End-to-End Encryption** — every packet is encrypted by the client *before* it touches the socket, and only decrypted by the server on the other end (and vice-versa for responses). Raw, unencrypted application data is **never** placed directly on the wire.

## 🖥️ Server Responsibilities

Beyond just forwarding packets, the server actively manages the whole tunnel lifecycle:

- 👥 **Live client monitoring** — tracks how many clients are connected in real time, updating on every connect/disconnect.
- 🗂️ **Port mapping table** — maintains a table of active connections (source port, destination port, owning client) so responses are routed back to the correct client without collisions.
- 🔑 **Client authentication** — validates each client before granting it a virtual IP and tunnel access.
- 🌐 **NAT / Masquerading** — rewrites outgoing packets to use the server's own IP before sending them to their real destination, then reverses the process for the return trip.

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

## 📋 Summary of Evidence

| Test | What was proven | Verified via |
|---|---|---|
| Full-Tunnel Mode | All OS traffic (ICMP) routed via `tun0` through the server | Client ping success + server `tcpdump` + Wireshark |
| SOCKS5 Proxy Mode | Selective app-level traffic proxied & logged correctly | Firefox browsing + server logs + Wireshark |
| Traffic Confidentiality | No plaintext HTTP/DNS/ICMP visible on the physical network in either mode | Wireshark capture on Host-Only adapter, filtered to server IP |

---

## 📁 Project Structure

```
.
├── server.py       # VPN/Proxy server — TUN setup, IP forwarding, NAT, SOCKS5 handling, client auth
├── client.py       # VPN/Proxy client — TUN mode & SOCKS5 proxy mode
└── images/         # Screenshots referenced in this README
```

---

## 🗺️ Roadmap / Ideas

- [ ] Configurable server port & client credentials via `.env`/config file
- [ ] UDP support alongside TCP tunneling
- [ ] Optional compression before encryption
- [ ] systemd service files for persistent server deployment

---

## 📄 License

This project was built for educational purposes as part of a networking/security coursework submission — every network and security layer implemented from scratch, with no VPN frameworks involved. Feel free to fork and extend it.

---

<div align="center">

### ⭐ If this project helped you or you just think it's cool, consider giving it a star!

**It really helps and keeps this kind of from-scratch, no-shortcuts project going 🙌**

<br/>

Made with 🐍 Python, 🔧 raw sockets, and way too much `tcpdump`

</div>
