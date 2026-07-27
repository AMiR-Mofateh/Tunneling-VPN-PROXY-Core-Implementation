# 🛡️ Python Secure VPN & Proxy Tunnel

![Python](https://img.shields.io/badge/Python-3.x-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Linux%20(Ubuntu)-orange.svg)
![Network](https://img.shields.io/badge/Network-TUN%20%7C%20SOCKS5-success.svg)
![Status](https://img.shields.io/badge/Status-Tested%20%26%20Working-brightgreen.svg)

A from-scratch implementation of a Virtual Private Network (VPN) and Proxy server in Python. This project encapsulates network traffic to create a secure, encrypted tunnel between a client and a server — no third-party VPN software, no black boxes.

It runs in two distinct modes, both built on top of the Linux `TUN` virtual network interface and raw sockets:

- **🌍 Full-Tunnel Mode (`--mode tun`)** — routes **all** OS-level traffic through the server, exactly like a commercial VPN.
- **🧦 Application-Level Proxy Mode (`--mode proxy`)** — spins up a local **SOCKS5** proxy so you can selectively tunnel individual applications (e.g. just your browser) without touching the rest of your system's routing.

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

This project was built for educational purposes as part of a networking/security coursework submission. Feel free to fork and extend it.
