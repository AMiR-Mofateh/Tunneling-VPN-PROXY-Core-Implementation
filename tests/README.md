# Test suite

**303 tests** on Linux (293 on Windows/macOS, where the Linux-only `tun_manager`
module is skipped as a whole). Run them from the **repo root** (not from inside
`tests/`):

```bash
pip install -r requirements-dev.txt
pytest
```

Or with coverage (if you also `pip install pytest-cov`):

```bash
pytest --cov=. --cov-report=term-missing
```

CI runs the suite on Ubuntu with Python 3.9, 3.10, 3.12 and 3.14 and on Windows
with Python 3.13, then runs the real tunnel end to end (see below).

## What's covered

### Data plane

| File | Tests | What's tested |
|---|---:|---|
| `test_crypto.py` | 19 | HKDF against the RFC 5869 test vector, the encrypt-then-MAC record seal, Diffie-Hellman helpers and their range checks |
| `test_secure_channel.py` | 18 | v2 handshake over real sockets, wrong PSK, version mismatch, no plaintext on the wire, tamper and replay detection, oversized length prefix, legacy-client policy, fragmentation and reassembly limits, heartbeat and RTT |
| `test_protocol.py` | 12 | Length-prefix framing, partial reads, CONTROL vs DATA frames, `FrameStreamReader` (v1 wire format kept for legacy clients) |
| `test_cipher.py` | 5 | Legacy Caesar suite roundtrip over all 256 byte values |
| `test_mux.py` | 6 | Many streams on one tunnel, flow control with a tiny window, resets, refusals, stream limit, tunnel teardown |
| `test_proxy_server.py` | 11 | Server-side SOCKS5 (RFC 1928) byte for byte, firewall enforcement, upstream failures |
| `test_proxy_client.py` | 5 | Client relay helpers, half-close, control messages mid-relay |
| `test_rate_limiter.py` | 17 | Token-bucket math on a fake clock, live limited ⇄ unlimited switching, oversized chunks |
| `test_dns_sniffer.py` | 12 | Hand-built DNS answers including RFC 1035 name compression |
| `test_routing.py` | 15 | Default-route parsing, server-route pinning, apply/revert command sequence (`subprocess` mocked) |
| `test_tun_manager.py` | 10 | `ioctl`/`ifreq` layout and `ip` command sequence (Linux only; `os`/`fcntl`/`subprocess` mocked) |

### Server and control plane

| File | Tests | What's tested |
|---|---:|---|
| `test_server_integration.py` | 10 | The whole server path in-process over real sockets: handshake → login → multiplexed stream → real upstream → accounting, traffic log, firewall, kick (also when the client ignores it), lockout, block-disconnects, start-up warnings |
| `test_server_core.py` | 27 | `VirtualIPPool` (incl. a thread race), connection table, IP header parsing, session lifecycle, live rate-limit updates, `_authenticate`, NAT command construction |
| `test_accounting.py` | 7 | Batched usage counters, exact quota crossing, revocation callbacks, flow-log batching |
| `test_metrics_and_guard.py` | 8 | Live rates for the dashboard, brute-force lockout windows |
| `test_load_balancer_and_client.py` | 9 | Least-load + round-robin selection, unreachable backends, a live balancer over TCP, endpoint resolution, backoff |
| `test_database.py` | 19 | Password hashing, quotas, sessions, traffic log, firewall rules, SQL-injection resistance |
| `test_database_v2.py` | 8 | In-place migration of a v1 database file, events feed, atomic batch accounting, stale-session cleanup, traffic queries |
| `test_firewall.py` | 10 | v1 rule semantics: wildcards, user scope beats global, default accept |
| `test_firewall_v2.py` | 8 | CIDR blocks, port ranges, domain rules, `explain()`, cache invalidation |
| `test_webapp.py` | 30 | Login/logout, cookie flags, role-based access, stale JWT vs fresh DB state, every admin/portal form |
| `test_webapp_v2.py` | 37 | CSRF, security headers, login lockout, every page with real data, JSON APIs, packet tracer, CSV export, rule validation, user deletion, per-installation secret, quiet access log |

## The real tunnel, end to end

Unit tests cannot prove that packets really flow through a kernel `tun0`.
[`tools/e2e_tunnel.sh`](../tools/e2e_tunnel.sh) does, on one Linux machine
with root (CI runs it on every push):

* the server runs with a real `tun0` and NAT; the client runs in a network
  namespace that only has a veth link to the server and **no default route**;
* checks: no internet without the tunnel → AEAD handshake and client `tun0`
  → ICMP, HTTP and DNS + HTTPS through the tunnel → live API shows the session,
  the cipher and reassembled fragments → traffic log has the destinations and
  the sniffed domain → an admin kick reaches the client, which restores its
  routes → a multiplexed proxy client works and is registered as `PROXY·MUX`.

```bash
sudo bash tools/e2e_tunnel.sh
```

## What's still manual

The original v1 lab checks — two VirtualBox VMs, Wireshark on the host-only
adapter, a third VM behind a firewall — are documented with screenshots in the
main [README](../README.md#-v10-screenshots--original-release-lab-vms). The
v2 end-to-end test covers the same data path automatically, but it has not
been repeated on that VirtualBox lab.

## A note on test isolation

Every test that touches the database uses the `fresh_db` fixture
(see `conftest.py`), which points `config.DB_PATH` at a throwaway temp file
for the duration of that one test. Nothing ever touches your real
`vpn_service.db`, and tests don't interfere with each other. Network tests
use `socket.socketpair()` or ephemeral localhost ports.
