# Test suite

161 tests covering every module that doesn't require `root` / a real
Linux `TUN` device / real `iptables` access. Run from the **repo root**
(not from inside `tests/`):

```bash
pip install -r requirements.txt --break-system-packages
pip install -r requirements-dev.txt --break-system-packages
pytest
```

Or with coverage (if you also `pip install pytest-cov`):

```bash
pytest --cov=. --cov-report=term-missing
```

## What's covered

| File | What's tested |
|---|---|
| `test_cipher.py` | Caesar-cipher roundtrip over all 256 byte values |
| `test_protocol.py` | Length-prefix framing, partial-read reassembly, CONTROL vs DATA frame typing, `FrameStreamReader` |
| `test_rate_limiter.py` | Token-bucket refill math, `consume` (blocking) vs `consume_or_drop` (policing), `_UnlimitedBucket` |
| `test_database.py` | Password hashing/salting, quota accounting & exhaustion, sessions, traffic log, firewall rule storage, SQL-injection resistance |
| `test_firewall.py` | Wildcard matching, user-scope-overrides-global priority, default-accept |
| `test_dns_sniffer.py` | Hand-built raw DNS packets, including DNS name compression (RFC 1035 pointers) |
| `test_server_core.py` | `VirtualIPPool` (incl. concurrent-thread race check), `ConnectionTable`, `_parse_ip_header`, session register/unregister/kick, live rate-limit updates, `_authenticate`, NAT/IP-forwarding command construction |
| `test_proxy_server.py` | Server-side SOCKS5 handshake (RFC 1928) byte-for-byte, firewall enforcement in proxy mode, upstream-connect-failure handling |
| `test_proxy_client.py` | Client-side relay helpers, half-close behaviour, control-message handling mid-relay |
| `test_tun_manager.py` | `ioctl`/`ifreq` struct construction, `ip` command sequencing — with `os`/`fcntl`/`subprocess` mocked |
| `test_routing.py` | Default-route parsing, tunnel route apply/revert command sequencing — with `subprocess` mocked |
| `test_webapp.py` | Login/logout, cookie flags (`HttpOnly`, `SameSite=Lax`), role-based access control, stale-JWT-vs-fresh-DB-state, every admin/portal POST route |

## What's deliberately *not* here

Anything that only means something on a real Linux box with `root` and
a real network — actually creating `/dev/net/tun`, actually flipping
`net.ipv4.ip_forward`, actually adding `iptables` rules, actually
rewriting the live routing table, actually intercepting OS traffic end
to end. Those are **integration-level, environment-dependent behaviors**
that a unit test faking them would just be testing the mock, not the
system. They're already verified manually, with evidence (screenshots +
Wireshark captures), in the main [README](../README.md#-proof-of-work--testing--verification).

What *is* unit-tested from those modules is the **logic**: the exact
`ioctl`/`ifreq` byte layout, the exact `ip`/`iptables` command sequence
and idempotency checks — with the system calls mocked out. That's the
part that can silently regress without anyone noticing on a VM; the
system-level behavior itself is straightforward to eyeball-verify once
the command is correct.

## A note on test isolation

Every test that touches the database uses the `fresh_db` fixture
(see `conftest.py`), which points `config.DB_PATH` at a throwaway
temp file for the duration of that one test. Nothing ever touches your
real `vpn_service.db`, and tests don't interfere with each other.
