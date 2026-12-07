# Aurora tunnel protocol — v2

This is the wire protocol spoken between `client.py` and `server.py` since
release 2.0.0 ("Aurora"). Everything is implemented with the Python standard
library (`socket`, `hashlib`, `hmac`, `secrets`) in
[`protocol.py`](../protocol.py), [`cipher.py`](../cipher.py) and
[`mux.py`](../mux.py).

> **Status: educational.** The construction follows well-known patterns
> (ephemeral Diffie-Hellman, HKDF, encrypt-then-MAC, sequence numbers), but it
> is a course project that has not been reviewed by cryptographers. Use
> WireGuard or OpenVPN for real-world privacy. See [Limitations](#limitations).

---

## 1. Layers

```
 ┌──────────────────────────────────────────────────────────────┐
 │ application   IP packets (TUN mode) · SOCKS5 streams (proxy)  │
 ├──────────────────────────────────────────────────────────────┤
 │ mux           stream id + OPEN/REPLY/DATA/FIN/RESET/WINDOW    │  proxy mode only
 ├──────────────────────────────────────────────────────────────┤
 │ frames        CONTROL · DATA · FRAGMENT · PING · PONG         │
 ├──────────────────────────────────────────────────────────────┤
 │ records       length prefix + AEAD (encrypt-then-MAC, seq no) │
 ├──────────────────────────────────────────────────────────────┤
 │ TCP           one connection per client, port 4444            │
 └──────────────────────────────────────────────────────────────┘
```

## 2. Handshake

The first four bytes a v2 client sends are the magic `AUR2`. Read as a v1
length prefix those bytes would announce a ~1 GB frame, which no v1 client
ever sends — so one server port can tell v1 and v2 clients apart. v1 clients
are refused with `auth_fail / legacy_cipher_disabled` unless the server runs
with `VPN_ALLOW_LEGACY_CLIENTS=1`.

Handshake messages are cleartext, each prefixed with a 4-byte big-endian length:

```
C → S   "AUR2" ‖ len ‖ ClientHello  {"v":2, "suite":"aead", "pub":<hex>, "nonce":<16 B hex>,
                                     "features":["heartbeat","fragment","mux"], "agent":"aurora-client/2.0.0"}
S → C   len ‖ ServerHello           {"v":2, "suite":"aead", "pub":<hex>, "nonce":<16 B hex>,
                                     "features":[agreed subset], "agent":"aurora-server/2.0.0"}
S → C   len ‖ HMAC-SHA256(confirm, "aurora/2 proof\0" ‖ "server")
C → S   len ‖ HMAC-SHA256(confirm, "aurora/2 proof\0" ‖ "client")
```

A version or suite mismatch is answered with `{"error": "..."}` instead of a
ServerHello. Proofs are compared in constant time; a wrong PSK (or a
man-in-the-middle who does not know it) fails here, before any user
credentials are sent.

### Key exchange and key schedule

```
group        RFC 3526 group 14 (2048-bit MODP), g = 2, 256-bit ephemeral exponents
checks       2 ≤ peer_pub ≤ p − 2, shared secret ∉ {1, p − 1}
transcript   T   = SHA-256("AUR2" ‖ ClientHello ‖ ServerHello)
psk_key      K   = SHA-256("aurora/psk\0" ‖ PSK)
prk              = HKDF-Extract(salt = client_nonce ‖ server_nonce, ikm = DH_secret ‖ K)
record keys      = HKDF-Expand(prk, "aurora/2 record keys\0" ‖ T, 128)
                   → c2s_enc ‖ c2s_mac ‖ s2c_enc ‖ s2c_mac          (32 bytes each)
confirm          = HKDF-Expand(prk, "aurora/2 confirm\0" ‖ T, 32)
fingerprint      = first 16 hex digits of SHA-256(c2s_mac ‖ s2c_mac), shown as xxxx:xxxx:xxxx:xxxx
```

Fresh DH values per connection give forward secrecy: recording the traffic
and later learning the PSK does not reveal old sessions. The fingerprint is
printed by the client and shown on the panel's session card, so both ends can
be compared by eye.

## 3. Records

Every frame after the handshake is one record:

```
record     = length (u32, big-endian) ‖ body                  length ≤ 1 MiB + 64
body       = ciphertext ‖ tag                                  tag = 16 bytes
plaintext  = frame_type (u8) ‖ payload
keystream  = SHAKE-256("aurora/ks\0" ‖ enc_key ‖ seq(u64))     as long as the plaintext
ciphertext = plaintext XOR keystream
tag        = BLAKE2b-128(key = mac_key, person = "aurora/mac", seq(u64) ‖ len(u32) ‖ ciphertext)
```

Each direction keeps its own 64-bit sequence number, starting at 0, which is
never sent: the receiver uses the number it expects. A replayed, dropped,
reordered or modified record therefore fails the MAC check (constant-time
comparison) and the connection is closed. Because the sequence number is part
of the keystream input, no keystream is ever reused within a session.

The legacy `caesar` suite (v1) uses the same length prefix with a byte-shift
"cipher" and no tag; it is kept only for comparisons and for old clients.

## 4. Frame types

| Type | Name | Payload |
|---|---|---|
| `0x01` | CONTROL | UTF-8 JSON control message (section 7) |
| `0x02` | DATA | one IP packet (TUN mode) or a chunk of a TCP stream (legacy proxy mode) |
| `0x03` | FRAGMENT | `msg_id u32 ‖ index u16 ‖ count u16 ‖ piece` |
| `0x04` | PING | sender's monotonic clock, 8-byte float |
| `0x05` | PONG | the PING payload echoed back |
| `0x10`–`0x15` | stream frames | multiplexed proxy streams (section 6) |

## 5. Fragmentation and keep-alive

**Fragmentation.** A frame whose plaintext is larger than `FRAGMENT_SIZE`
(default 4096 bytes, `VPN_FRAGMENT_SIZE`, `0` disables it) is split into numbered
FRAGMENT records, each sealed separately with its own sequence number. The
receiver collects pieces per `msg_id` and hands the reassembled frame to the
layer above only when all `count` pieces are there. Limits protect the
receiver: at most 64 incomplete messages, at most 1 MiB per message, no
duplicate or out-of-range indexes, no nested fragments. TUN packets (MTU 1400)
fit in one record with the default size; the CI end-to-end test runs with
`VPN_FRAGMENT_SIZE=600` and checks the fragment counters on the live API.

**Heartbeat.** A client sends a PING after `HEARTBEAT_INTERVAL` (10 s) without
traffic; PINGs are answered automatically and the PONG yields a round-trip
time. The server pings every v2 session every 5 s so the panel shows a live RTT
per client. Either side declares the peer dead after `HEARTBEAT_TIMEOUT`
(35 s) of silence: the server closes the session (`timeout`), the client tears
the tunnel down and reconnects with exponential backoff (1, 2, 4 … 30 s, with
jitter). A loop that wakes up more than 5 s late means the machine was asleep;
both sides then allow a grace period instead of declaring the peer dead.

## 6. Multiplexing (proxy mode)

In v1 every connection a browser opened became a new TCP connection to the
server with a full login (200,000 PBKDF2 rounds). In v2 the proxy client logs
in once and carries every SOCKS5 connection as a stream inside the same tunnel.

| Type | Name | Direction | Payload after `stream_id u32` |
|---|---|---|---|
| `0x10` | OPEN | client → server | JSON `{"host": "...", "port": 443}` |
| `0x11` | REPLY | server → client | 1-byte SOCKS5 reply code (0 = connected) |
| `0x12` | DATA | both | stream bytes (≤ `MUX_CHUNK_SIZE`, 16 KiB) |
| `0x13` | FIN | both | — (half-close: the sender is done writing) |
| `0x14` | RESET | both | UTF-8 reason |
| `0x15` | WINDOW | both | `credit u32` |

* Client-opened stream ids are odd and increase by 2. The server refuses an
  OPEN (REPLY = general failure) while `MUX_MAX_STREAMS` (512) streams are open.
* **Flow control:** each stream starts with `MUX_INITIAL_WINDOW` (256 KiB) of
  send credit per direction. A writer blocks when its credit is used up; the
  reader returns credit with WINDOW frames once a quarter of the window has
  been consumed by the application. A peer that sends more than twice the
  window is reset. One slow consumer therefore never stalls the other streams
  or the single tunnel reader thread.
* The server checks the firewall, the quota and the user's speed cap for every
  stream, exactly as it does for TUN packets.

## 7. Control messages

| Message | Direction | Fields |
|---|---|---|
| `auth` | C → S | `username`, `password`, `mode` (`tun`/`proxy`), `mux`, `agent` |
| `auth_ok` | S → C | TUN: `assigned_ip`, `subnet_cidr`, `mtu` · proxy: `mux` · both: `session_id`, `server` |
| `auth_fail` | S → C | `reason`: `invalid_credentials`, `account_blocked`, `quota_exhausted`, `too_many_attempts` (+`retry_after`), `legacy_cipher_disabled`, `tun_mode_unavailable_on_server`, `server_full`, `invalid_mode` |
| `kick` | S → C | `reason` — the admin disconnected the session (client exits) |
| `quota_exceeded` | S → C | `reason` — the data quota ran out (client exits) |
| `timeout` | S → C | missed heartbeats (client reconnects) |
| `server_shutdown` | S → C | the server is stopping (client reconnects) |
| `bye` | C → S | clean client exit |

Credentials travel only inside the encrypted channel. Five failed logins from
one address within 5 minutes lock that address out for 60 s
(`VPN_AUTH_MAX_FAILURES`, `VPN_AUTH_FAILURE_WINDOW`, `VPN_AUTH_LOCKOUT_SECONDS`);
unknown usernames cost the same PBKDF2 work as known ones.

## 8. Load balancer

`load_balancer.py` speaks one JSON line each way over plain TCP (port 4443):

```
client → {"op": "pick", "agent": "aurora-client/2.0.0"}
lb     → {"server": "10.0.0.5", "port": 4444, "strategy": "least-load", "load": {...}}
```

It polls every backend's public `GET /api/health` and answers with the healthy
backend that has the lowest `online / capacity`, breaking ties round-robin. The
answer only names a server; the tunnel handshake still authenticates that
server with the PSK, so a spoofed answer cannot make a client trust an impostor.

## Limitations

* **Shared-secret authentication.** Anyone who knows the PSK can act as a
  server. Distribute it like a password and change the public default
  (`VPN_TUNNEL_PSK`); the server warns at start-up while the default is used.
* **Not audited, not constant-time everywhere.** Python's big-integer `pow()`
  is not constant-time, and the cipher construction is home-made from standard
  primitives. Treat it as a learning implementation.
* **TCP over TCP.** TUN mode carries IP packets over one TCP connection, which
  behaves badly on lossy links (retransmissions stack up). Real VPNs use UDP.
* **No IPv6, no UDP relay in proxy mode** (SOCKS5 `UDP ASSOCIATE`).
