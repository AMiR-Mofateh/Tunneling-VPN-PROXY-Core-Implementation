"""
Framing layer of the tunnel. TCP is a byte stream, so message boundaries,
typing, encryption, fragmentation and keep-alive all live here.

Wire format (both suites):  [4-byte big-endian length][record body]
    caesar (v1)  body = caesar(type || payload)
    aead   (v2)  body = SHAKE256-XOR(type || payload) || BLAKE2b-128 tag

Frame types (first plaintext byte):
    0x01 CONTROL    JSON control message (auth, kick, quota, ...)
    0x02 DATA       one tunneled IP packet (TUN) / chunk of a TCP stream (legacy proxy)
    0x03 FRAGMENT   piece of a larger frame: msg_id u32 | index u16 | count u16 | bytes
    0x04 PING       keep-alive probe (8-byte sender clock), answered automatically
    0x05 PONG       keep-alive answer, echoes the clock -> round-trip time
    0x10..0x15      multiplexed proxy streams (see mux.py)

v2 handshake (aead suite only, cleartext, length-prefixed):
    C -> S  b"AUR2" magic + ClientHello {v, suite, pub, nonce, features, agent}
    S -> C  ServerHello {v, suite, pub, nonce, features}
    S -> C  HMAC(confirm_key, "server")   proves the server knows the PSK
    C -> S  HMAC(confirm_key, "client")   proves the client knows the PSK
The magic decodes to ~1 GB as a v1 length prefix, which no v1 client can send,
so one server port can tell v1 and v2 clients apart.
"""
import hashlib
import hmac
import json
import secrets
import socket
import struct
import threading
import time
import weakref

import cipher
import config
from version import PROTOCOL_VERSION, __version__

MAGIC = b"AUR2"

_LENGTH_PREFIX_SIZE = 4

_FRAME_TYPE_CONTROL = FRAME_CONTROL = 0x01
_FRAME_TYPE_DATA = FRAME_DATA = 0x02
FRAME_FRAGMENT = 0x03
FRAME_PING = 0x04
FRAME_PONG = 0x05

FEATURES = ("heartbeat", "fragment", "mux")

_MAX_HELLO_SIZE = 4096
_MAX_PARTIAL_MESSAGES = 64
_MAX_MESSAGE_SIZE = 1024 * 1024


class ProtocolError(Exception):
    """کلاس پایه برای تمام خطاهای مربوط به لایه پروتکل"""


class ConnectionClosed(ProtocolError):
    """اتصال توسط طرف مقابل بسته شده است (پایان عادی یا غیرمنتظره)"""


class HandshakeError(ProtocolError):
    """The v2 key exchange failed (wrong PSK, version mismatch, MITM, malformed hello)."""


class ControlMessage(ProtocolError):
    """
    وقتی حلقه‌ی اصلی تونل (که منتظر یک فریم داده‌ست) به‌جاش یک پیام
    کنترلی از طرف مقابل دریافت کنه raise می‌شه - مثلاً وقتی سرور وسط یک
    نشست فعال به‌خاطر کیک شدن یا اتمام سهمیه یک پیام کنترلی می‌فرسته.
    """

    def __init__(self, message: dict):
        super().__init__(f"Control message received mid-stream: {message.get('type')}")
        self.message = message


class ChannelStats:
    """Live counters for one tunnel connection (shown on the dashboard)."""

    def __init__(self):
        now = time.monotonic()
        self.frames_sent = 0
        self.frames_received = 0
        self.bytes_sent = 0
        self.bytes_received = 0
        self.fragments_sent = 0
        self.fragments_received = 0
        self.messages_fragmented = 0
        self.messages_reassembled = 0
        self.pings_sent = 0
        self.pings_answered = 0
        self.pongs_received = 0
        self.rtt_ms = None
        self.handshake_ms = None
        self.last_sent = now
        self.last_received = now
        self.last_ping = 0.0

    def as_dict(self) -> dict:
        now = time.monotonic()
        return {
            "frames_sent": self.frames_sent,
            "frames_received": self.frames_received,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "fragments_sent": self.fragments_sent,
            "fragments_received": self.fragments_received,
            "messages_fragmented": self.messages_fragmented,
            "messages_reassembled": self.messages_reassembled,
            "pings_sent": self.pings_sent,
            "pings_answered": self.pings_answered,
            "pongs_received": self.pongs_received,
            "rtt_ms": None if self.rtt_ms is None else round(self.rtt_ms, 2),
            "handshake_ms": None if self.handshake_ms is None else round(self.handshake_ms, 2),
            "idle_seconds": round(now - max(self.last_sent, self.last_received), 1),
        }


class Channel:
    """
    One framed (and, for the aead suite, authenticated-encrypted) connection.
    Sends are serialized by a lock, so any thread may send; exactly one thread
    should receive.
    """

    def __init__(self, sock: socket.socket, suite: str = cipher.SUITE_CAESAR, keys: dict = None,
                 role: str = "client", fragment_size: int = None):
        self.sock = sock
        self.suite = suite
        self.role = role
        self.stats = ChannelStats()
        self.peer_features = frozenset()
        self.peer_agent = None
        self.fingerprint = None
        self.fragment_size = config.FRAGMENT_SIZE if fragment_size is None else fragment_size
        self._send_lock = threading.Lock()
        self._send_seq = 0
        self._recv_seq = 0
        self._next_message_id = 1
        self._partial = {}
        self._prefix = b""

        if suite == cipher.SUITE_AEAD:
            if keys is None:
                raise ValueError("the aead suite needs session keys")
            outbound, inbound = ("c2s", "s2c") if role == "client" else ("s2c", "c2s")
            self._tx_enc, self._tx_mac = keys[f"{outbound}_enc"], keys[f"{outbound}_mac"]
            self._rx_enc, self._rx_mac = keys[f"{inbound}_enc"], keys[f"{inbound}_mac"]
            self.fingerprint = cipher.fingerprint(keys)

    @property
    def secure(self) -> bool:
        return self.suite == cipher.SUITE_AEAD

    def describe(self) -> dict:
        return {
            "suite": self.suite,
            "suite_label": cipher.SUITE_DESCRIPTION.get(self.suite, self.suite),
            "secure": self.secure,
            "fingerprint": self.fingerprint,
            "features": sorted(self.peer_features),
            "fragment_size": self.fragment_size,
            "agent": self.peer_agent,
            **self.stats.as_dict(),
        }

    # -- record layer --------------------------------------------------------

    def _encode(self, plaintext: bytes) -> bytes:
        if self.secure:
            body = cipher.seal(self._tx_enc, self._tx_mac, self._send_seq, plaintext)
        else:
            body = cipher.encrypt(plaintext)
        self._send_seq += 1
        return body

    def _decode(self, body: bytes) -> bytes:
        if self.secure:
            try:
                plaintext = cipher.open_sealed(self._rx_enc, self._rx_mac, self._recv_seq, body)
            except cipher.IntegrityError as exc:
                raise ProtocolError(f"Integrity check failed: {exc}") from exc
        else:
            plaintext = cipher.decrypt(body)
        self._recv_seq += 1
        return plaintext

    def _write_record(self, plaintext: bytes) -> None:
        body = self._encode(plaintext)
        self.sock.sendall(struct.pack(">I", len(body)) + body)

    def _recv_exact(self, num_bytes: int) -> bytes:
        """
        از سوکت دقیقا انداره num_bytes بایت میخونه، حتی اگه داده تو چند تا
        بسته TCP اومده باشه (recv میتونه کمتر از مقدار درخواستی برگردونه).
        هیچ‌وقت بیشتر از نیاز نمی‌خونه، پس select() روی سوکت دقیق می‌مونه.
        """
        buffer = bytearray()
        if self._prefix:
            taken = self._prefix[:num_bytes]
            buffer += taken
            self._prefix = self._prefix[len(taken):]
        while len(buffer) < num_bytes:
            chunk = self.sock.recv(num_bytes - len(buffer))
            if not chunk:
                raise ConnectionClosed("The connection was closed by the other party.")
            buffer.extend(chunk)
        return bytes(buffer)

    def _read_record(self) -> bytes:
        (length,) = struct.unpack(">I", self._recv_exact(_LENGTH_PREFIX_SIZE))
        if length > config.MAX_RECORD_SIZE:
            raise ProtocolError(f"Record of {length} bytes exceeds the {config.MAX_RECORD_SIZE}-byte limit")
        return self._decode(self._recv_exact(length))

    # -- typed frames ----------------------------------------------------------

    def send(self, frame_type: int, payload: bytes = b"") -> None:
        plaintext = bytes([frame_type]) + payload
        with self._send_lock:
            limit = self.fragment_size
            if limit and len(plaintext) > limit:
                self._send_fragmented(plaintext, limit)
            else:
                self._write_record(plaintext)
            self.stats.frames_sent += 1
            self.stats.bytes_sent += len(payload)
            self.stats.last_sent = time.monotonic()

    def _send_fragmented(self, plaintext: bytes, limit: int) -> None:
        pieces = [plaintext[offset:offset + limit] for offset in range(0, len(plaintext), limit)]
        if len(pieces) > 0xFFFF:
            raise ProtocolError("Message too large to fragment")
        message_id = self._next_message_id
        self._next_message_id = (self._next_message_id % 0xFFFFFFFF) + 1
        for index, piece in enumerate(pieces):
            header = struct.pack(">BIHH", FRAME_FRAGMENT, message_id, index, len(pieces))
            self._write_record(header + piece)
        self.stats.fragments_sent += len(pieces)
        self.stats.messages_fragmented += 1

    def _accept_fragment(self, body: bytes):
        if len(body) < 8:
            raise ProtocolError("Truncated fragment header")
        message_id, index, count = struct.unpack(">IHH", body[:8])
        if count == 0 or index >= count:
            raise ProtocolError("Invalid fragment numbering")

        entry = self._partial.get(message_id)
        if entry is None:
            if len(self._partial) >= _MAX_PARTIAL_MESSAGES:
                raise ProtocolError("Too many incomplete fragmented messages")
            entry = self._partial[message_id] = {"count": count, "pieces": {}, "size": 0}
        if entry["count"] != count or index in entry["pieces"]:
            raise ProtocolError("Inconsistent or duplicate fragment")

        piece = body[8:]
        entry["pieces"][index] = piece
        entry["size"] += len(piece)
        if entry["size"] > _MAX_MESSAGE_SIZE:
            raise ProtocolError("Fragmented message too large")
        self.stats.fragments_received += 1

        if len(entry["pieces"]) < count:
            return None
        del self._partial[message_id]
        self.stats.messages_reassembled += 1
        return b"".join(entry["pieces"][position] for position in range(count))

    def recv_record(self):
        """
        Read exactly one record from the socket. Returns (frame_type, payload)
        for a complete application frame, or None when the record was handled
        internally (a fragment piece, a PING we answered, a PONG).
        """
        plaintext = self._read_record()
        self.stats.last_received = time.monotonic()
        if not plaintext:
            raise ProtocolError("Received an empty frame (missing frame-type byte).")

        frame_type = plaintext[0]
        if frame_type == FRAME_FRAGMENT:
            plaintext = self._accept_fragment(plaintext[1:])
            if plaintext is None:
                return None
            frame_type = plaintext[0]
            if frame_type == FRAME_FRAGMENT:
                raise ProtocolError("Nested fragment frame")

        if frame_type == FRAME_PING:
            self.send(FRAME_PONG, plaintext[1:9])
            self.stats.pings_answered += 1
            return None
        if frame_type == FRAME_PONG:
            self._record_pong(plaintext[1:])
            return None

        self.stats.frames_received += 1
        self.stats.bytes_received += len(plaintext) - 1
        return frame_type, plaintext[1:]

    def recv(self) -> tuple:
        """Blocking: next complete application frame as (frame_type, payload)."""
        while True:
            frame = self.recv_record()
            if frame is not None:
                return frame

    # -- keep-alive --------------------------------------------------------------

    def send_ping(self) -> None:
        self.stats.last_ping = time.monotonic()
        self.send(FRAME_PING, struct.pack(">d", time.monotonic()))
        self.stats.pings_sent += 1

    def heartbeat_due(self, interval: float) -> bool:
        now = time.monotonic()
        if now - self.stats.last_ping < interval:
            return False
        return now - self.stats.last_sent >= interval or now - self.stats.last_received >= interval

    def silence_seconds(self) -> float:
        return time.monotonic() - self.stats.last_received

    def _record_pong(self, payload: bytes) -> None:
        self.stats.pongs_received += 1
        if len(payload) >= 8:
            (sent_at,) = struct.unpack(">d", payload[:8])
            round_trip_ms = (time.monotonic() - sent_at) * 1000.0
            if 0 <= round_trip_ms < 600_000:
                self.stats.rtt_ms = round_trip_ms


# --- channel registry: keeps the classic `send_frame(sock, ...)` API working ----

_channels = weakref.WeakKeyDictionary()
_channels_lock = threading.Lock()


def register_channel(channel: Channel) -> Channel:
    with _channels_lock:
        _channels[channel.sock] = channel
    return channel


def channel_for(sock: socket.socket) -> Channel:
    """
    The Channel bound to this socket. A socket that never went through a v2
    handshake speaks the v1 legacy format (Caesar, no fragmentation).
    """
    with _channels_lock:
        channel = _channels.get(sock)
        if channel is None:
            channel = Channel(sock, cipher.SUITE_CAESAR, fragment_size=0)
            _channels[sock] = channel
        return channel


# --- v2 handshake -----------------------------------------------------------------

def _send_plain(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_plain(sock: socket.socket, max_size: int = _MAX_HELLO_SIZE, prefix: bytes = b"") -> bytes:
    reader = Channel(sock, fragment_size=0)
    reader._prefix = prefix
    (length,) = struct.unpack(">I", reader._recv_exact(_LENGTH_PREFIX_SIZE))
    if length > max_size:
        raise HandshakeError(f"Handshake message too large ({length} bytes)")
    return reader._recv_exact(length)


def _parse_hello(raw: bytes) -> dict:
    try:
        hello = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandshakeError(f"Malformed hello: {exc}") from exc
    if not isinstance(hello, dict):
        raise HandshakeError("Malformed hello: not an object")
    return hello


def _hello_values(hello: dict) -> tuple:
    if hello.get("v") != PROTOCOL_VERSION:
        raise HandshakeError(f"Protocol version mismatch (peer speaks v{hello.get('v')}, we speak v{PROTOCOL_VERSION})")
    if hello.get("suite") != cipher.SUITE_AEAD:
        raise HandshakeError(f"Unsupported cipher suite {hello.get('suite')!r}")
    try:
        public_value = int(hello["pub"], 16)
        nonce = bytes.fromhex(hello["nonce"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HandshakeError(f"Malformed hello: {exc}") from exc
    if len(nonce) != 16:
        raise HandshakeError("Malformed hello: nonce must be 16 bytes")
    return public_value, nonce


def _encode_hello(public_value: int, nonce: bytes, features, **extra) -> bytes:
    hello = {"v": PROTOCOL_VERSION, "suite": cipher.SUITE_AEAD, "pub": format(public_value, "x"),
             "nonce": nonce.hex(), "features": list(features), **extra}
    return json.dumps(hello, separators=(",", ":")).encode("utf-8")


def client_handshake(sock: socket.socket, pre_shared_key: str = None, features=FEATURES) -> Channel:
    """Run the client side of the v2 key exchange; returns the registered secure Channel."""
    started = time.monotonic()
    psk = config.TUNNEL_PSK if pre_shared_key is None else pre_shared_key
    private, public = cipher.dh_generate_keypair()
    client_nonce = secrets.token_bytes(16)
    client_hello = _encode_hello(public, client_nonce, features, agent=f"aurora-client/{__version__}")
    sock.sendall(MAGIC + struct.pack(">I", len(client_hello)) + client_hello)

    server_hello_raw = _recv_plain(sock)
    server_hello = _parse_hello(server_hello_raw)
    if "error" in server_hello:
        raise HandshakeError(f"Server refused the handshake: {server_hello['error']}")
    server_public, server_nonce = _hello_values(server_hello)

    transcript = hashlib.sha256(MAGIC + client_hello + server_hello_raw).digest()
    try:
        shared = cipher.dh_shared_secret(private, server_public)
    except cipher.IntegrityError as exc:
        raise HandshakeError(str(exc)) from exc
    keys = cipher.derive_session_keys(shared, psk, client_nonce, server_nonce, transcript)

    server_proof = _recv_plain(sock, max_size=64)
    if not hmac.compare_digest(server_proof, cipher.handshake_proof(keys["confirm"], b"server")):
        raise HandshakeError("Server could not prove knowledge of the tunnel PSK "
                             "(PSK mismatch or man-in-the-middle)")
    _send_plain(sock, cipher.handshake_proof(keys["confirm"], b"client"))

    channel = Channel(sock, cipher.SUITE_AEAD, keys=keys, role="client")
    channel.peer_features = frozenset(server_hello.get("features", [])) & frozenset(features)
    channel.peer_agent = server_hello.get("agent")
    channel.stats.handshake_ms = (time.monotonic() - started) * 1000.0
    return register_channel(channel)


def server_accept(sock: socket.socket, allow_legacy: bool = None, pre_shared_key: str = None,
                  features=FEATURES) -> Channel:
    """
    Server side: peek at the first 4 bytes. The v2 magic starts the key
    exchange; anything else is a v1 length prefix, accepted only when legacy
    clients are allowed (the client is told why otherwise).
    """
    started = time.monotonic()
    if allow_legacy is None:
        allow_legacy = config.ALLOW_LEGACY_CLIENTS or config.CIPHER_SUITE == cipher.SUITE_CAESAR
    psk = config.TUNNEL_PSK if pre_shared_key is None else pre_shared_key

    first = Channel(sock, fragment_size=0)._recv_exact(_LENGTH_PREFIX_SIZE)
    if first != MAGIC:
        legacy = Channel(sock, cipher.SUITE_CAESAR, role="server", fragment_size=0)
        legacy._prefix = first
        if not allow_legacy:
            try:
                legacy.send(FRAME_CONTROL, json.dumps(
                    {"type": "auth_fail", "reason": "legacy_cipher_disabled"}).encode("utf-8"))
            except OSError:
                pass
            raise HandshakeError("v1 (Caesar) client refused: start the server with "
                                 "VPN_ALLOW_LEGACY_CLIENTS=1 to accept it")
        return register_channel(legacy)

    client_hello_raw = _recv_plain(sock)
    client_hello = _parse_hello(client_hello_raw)
    try:
        client_public, client_nonce = _hello_values(client_hello)
    except HandshakeError as exc:
        _send_plain(sock, json.dumps({"error": str(exc)}).encode("utf-8"))
        raise

    agreed = [name for name in client_hello.get("features", []) if name in features]
    private, public = cipher.dh_generate_keypair()
    server_nonce = secrets.token_bytes(16)
    server_hello = _encode_hello(public, server_nonce, agreed, agent=f"aurora-server/{__version__}")
    _send_plain(sock, server_hello)

    transcript = hashlib.sha256(MAGIC + client_hello_raw + server_hello).digest()
    try:
        shared = cipher.dh_shared_secret(private, client_public)
    except cipher.IntegrityError as exc:
        raise HandshakeError(str(exc)) from exc
    keys = cipher.derive_session_keys(shared, psk, client_nonce, server_nonce, transcript)

    _send_plain(sock, cipher.handshake_proof(keys["confirm"], b"server"))
    client_proof = _recv_plain(sock, max_size=64)
    if not hmac.compare_digest(client_proof, cipher.handshake_proof(keys["confirm"], b"client")):
        raise HandshakeError("Client could not prove knowledge of the tunnel PSK")

    channel = Channel(sock, cipher.SUITE_AEAD, keys=keys, role="server")
    channel.peer_features = frozenset(agreed)
    channel.peer_agent = client_hello.get("agent")
    channel.stats.handshake_ms = (time.monotonic() - started) * 1000.0
    return register_channel(channel)


def open_client_channel(sock: socket.socket, suite: str = None) -> Channel:
    """Client entry point: v2 handshake for the aead suite, plain legacy channel otherwise."""
    suite = config.CIPHER_SUITE if suite is None else suite
    if suite == cipher.SUITE_AEAD:
        return client_handshake(sock)
    if suite == cipher.SUITE_CAESAR:
        return channel_for(sock)
    raise ValueError(f"Unknown cipher suite {suite!r} (expected 'aead' or 'caesar')")


# --- classic module-level API (used everywhere since v1) ---------------------------

def _decode_json(payload: bytes) -> dict:
    try:
        return json.loads(payload.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ProtocolError(f"Invalid control message received.: {exc}") from exc


def send_frame(sock: socket.socket, data: bytes) -> None:
    """ارسال یک بلوک بایت دلخواه (نوع DATA) از طریق تونل امن"""
    channel_for(sock).send(FRAME_DATA, data)


def recv_frame(sock: socket.socket) -> bytes:
    """
    دریافت یک بلوک بایت دلخواه (نوع DATA) از تونل امن. اگه به‌جاش یک پیام
    کنترلی برسه (مثلاً Kick یا اتمام سهمیه)، ControlMessage raise می‌کنه.
    PING/PONG و قطعه‌های Fragment به‌صورت شفاف همین‌جا مدیریت می‌شن.
    """
    frame_type, payload = channel_for(sock).recv()
    if frame_type == FRAME_DATA:
        return payload
    if frame_type == FRAME_CONTROL:
        raise ControlMessage(_decode_json(payload))
    raise ProtocolError(f"Unknown frame type received: {frame_type}")


send_ip_packet = send_frame
recv_ip_packet = recv_frame


def send_json(sock: socket.socket, message: dict) -> None:
    """ارسال یک پیام کنترلی به‌صورت JSON (نوع CONTROL)، از همان کانال امن"""
    channel_for(sock).send(FRAME_CONTROL, json.dumps(message).encode("utf-8"))


def recv_json(sock: socket.socket) -> dict:
    """دریافت مستقیم یک پیام کنترلی JSON - مثلاً مرحلهٔ احراز هویت، پیش از هر بسته‌ی داده‌ای"""
    frame_type, payload = channel_for(sock).recv()
    if frame_type != FRAME_CONTROL:
        raise ProtocolError(f"Expected a control message but received frame type {frame_type}")
    return _decode_json(payload)


def send_ping(sock: socket.socket) -> None:
    channel_for(sock).send_ping()


class FrameStreamReader:
    def __init__(self, sock: socket.socket):
        self._sock = sock
        self._buffer = bytearray()

    def read_exactly(self, num_bytes: int) -> bytes:
        while len(self._buffer) < num_bytes:
            self._buffer.extend(recv_frame(self._sock))
        result = bytes(self._buffer[:num_bytes])
        del self._buffer[:num_bytes]
        return result

    def take_buffered_extra(self) -> bytes:
        """هر بایت اضافی که از فریم‌های قبلی باقی مانده (مثلاً داده‌ی بلافاصله بعد از هندشیک SOCKS5)"""
        extra = bytes(self._buffer)
        self._buffer.clear()
        return extra
