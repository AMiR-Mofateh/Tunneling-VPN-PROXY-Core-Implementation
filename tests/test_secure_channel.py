"""
v2 secure channel (protocol.py): handshake, authenticated records, replay and
tamper detection, legacy-client policy, fragmentation/reassembly and heartbeat.

Everything runs over real connected sockets (socket.socketpair) with the two
ends of the handshake on two threads -- nothing is mocked.
"""
import json
import socket
import struct
import threading

import pytest

import cipher
import protocol


def _handshake_pair(client_psk="lab-psk", server_psk="lab-psk", allow_legacy=False):
    client_sock, server_sock = socket.socketpair()
    result = {}

    def server_side():
        try:
            result["server"] = protocol.server_accept(server_sock, allow_legacy=allow_legacy,
                                                      pre_shared_key=server_psk)
        except Exception as exc:  # surfaced to the test below
            result["server_error"] = exc

    thread = threading.Thread(target=server_side)
    thread.start()
    try:
        result["client"] = protocol.client_handshake(client_sock, pre_shared_key=client_psk)
    except Exception as exc:
        result["client_error"] = exc
        client_sock.close()
    thread.join(timeout=10)
    return client_sock, server_sock, result


@pytest.fixture()
def secure_pair():
    client_sock, server_sock, result = _handshake_pair()
    assert "client" in result and "server" in result, result
    yield client_sock, server_sock, result["client"], result["server"]
    client_sock.close()
    server_sock.close()


class TestHandshake:
    def test_both_ends_agree_on_keys_and_features(self, secure_pair):
        _, _, client, server = secure_pair
        assert client.secure and server.secure
        assert client.fingerprint == server.fingerprint
        assert {"heartbeat", "fragment", "mux"} <= set(client.peer_features)
        assert client.stats.handshake_ms is not None

    def test_data_flows_both_ways_through_the_classic_api(self, secure_pair):
        client_sock, server_sock, _, _ = secure_pair
        protocol.send_frame(client_sock, b"ip packet from client")
        assert protocol.recv_frame(server_sock) == b"ip packet from client"
        protocol.send_json(server_sock, {"type": "auth_ok"})
        assert protocol.recv_json(client_sock) == {"type": "auth_ok"}

    def test_wrong_psk_fails_on_both_sides(self):
        client_sock, server_sock, result = _handshake_pair(client_psk="right", server_psk="wrong")
        try:
            assert isinstance(result.get("client_error"), protocol.HandshakeError)
            assert isinstance(result.get("server_error"), protocol.ProtocolError)
        finally:
            client_sock.close()
            server_sock.close()

    def test_v1_client_is_refused_with_a_readable_reason(self):
        client_sock, server_sock = socket.socketpair()
        try:
            protocol.send_json(client_sock, {"type": "auth", "username": "u", "password": "p", "mode": "tun"})
            with pytest.raises(protocol.HandshakeError):
                protocol.server_accept(server_sock, allow_legacy=False)
            assert protocol.recv_json(client_sock) == {"type": "auth_fail", "reason": "legacy_cipher_disabled"}
        finally:
            client_sock.close()
            server_sock.close()

    def test_v1_client_accepted_when_legacy_allowed(self):
        client_sock, server_sock = socket.socketpair()
        try:
            protocol.send_json(client_sock, {"type": "auth", "username": "u"})
            channel = protocol.server_accept(server_sock, allow_legacy=True)
            assert channel.suite == cipher.SUITE_CAESAR
            # the 4 peeked bytes must not be lost
            assert protocol.recv_json(server_sock) == {"type": "auth", "username": "u"}
        finally:
            client_sock.close()
            server_sock.close()

    def test_version_mismatch_is_reported(self):
        client_sock, server_sock = socket.socketpair()
        try:
            hello = json.dumps({"v": 99, "suite": "aead", "pub": "2", "nonce": "00" * 16}).encode()
            client_sock.sendall(protocol.MAGIC + struct.pack(">I", len(hello)) + hello)
            with pytest.raises(protocol.HandshakeError):
                protocol.server_accept(server_sock)
            (length,) = struct.unpack(">I", client_sock.recv(4))
            assert "version" in json.loads(client_sock.recv(length))["error"]
        finally:
            client_sock.close()
            server_sock.close()


class TestRecordProtection:
    def test_wire_bytes_never_contain_the_plaintext(self, secure_pair):
        client_sock, server_sock, _, _ = secure_pair
        secret = b"Authorization: Bearer super-secret-token"
        protocol.send_frame(client_sock, secret)
        raw = server_sock.recv(65536)
        assert secret not in raw
        assert cipher.decrypt(raw[4:]).find(secret) == -1  # not just a Caesar shift either

    def test_identical_payloads_produce_different_records(self, secure_pair):
        client_sock, server_sock, _, _ = secure_pair
        protocol.send_frame(client_sock, b"same")
        first = server_sock.recv(65536)
        protocol.send_frame(client_sock, b"same")
        second = server_sock.recv(65536)
        assert first != second

    def test_tampered_record_is_rejected(self, secure_pair):
        client_sock, server_sock, client, server = secure_pair
        relay_in, relay_out = socket.socketpair()
        try:
            protocol.send_frame(client_sock, b"transfer 10 to alice")
            record = bytearray(server_sock.recv(65536))
            record[-20] ^= 0xFF  # flip ciphertext bits like a MITM would
            relay_in.sendall(bytes(record))
            server.sock = relay_out
            with pytest.raises(protocol.ProtocolError, match="Integrity"):
                server.recv()
        finally:
            relay_in.close()
            relay_out.close()

    def test_replayed_record_is_rejected(self, secure_pair):
        client_sock, server_sock, client, server = secure_pair
        relay_in, relay_out = socket.socketpair()
        try:
            protocol.send_frame(client_sock, b"open the door")
            record = server_sock.recv(65536)
            relay_in.sendall(record + record)  # attacker replays the captured record
            server.sock = relay_out
            assert server.recv() == (protocol.FRAME_DATA, b"open the door")
            with pytest.raises(protocol.ProtocolError, match="Integrity"):
                server.recv()
        finally:
            relay_in.close()
            relay_out.close()

    def test_oversized_length_prefix_is_rejected(self):
        left, right = socket.socketpair()
        try:
            left.sendall(struct.pack(">I", 0x7FFFFFFF))
            with pytest.raises(protocol.ProtocolError, match="exceeds"):
                protocol.recv_frame(right)
        finally:
            left.close()
            right.close()


class TestFragmentation:
    def test_large_frame_is_split_and_reassembled(self, secure_pair):
        client_sock, server_sock, client, server = secure_pair
        client.fragment_size = 100
        payload = bytes(range(256)) * 4  # 1024 bytes -> 11 fragments
        protocol.send_frame(client_sock, payload)
        assert protocol.recv_frame(server_sock) == payload
        assert client.stats.fragments_sent == 11
        assert server.stats.messages_reassembled == 1

    def test_small_frame_is_not_fragmented(self, secure_pair):
        client_sock, server_sock, client, _ = secure_pair
        client.fragment_size = 100
        protocol.send_frame(client_sock, b"tiny")
        assert protocol.recv_frame(server_sock) == b"tiny"
        assert client.stats.fragments_sent == 0

    def test_fragments_interleaved_with_other_frames(self, secure_pair):
        client_sock, server_sock, client, server = secure_pair
        header_a = struct.pack(">BIHH", protocol.FRAME_FRAGMENT, 77, 0, 2)
        header_b = struct.pack(">BIHH", protocol.FRAME_FRAGMENT, 77, 1, 2)
        with client._send_lock:
            client._write_record(header_a + bytes([protocol.FRAME_DATA]) + b"hello ")
            client._write_record(bytes([protocol.FRAME_DATA]) + b"in between")
            client._write_record(header_b + b"world")
        assert protocol.recv_frame(server_sock) == b"in between"
        assert protocol.recv_frame(server_sock) == b"hello world"

    @pytest.mark.parametrize("index,count", [(0, 0), (2, 2)])
    def test_invalid_fragment_numbering_is_rejected(self, secure_pair, index, count):
        client_sock, server_sock, client, _ = secure_pair
        with client._send_lock:
            client._write_record(struct.pack(">BIHH", protocol.FRAME_FRAGMENT, 1, index, count) + b"x")
        with pytest.raises(protocol.ProtocolError):
            protocol.recv_frame(server_sock)


class TestHeartbeat:
    def test_ping_is_answered_transparently_and_measures_rtt(self, secure_pair):
        client_sock, server_sock, client, server = secure_pair
        client.send_ping()
        protocol.send_frame(client_sock, b"after ping")
        # the server's normal receive path answers the PING by itself
        assert protocol.recv_frame(server_sock) == b"after ping"
        assert server.stats.pings_answered == 1
        # the client sees the PONG as an internal record, not as data
        assert client.recv_record() is None
        assert client.stats.pongs_received == 1
        assert client.stats.rtt_ms is not None and client.stats.rtt_ms >= 0

    def test_heartbeat_due_after_silence(self, secure_pair, monkeypatch):
        _, _, client, _ = secure_pair
        assert client.heartbeat_due(10.0) is False
        base = client.stats.last_received
        monkeypatch.setattr(protocol.time, "monotonic", lambda: base + 11.0)
        assert client.heartbeat_due(10.0) is True
