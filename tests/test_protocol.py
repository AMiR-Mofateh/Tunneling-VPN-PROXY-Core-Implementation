"""
تست‌های protocol.py.

از socket.socketpair() استفاده می‌کنیم تا دو سوکت TCP واقعاً به‌هم‌متصل
(در حافظه، بدون هیچ پورت/شبکهٔ واقعی) داشته باشیم -- این یعنی تست‌ها
دقیقاً همون کدِ send/recv واقعی رو، روی یک اتصال واقعی TCP، اجرا
می‌کنن؛ چیزی Mock نشده.
"""
import struct
import threading

import pytest

import cipher
import protocol


def test_send_recv_frame_roundtrip(socket_pair):
    left, right = socket_pair
    payload = b"\x00\x01hello world\xff" * 10
    protocol.send_frame(left, payload)
    assert protocol.recv_frame(right) == payload


def test_send_recv_frame_empty_payload(socket_pair):
    left, right = socket_pair
    protocol.send_frame(left, b"")
    assert protocol.recv_frame(right) == b""


def test_multiple_frames_are_not_merged_or_split(socket_pair):
    """
    دقیقاً همون چیزی که فاز ۱ (بخش ۳.۳) نگرانشه: چند پیام پشت‌سرهم روی
    TCP نباید با هم قاطی بشن یا نصفه دریافت بشن.
    """
    left, right = socket_pair
    messages = [b"first", b"second-longer-message", b"", b"third"]
    for msg in messages:
        protocol.send_frame(left, msg)

    received = [protocol.recv_frame(right) for _ in messages]
    assert received == messages


def test_frames_survive_being_split_across_recv_calls(socket_pair):
    """
    شبیه‌سازی رفتار واقعیِ TCP: بایت‌های خامِ یک فریم رو دستی، تکه‌تکه
    و با تاخیر، می‌فرستیم تا مطمئن بشیم _recv_exact واقعاً صبر می‌کنه و
    یک recv ناقص رو به‌عنوان پیام کامل قبول نمی‌کنه.
    """
    left, right = socket_pair

    raw = struct.pack(">I", 5) + cipher.encrypt(bytes([0x02]) + b"abcd")
    assert len(raw) > 4

    def slow_sender():
        for i in range(0, len(raw), 3):
            left.sendall(raw[i:i + 3])

    thread = threading.Thread(target=slow_sender)
    thread.start()
    assert protocol.recv_frame(right) == b"abcd"
    thread.join(timeout=2)


def test_control_message_raised_instead_of_returned_as_data(socket_pair):
    """
    recv_frame نباید هیچ‌وقت یک پیام کنترلی رو به‌عنوان داده برگردونه؛
    باید ControlMessage raise کنه (فایل ۰۲ راهنما).
    """
    left, right = socket_pair
    protocol.send_json(left, {"type": "kick", "reason": "test"})

    with pytest.raises(protocol.ControlMessage) as exc_info:
        protocol.recv_frame(right)
    assert exc_info.value.message == {"type": "kick", "reason": "test"}


def test_recv_json_rejects_data_frame(socket_pair):
    """recv_json فقط باید فریم کنترلی قبول کنه، نه یک فریم داده."""
    left, right = socket_pair
    protocol.send_frame(left, b"not a control message")

    with pytest.raises(protocol.ProtocolError):
        protocol.recv_json(right)


def test_send_json_recv_json_roundtrip(socket_pair):
    left, right = socket_pair
    message = {"type": "auth", "username": "student", "password": "x", "mode": "tun"}
    protocol.send_json(left, message)
    assert protocol.recv_json(right) == message


def test_connection_closed_raised_on_peer_close(socket_pair):
    left, right = socket_pair
    left.close()
    with pytest.raises(protocol.ConnectionClosed):
        protocol.recv_frame(right)


def test_wire_format_is_length_prefixed_big_endian_and_encrypted(socket_pair):
    """چک مستقیم فرمت روی سیم: ۴ بایت طول (Big-Endian) + بار رمزگذاری‌شده."""
    left, right = socket_pair
    payload = b"IP_PACKET_PLACEHOLDER"
    protocol.send_frame(left, payload)

    raw_on_wire = right.recv(4096)
    declared_len = struct.unpack(">I", raw_on_wire[:4])[0]
    assert declared_len == len(raw_on_wire) - 4

    decrypted = cipher.decrypt(raw_on_wire[4:])
    assert decrypted[0] == 0x02  # FRAME_TYPE_DATA
    assert decrypted[1:] == payload
    # مطمئن می‌شیم واقعاً رمزگذاری شده -- پیام خام نباید مستقیم رو سیم باشه
    assert payload not in raw_on_wire


class TestFrameStreamReader:
    def test_read_exactly_within_single_frame(self, socket_pair):
        left, right = socket_pair
        protocol.send_frame(left, b"hello world")
        reader = protocol.FrameStreamReader(right)
        assert reader.read_exactly(5) == b"hello"
        assert reader.read_exactly(6) == b" world"

    def test_read_exactly_spans_multiple_frames(self, socket_pair):
        """
        اگه یک read_exactly بزرگ‌تر از یک فریمِ تنها بخواد، باید خودکار
        فریم بعدی رو هم از شبکه بگیره -- دقیقاً سناریوی SOCKS5 که
        proxy_server.py روش حساب باز کرده.
        """
        left, right = socket_pair
        protocol.send_frame(left, b"AB")
        protocol.send_frame(left, b"CDEF")
        reader = protocol.FrameStreamReader(right)
        assert reader.read_exactly(6) == b"ABCDEF"

    def test_take_buffered_extra_returns_leftover_bytes(self, socket_pair):
        left, right = socket_pair
        protocol.send_frame(left, b"HELLOEXTRA")
        reader = protocol.FrameStreamReader(right)
        assert reader.read_exactly(5) == b"HELLO"
        assert reader.take_buffered_extra() == b"EXTRA"
        # بعد از take، بافر باید خالی باشه
        assert reader.take_buffered_extra() == b""
