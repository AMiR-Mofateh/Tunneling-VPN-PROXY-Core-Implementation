"""تست‌های proxy_client.py: توابع کمکیِ رلهٔ سمت کلاینت."""
import socket
import threading

import pytest

import protocol
import proxy_client


def test_half_close_only_stops_writing_not_reading():
    left, right = socket.socketpair()
    try:
        proxy_client._half_close(left)
        # left دیگه نباید بتونه بنویسه (اما این خودِ فرآیندِ shutdown خطا نمی‌ده و بی‌صداست)
        with pytest.raises(OSError):
            left.sendall(b"x")
        # right باید بتونه هنوز به left بنویسه و left بخونه... ولی left نیمه‌بسته‌ست
        # پس تست می‌کنیم که right بتونه EOF رو از left ببینه (چون left نوشتنش بسته شده)
        assert right.recv(10) == b""
    finally:
        left.close()
        right.close()


def test_half_close_is_safe_on_already_closed_socket():
    left, _right = socket.socketpair()
    left.close()
    proxy_client._half_close(left)  # نباید استثنا بده


def test_relay_local_to_tunnel_forwards_bytes_and_stops_on_eof(socket_pair):
    tunnel_left, tunnel_right = socket_pair
    local_here, local_there = socket.socketpair()
    try:
        local_here.sendall(b"hello from local app")
        local_here.shutdown(socket.SHUT_WR)  # EOF بعد از یک پیام

        proxy_client._relay_local_to_tunnel(local_there, tunnel_left)

        received = protocol.recv_frame(tunnel_right)
        assert received == b"hello from local app"
    finally:
        local_here.close()
        local_there.close()


def test_relay_tunnel_to_local_forwards_bytes(socket_pair):
    tunnel_left, tunnel_right = socket_pair
    local_here, local_there = socket.socketpair()
    try:
        protocol.send_frame(tunnel_left, b"response chunk 1")
        protocol.send_frame(tunnel_left, b"response chunk 2")
        tunnel_left.close()  # تا حلقه با ConnectionClosed تموم بشه

        thread = threading.Thread(
            target=proxy_client._relay_tunnel_to_local, args=(tunnel_right, local_there)
        )
        thread.start()
        thread.join(timeout=2)

        local_here.settimeout(2)
        collected = b""
        while len(collected) < len(b"response chunk 1response chunk 2"):
            chunk = local_here.recv(4096)
            if not chunk:
                break
            collected += chunk
        assert collected == b"response chunk 1response chunk 2"
    finally:
        local_here.close()
        local_there.close()


def test_relay_tunnel_to_local_stops_cleanly_on_control_message(socket_pair, capsys):
    tunnel_left, tunnel_right = socket_pair
    local_here, local_there = socket.socketpair()
    try:
        protocol.send_json(tunnel_left, {"type": "quota_exceeded", "reason": "Data quota exceeded."})

        # نباید استثنا بیرون بده -- باید داخل تابع گرفته و لاگ بشه
        proxy_client._relay_tunnel_to_local(tunnel_right, local_there)
        out = capsys.readouterr().out
        assert "quota_exceeded" in out
    finally:
        local_here.close()
        local_there.close()
