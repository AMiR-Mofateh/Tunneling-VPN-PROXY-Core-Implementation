"""
تست‌های proxy_server.py (پیاده‌سازیِ سمتِ سرورِ SOCKS5، RFC 1928).

برای تست‌های سطح‌پایین (`_read_greeting`, `_read_connect_request`,
`_build_reply`) مستقیم از FrameStreamReader روی یک socketpair استفاده
می‌کنیم -- دقیقاً همون چیزی که proxy_server.py در عمل می‌بینه.

برای تست end-to-end (`handle_proxy_session`) اتصال upstream واقعی رو با
monkeypatch جایگزین یک socketpair محلی می‌کنیم تا نیازی به شبکهٔ واقعی
نباشه، و database/firewall رو هم Stub می‌کنیم.
"""
import socket
import struct
import threading

import pytest

import protocol
import proxy_server
import socks5


def _socks_greeting_bytes(methods=(0x00,)):
    return bytes([0x05, len(methods)]) + bytes(methods)


def _socks_connect_request_ipv4(ip="93.184.216.34", port=443, cmd=0x01):
    return (bytes([0x05, cmd, 0x00, 0x01]) + socket.inet_aton(ip)
            + struct.pack(">H", port))


def _socks_connect_request_domain(domain="example.com", port=443, cmd=0x01):
    domain_bytes = domain.encode("ascii")
    return (bytes([0x05, cmd, 0x00, 0x03, len(domain_bytes)]) + domain_bytes
            + struct.pack(">H", port))


def _tcp_loopback_pair():
    """
    برخلاف socket.socketpair() (که سوکت‌های AF_UNIX می‌ده و getpeername()
    روش رشتهٔ مسیر برمی‌گردونه، نه تاپل IP/پورت)، اینجا یک جفت سوکت
    واقعی AF_INET روی loopback می‌سازیم -- چون proxy_server.py دقیقاً
    getpeername()[0] رو به‌عنوان IP واقعی upstream فرض می‌کنه (خط لاگ
    ترافیک)، باید رفتار واقعیِ یک سوکت AF_INET رو داشته باشیم.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    client_side = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_side.connect(("127.0.0.1", port))
    server_side, _addr = listener.accept()
    listener.close()
    return client_side, server_side


class TestGreeting:
    def test_reads_and_discards_offered_methods(self, socket_pair):
        left, right = socket_pair
        protocol.send_frame(left, _socks_greeting_bytes(methods=(0x00, 0x02)))
        reader = protocol.FrameStreamReader(right)
        proxy_server._read_greeting(reader)  # نباید خطا بده

    def test_rejects_wrong_socks_version(self, socket_pair):
        left, right = socket_pair
        protocol.send_frame(left, bytes([0x04, 1, 0x00]))  # SOCKS4, not 5
        reader = protocol.FrameStreamReader(right)
        with pytest.raises(proxy_server.SocksError):
            proxy_server._read_greeting(reader)


class TestConnectRequest:
    def test_parses_ipv4_request(self, socket_pair):
        left, right = socket_pair
        protocol.send_frame(left, _socks_connect_request_ipv4("93.184.216.34", 443))
        reader = protocol.FrameStreamReader(right)
        host, port, is_domain = proxy_server._read_connect_request(reader)
        assert host == "93.184.216.34"
        assert port == 443
        assert is_domain is False

    def test_parses_domain_request(self, socket_pair):
        left, right = socket_pair
        protocol.send_frame(left, _socks_connect_request_domain("example.com", 8080))
        reader = protocol.FrameStreamReader(right)
        host, port, is_domain = proxy_server._read_connect_request(reader)
        assert host == "example.com"
        assert port == 8080
        assert is_domain is True

    def test_rejects_non_connect_command(self, socket_pair):
        left, right = socket_pair
        # cmd=0x02 یعنی BIND، که پشتیبانی نمی‌شه
        protocol.send_frame(left, _socks_connect_request_ipv4(cmd=0x02))
        reader = protocol.FrameStreamReader(right)
        with pytest.raises(proxy_server.SocksError) as exc_info:
            proxy_server._read_connect_request(reader)
        # RFC 1928: X'07' = Command not supported
        assert exc_info.value.reply_code == socks5.REP_COMMAND_NOT_SUPPORTED

    def test_rejects_ipv6_address_type(self, socket_pair):
        left, right = socket_pair
        payload = bytes([0x05, 0x01, 0x00, 0x04]) + (b"\x00" * 16) + struct.pack(">H", 443)
        protocol.send_frame(left, payload)
        reader = protocol.FrameStreamReader(right)
        with pytest.raises(proxy_server.SocksError) as exc_info:
            proxy_server._read_connect_request(reader)
        assert exc_info.value.reply_code == proxy_server._REP_ATYP_NOT_SUPPORTED


class TestBuildReply:
    def test_success_reply_format(self):
        reply = proxy_server._build_reply(proxy_server._REP_SUCCESS)
        assert reply[0] == 0x05          # VER
        assert reply[1] == 0x00          # REP = success
        assert reply[2] == 0x00          # RSV
        assert reply[3] == 0x01          # ATYP = IPv4
        assert len(reply) == 10          # VER+REP+RSV+ATYP + 4 (addr) + 2 (port)

    def test_failure_reply_carries_correct_code(self):
        reply = proxy_server._build_reply(proxy_server._REP_GENERAL_FAILURE)
        assert reply[1] == proxy_server._REP_GENERAL_FAILURE


class _FakeSession:
    """جایگزین سبک‌وزنِ server.ClientSession، فقط فیلدهایی که proxy_server لازم داره."""

    def __init__(self, sock, user_id=1, username="testuser", db_session_id=1):
        self.sock = sock
        self.user_id = user_id
        self.username = username
        self.db_session_id = db_session_id

        import rate_limiter
        self.upload_limiter = rate_limiter.create_limiter(None)
        self.download_limiter = rate_limiter.create_limiter(None)


class TestHandleProxySessionEndToEnd:
    """
    شبیه‌سازیِ کامل یک اتصال SOCKS5: کلاینت (شبیه‌سازی‌شده با یک Thread)
    هندشیک رو انجام می‌ده؛ upstream واقعی رو با یک socketpair محلی
    جایگزین می‌کنیم (create_connection را monkeypatch می‌کنیم).
    """

    def _run_fake_client(self, client_sock, host_request_bytes, to_send=b"", to_expect=None):
        protocol.send_frame(client_sock, _socks_greeting_bytes())
        greeting_reply = protocol.recv_frame(client_sock)
        assert greeting_reply == bytes([0x05, 0x00])

        protocol.send_frame(client_sock, host_request_bytes)
        connect_reply = protocol.recv_frame(client_sock)

        if to_send:
            protocol.send_frame(client_sock, to_send)

        return connect_reply

    def test_successful_connect_relays_data_both_ways(self, monkeypatch, socket_pair):
        server_side_tunnel, client_side_tunnel = socket_pair
        upstream_here, upstream_there = _tcp_loopback_pair()

        monkeypatch.setattr(proxy_server.database, "log_traffic", lambda *a, **k: None)
        monkeypatch.setattr(proxy_server.firewall, "is_blocked", lambda *a, **k: False)
        monkeypatch.setattr(proxy_server.database, "update_session_bytes", lambda *a, **k: None)
        monkeypatch.setattr(proxy_server.database, "increment_usage", lambda *a, **k: "active")
        monkeypatch.setattr(
            proxy_server.socket, "create_connection",
            lambda addr, timeout=None: upstream_there,
        )

        session = _FakeSession(server_side_tunnel)
        server_thread = threading.Thread(target=proxy_server.handle_proxy_session, args=(session,))
        server_thread.start()

        try:
            reply = self._run_fake_client(client_side_tunnel, _socks_connect_request_ipv4("1.2.3.4", 80))
            assert reply[1] == proxy_server._REP_SUCCESS

            # کلاینت داده می‌فرسته -> باید از سمت upstream دیده بشه
            protocol.send_frame(client_side_tunnel, b"GET / HTTP/1.1\r\n")
            assert upstream_here.recv(4096) == b"GET / HTTP/1.1\r\n"

            # upstream جواب می‌ده -> باید به کلاینت برسه
            upstream_here.sendall(b"HTTP/1.1 200 OK\r\n")
            assert protocol.recv_frame(client_side_tunnel) == b"HTTP/1.1 200 OK\r\n"
        finally:
            client_side_tunnel.close()
            upstream_here.close()
            server_thread.join(timeout=2)

    def test_firewall_blocked_destination_gets_not_allowed_reply(self, monkeypatch, socket_pair):
        server_side_tunnel, client_side_tunnel = socket_pair
        logged = []

        monkeypatch.setattr(proxy_server.database, "log_traffic",
                             lambda *a, **k: logged.append((a, k)))
        monkeypatch.setattr(proxy_server.firewall, "is_blocked", lambda *a, **k: True)

        session = _FakeSession(server_side_tunnel)
        server_thread = threading.Thread(target=proxy_server.handle_proxy_session, args=(session,))
        server_thread.start()

        try:
            reply = self._run_fake_client(client_side_tunnel, _socks_connect_request_ipv4("9.9.9.9", 80))
            # RFC 1928: X'02' = connection not allowed by ruleset
            assert reply[1] == proxy_server._REP_NOT_ALLOWED
            assert len(logged) == 1
            assert logged[0][1].get("blocked") is True
        finally:
            client_side_tunnel.close()
            server_thread.join(timeout=2)

    def test_upstream_connect_failure_gets_general_failure(self, monkeypatch, socket_pair):
        server_side_tunnel, client_side_tunnel = socket_pair

        monkeypatch.setattr(proxy_server.database, "log_traffic", lambda *a, **k: None)
        monkeypatch.setattr(proxy_server.firewall, "is_blocked", lambda *a, **k: False)

        def _fail_connect(addr, timeout=None):
            raise OSError("connection refused")

        monkeypatch.setattr(proxy_server.socket, "create_connection", _fail_connect)

        session = _FakeSession(server_side_tunnel)
        server_thread = threading.Thread(target=proxy_server.handle_proxy_session, args=(session,))
        server_thread.start()

        try:
            reply = self._run_fake_client(client_side_tunnel, _socks_connect_request_ipv4("1.2.3.4", 80))
            assert reply[1] == proxy_server._REP_GENERAL_FAILURE
        finally:
            client_side_tunnel.close()
            server_thread.join(timeout=2)
