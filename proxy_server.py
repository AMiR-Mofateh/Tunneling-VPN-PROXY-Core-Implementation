import socket
import struct
import threading

import protocol

_SOCKS_VERSION = 0x05
_METHOD_NO_AUTH = 0x00

_CMD_CONNECT = 0x01

_ATYP_IPV4 = 0x01
_ATYP_DOMAIN = 0x03
_ATYP_IPV6 = 0x04

_REP_SUCCESS = 0x00
_REP_GENERAL_FAILURE = 0x01
_REP_ATYP_NOT_SUPPORTED = 0x08

_UPSTREAM_CONNECT_TIMEOUT = 10


class SocksError(Exception):
    """خطا در هندشیک یا پردازش پروتکل SOCKS5"""

    def __init__(self, reply_code: int, message: str):
        super().__init__(message)
        self.reply_code = reply_code


# -----------------------------
# پارس هندشیک SOCKS5 (RFC 1928)
# -----------------------------

def _read_greeting(reader: protocol.FrameStreamReader) -> None:
    """مرحلهٔ اول: مذاکرهٔ متد احراز هویت. لیست متدها را نادیده می‌گیریم و همیشه no-auth انتخاب می‌کنیم"""
    version, num_methods = reader.read_exactly(2)
    if version != _SOCKS_VERSION:
        raise SocksError(_REP_GENERAL_FAILURE, f"Unsupported SOCKS version: {version}")
    reader.read_exactly(num_methods)


def _read_connect_request(reader: protocol.FrameStreamReader) -> tuple:
    """مرحلهٔ دوم: درخواست CONNECT. خروجی: (host, port)"""
    version, cmd, _reserved, address_type = reader.read_exactly(4)

    if version != _SOCKS_VERSION:
        raise SocksError(_REP_GENERAL_FAILURE, f"Unsupported SOCKS version: {version}")
    if cmd != _CMD_CONNECT:
        raise SocksError(_REP_GENERAL_FAILURE, f"Only CONNECT command is supported (received: {cmd})")

    if address_type == _ATYP_IPV4:
        host = socket.inet_ntoa(reader.read_exactly(4))
    elif address_type == _ATYP_DOMAIN:
        (domain_length,) = reader.read_exactly(1)
        host = reader.read_exactly(domain_length).decode("ascii", errors="ignore")
    else:
        raise SocksError(_REP_ATYP_NOT_SUPPORTED, f"Address type not supported (IPv6 not implemented): {address_type}")

    (port,) = struct.unpack(">H", reader.read_exactly(2))
    return host, port


def _build_reply(reply_code: int) -> bytes:
    """ساخت پاسخ استاندارد SOCKS5؛ چون به آدرس/پورت مقید واقعی نیازی نداریم، صفر می‌فرستیم"""
    return bytes([_SOCKS_VERSION, reply_code, 0x00, _ATYP_IPV4]) + b"\x00\x00\x00\x00\x00\x00"


# -----------------------------------------
# رلهٔ دوطرفهٔ بایت خام، پس از برقراری اتصال
# -----------------------------------------

def _half_close(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _relay_upstream_to_tunnel(upstream_sock: socket.socket, tunnel_sock: socket.socket) -> None:
    """خواندن بایت خام از سوکت مقصد واقعی، رمزگذاری، و ارسال به تونل"""
    try:
        while True:
            chunk = upstream_sock.recv(4096)
            if not chunk:
                break
            protocol.send_frame(tunnel_sock, chunk)
    except (protocol.ProtocolError, OSError):
        pass
    finally:
        _half_close(tunnel_sock)


def _relay_tunnel_to_upstream(tunnel_sock: socket.socket, upstream_sock: socket.socket) -> None:
    """خوندن فریم رمزگذاری‌شده از تونل، رمزگشایی، و ارسال بایت خام به مقصد واقعی"""
    try:
        while True:
            chunk = protocol.recv_frame(tunnel_sock)
            upstream_sock.sendall(chunk)
    except (protocol.ProtocolError, OSError):
        pass
    finally:
        _half_close(upstream_sock)


# -------------------------------------------------------------------
# نقطهٔ ورود اصلی، صدا زده‌شده از server.py برای هر اتصال با mode=proxy
# -------------------------------------------------------------------

def handle_proxy_session(tunnel_sock: socket.socket) -> None:
    """
    یک اتصال تونل که تازه احراز هویت شده (mode == "proxy") را می‌گیرد،
    هندشیک SOCKS5 را کامل می‌کند، به مقصد درخواستی وصل می‌شه و رلهٔ
    دوطرفه رو تا آخر اتصال ادامه میده
    """
    reader = protocol.FrameStreamReader(tunnel_sock)
    upstream_sock = None

    try:
        _read_greeting(reader)
        protocol.send_frame(tunnel_sock, bytes([_SOCKS_VERSION, _METHOD_NO_AUTH]))

        try:
            host, port = _read_connect_request(reader)
        except SocksError as exc:
            protocol.send_frame(tunnel_sock, _build_reply(exc.reply_code))
            raise

        try:
            upstream_sock = socket.create_connection((host, port), timeout=_UPSTREAM_CONNECT_TIMEOUT)
        except OSError as exc:
            protocol.send_frame(tunnel_sock, _build_reply(_REP_GENERAL_FAILURE))
            raise SocksError(_REP_GENERAL_FAILURE, f"Connection to {host}:{port} failed: {exc}") from exc

        protocol.send_frame(tunnel_sock, _build_reply(_REP_SUCCESS))
        print(f"[Proxy] SOCKS5 connection established -> destination: {host}:{port}")

        # اگر برنامه بلافاصله بعد از CONNECT (پیش از دریافت پاسخ ما) داده فرستاده باشد
        leftover = reader.take_buffered_extra()
        if leftover:
            upstream_sock.sendall(leftover)

        # رلهٔ دوطرفه: یک ترد برای هر جهت
        to_tunnel_thread = threading.Thread(
            target=_relay_upstream_to_tunnel, args=(upstream_sock, tunnel_sock), daemon=True
        )
        to_tunnel_thread.start()
        _relay_tunnel_to_upstream(tunnel_sock, upstream_sock)
        to_tunnel_thread.join(timeout=2)

    except SocksError as exc:
        print(f"[Proxy][!] SOCKS5 error: {exc}")
    except protocol.ProtocolError:
        pass
    finally:
        if upstream_sock is not None:
            upstream_sock.close()
