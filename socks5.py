"""
SOCKS5 (RFC 1928) message handling, shared by the legacy server-side
handler (v1 relays raw SOCKS bytes through the tunnel) and the v2 client-side
local proxy (which parses SOCKS locally and opens a multiplexed stream).
Only the CONNECT command with no authentication is supported.
"""
import errno
import socket
import struct

VERSION = 0x05
METHOD_NO_AUTH = 0x00
METHOD_NO_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCESS = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_NETWORK_UNREACHABLE = 0x03
REP_HOST_UNREACHABLE = 0x04
REP_CONNECTION_REFUSED = 0x05
REP_TTL_EXPIRED = 0x06
REP_COMMAND_NOT_SUPPORTED = 0x07
REP_ATYP_NOT_SUPPORTED = 0x08

REPLY_TEXT = {
    REP_SUCCESS: "succeeded",
    REP_GENERAL_FAILURE: "general failure",
    REP_NOT_ALLOWED: "blocked by firewall policy",
    REP_NETWORK_UNREACHABLE: "network unreachable",
    REP_HOST_UNREACHABLE: "host unreachable",
    REP_CONNECTION_REFUSED: "connection refused",
    REP_TTL_EXPIRED: "timed out",
    REP_COMMAND_NOT_SUPPORTED: "command not supported",
    REP_ATYP_NOT_SUPPORTED: "address type not supported",
}


class SocksError(Exception):
    """خطا در هندشیک یا پردازش پروتکل SOCKS5"""

    def __init__(self, reply_code: int, message: str):
        super().__init__(message)
        self.reply_code = reply_code


class SocketReader:
    """read_exactly() over a plain socket (same interface as protocol.FrameStreamReader)."""

    def __init__(self, sock: socket.socket):
        self._sock = sock

    def read_exactly(self, num_bytes: int) -> bytes:
        buffer = bytearray()
        while len(buffer) < num_bytes:
            chunk = self._sock.recv(num_bytes - len(buffer))
            if not chunk:
                raise SocksError(REP_GENERAL_FAILURE, "client closed the connection during the SOCKS handshake")
            buffer.extend(chunk)
        return bytes(buffer)


def read_greeting(reader) -> list:
    """مرحلهٔ اول: مذاکرهٔ متد احراز هویت. خروجی: لیست متدهای پیشنهادی کلاینت"""
    version, num_methods = reader.read_exactly(2)
    if version != VERSION:
        raise SocksError(REP_GENERAL_FAILURE, f"Unsupported SOCKS version: {version}")
    return list(reader.read_exactly(num_methods))


def read_connect_request(reader) -> tuple:
    """مرحلهٔ دوم: درخواست CONNECT. خروجی: (host, port, is_domain)"""
    version, command, _reserved, address_type = reader.read_exactly(4)

    if version != VERSION:
        raise SocksError(REP_GENERAL_FAILURE, f"Unsupported SOCKS version: {version}")
    if command != CMD_CONNECT:
        raise SocksError(REP_COMMAND_NOT_SUPPORTED, f"Only CONNECT command is supported (received: {command})")

    if address_type == ATYP_IPV4:
        host = socket.inet_ntoa(reader.read_exactly(4))
        is_domain = False
    elif address_type == ATYP_DOMAIN:
        (domain_length,) = reader.read_exactly(1)
        host = reader.read_exactly(domain_length).decode("ascii", errors="ignore")
        is_domain = True
    else:
        raise SocksError(REP_ATYP_NOT_SUPPORTED, f"Address type not supported (IPv6 not implemented): {address_type}")

    (port,) = struct.unpack(">H", reader.read_exactly(2))
    return host, port, is_domain


def build_reply(reply_code: int) -> bytes:
    """پاسخ استاندارد SOCKS5؛ چون به آدرس/پورت مقید واقعی نیازی نداریم، صفر می‌فرستیم"""
    return bytes([VERSION, reply_code, 0x00, ATYP_IPV4]) + b"\x00\x00\x00\x00\x00\x00"


def reply_for_error(exc: BaseException) -> int:
    """Map a failed upstream connect() to the most precise SOCKS5 reply code."""
    if isinstance(exc, socket.timeout):
        return REP_TTL_EXPIRED
    if isinstance(exc, socket.gaierror):
        return REP_HOST_UNREACHABLE
    code = getattr(exc, "errno", None)
    if code == errno.ECONNREFUSED:
        return REP_CONNECTION_REFUSED
    if code in (errno.EHOSTUNREACH, getattr(errno, "EHOSTDOWN", -1)):
        return REP_HOST_UNREACHABLE
    if code in (errno.ENETUNREACH, getattr(errno, "ENETDOWN", -1)):
        return REP_NETWORK_UNREACHABLE
    if code == errno.ETIMEDOUT:
        return REP_TTL_EXPIRED
    return REP_GENERAL_FAILURE
