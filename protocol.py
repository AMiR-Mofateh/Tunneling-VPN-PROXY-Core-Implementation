import json
import socket
import struct

import cipher

# اندازه پیشوند طول پیام: ۴ بایت -> عدد صحیح بدون علامت Big-Endian
_LENGTH_PREFIX_SIZE = 4


class ProtocolError(Exception):
    """کلاس  برای تمام خطاهای مربوط به لایه پروتکل"""


class ConnectionClosed(ProtocolError):
    """اتصال توسط طرف مقابل بسته شده است (پایان عادی یا غیرمنتظره)"""


# ---------------------------------------------------------
# توابع پایه: ارسال و دریافت داده‌های فریم شده و رمزنگاری‌شده
# ---------------------------------------------------------

def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    """
    از سوکت دقیقا انداره نام بایت  (بایت) میخونه 
    حتی اگه داده تو چند تا بسته تی سی پی اومده باشه 
    چون (risv) میتونه کمتر از مقدار درخواستی برگردونه
    """
    buffer = bytearray()
    while len(buffer) < num_bytes:
        chunk = sock.recv(num_bytes - len(buffer))
        if not chunk:
            raise ConnectionClosed("The connection was closed by the other party.")
        buffer.extend(chunk)
    return bytes(buffer)


def _send_raw(sock: socket.socket, payload: bytes) -> None:
    """
    رمزگذاری و ارسال یک بلوک داده با پیشوند طول.
    فرمت روی سیم: [4 بایت طول][دادهٔ رمزگذاری‌شده]
    """
    encrypted = cipher.encrypt(payload)
    header = struct.pack(">I", len(encrypted))
    sock.sendall(header + encrypted)


def _recv_raw(sock: socket.socket) -> bytes:
    """دریافت یک بلوک کامل بر اساس طول اعلام‌شده، سپس رمزگشاییش"""
    header = _recv_exact(sock, _LENGTH_PREFIX_SIZE)
    (msg_length,) = struct.unpack(">I", header)
    encrypted = _recv_exact(sock, msg_length)
    return cipher.decrypt(encrypted)


# --------------------------------------------------
# سطح بالا: بسته‌های آیپی  (استفاده در حلقهٔ اصلی تونل)
# --------------------------------------------------

def send_ip_packet(sock: socket.socket, ip_packet: bytes) -> None:
    """ارسال یه بستهٔ آیپی خام از طریق تونل امن"""
    _send_raw(sock, ip_packet)


def recv_ip_packet(sock: socket.socket) -> bytes:
    """دریافت یک بستهٔ آیپی خام از تونل امن"""
    return _recv_raw(sock)


# ---------------------------------------------------------------------------
# سطح بالا: پیام‌های کنترلی با فرمت جیسون (مثلاً برای احراز هویت)
# ---------------------------------------------------------------------------

def send_json(sock: socket.socket, message: dict) -> None:
    """ارسال یک پیام کنترلی به‌صورت JSON، از همان کانال امن"""
    payload = json.dumps(message).encode("utf-8")
    _send_raw(sock, payload)


def recv_json(sock: socket.socket) -> dict:
    """دریافت و پاس یک پیام کنترلی JSON"""
    payload = _recv_raw(sock)
    try:
        return json.loads(payload.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ProtocolError(f"Invalid control message received.: {exc}") from exc