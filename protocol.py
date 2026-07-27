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

def send_frame(sock: socket.socket, data: bytes) -> None:
    """ارسال یک بلوک بایت دلخواه از طریق تونل امن"""
    _send_raw(sock, data)


def recv_frame(sock: socket.socket) -> bytes:
    """دریافت یک بلوک بایت دلخواه از تونل امن"""
    return _recv_raw(sock)


# نام‌های اختصاصی‌تر برای خوانایی بهتر در کد TUN mode (دقیقاً همان تابع عمومی)
send_ip_packet = send_frame
recv_ip_packet = recv_frame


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
        """
        هر بایت اضافی که از فریم‌های قبلی باقی مانده را برمی‌گرداند (مثلاً
        داده‌ای که برنامه بلافاصله بعد از هندشیک SOCKS5 فرستاده است)
        """
        extra = bytes(self._buffer)
        self._buffer.clear()
        return extra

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
