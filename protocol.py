import json
import socket
import struct
import cipher

# اندازه پیشوند طول پیام: ۴ بایت -> عدد صحیح بدون علامت Big-Endian
_LENGTH_PREFIX_SIZE = 4

# نوع فریم: اولین بایت هر پی لود رمزگشایی‌شده
# فاز ۲ (بخش ۲) خواسته: نوع پیام باید تو هدر  مشخص باشه تا پیام‌های
# کنترلی (احراز هویت، Kick، اتمام سهمیه، ...) با جریان بسته‌های داده
# (IP packet در TUN mode یا بایت رله‌شده در Proxy mode) قاطی نشن.
_FRAME_TYPE_CONTROL = 0x01   # پیام کنترلی JSON
_FRAME_TYPE_DATA = 0x02      # داده خام


class ProtocolError(Exception):
    """کلاس پایه برای تمام خطاهای مربوط به لایه پروتکل"""


class ConnectionClosed(ProtocolError):
    """اتصال توسط طرف مقابل بسته شده است (پایان عادی یا غیرمنتظره)"""


class ControlMessage(ProtocolError):
    """
    وقتی حلقه‌ی اصلی تونل (که منتظر یک فریم داده‌ست) به‌جاش یک پیام
    کنترلی از طرف مقابل دریافت کنه raise می‌شه - مثلاً وقتی سرور وسط یک
    نشست فعال به‌خاطر کیک  شدن (۴.۳) یا اتمام سهمیه (۳.۲) یک
    پیام کنترلی می‌فرسته مسیج دیکشنری کامل جیسون رو نگه می‌داره تا
    صدازننده بر اساس message["type"] رفتار مناسب رو انتخاب کنه.
    """

    def __init__(self, message: dict):
        super().__init__(f"Control message received mid-stream: {message.get('type')}")
        self.message = message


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
    (پی لود که اینجا رمزگذاری می‌شه خودش با یک بایت نوع فریم شروع
    می‌شه - نگاه کن به _send_typed - اما این تابع کاری به اون بایت
    نداره، فقط رمزگذاری و طول‌گذاری خام رو انجام می‌ده)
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


def _send_typed(sock: socket.socket, frame_type: int, payload: bytes) -> None:
    """پیشوند یک بایت نوع فریم به payload اضافه می‌کنه، بعد از همون مسیر رمزگذاری/ارسال معمولی می‌فرسته"""
    _send_raw(sock, bytes([frame_type]) + payload)


def _recv_typed(sock: socket.socket) -> tuple:
    """خروجی: (frame_type: int, payload: bytes)"""
    raw = _recv_raw(sock)
    if len(raw) < 1:
        raise ProtocolError("Received an empty frame (missing frame-type byte).")
    return raw[0], raw[1:]


def _decode_json(payload: bytes) -> dict:
    try:
        return json.loads(payload.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ProtocolError(f"Invalid control message received.: {exc}") from exc


# ------------------------------------------------------------------
# سطح بالا: داده خام (بسته IP در TUN mode، بایت رله‌شده در Proxy mode)
# ------------------------------------------------------------------

def send_frame(sock: socket.socket, data: bytes) -> None:
    """ارسال یک بلوک بایت دلخواه (نوع DATA) از طریق تونل امن"""
    _send_typed(sock, _FRAME_TYPE_DATA, data)


def recv_frame(sock: socket.socket) -> bytes:
    """
    دریافت یک بلوک بایت دلخواه (نوع DATA) از تونل امن.
    اگه به‌جاش یک پیام کنترلی (نوع CONTROL) برسه - مثلاً Kick یا اتمام
    سهمیه که وسط یک نشست فعال از طرف مقابل ارسال شده - این تابع اون رو
    به‌عنوان داده برنمی‌گردونه؛ به‌جاش ControlMessage raise می‌کنه تا
    صدازننده (حلقهٔ اصلی تونل) بتونه جدا از یک بسته‌ی معمولی مدیریتش کنه.
    """
    frame_type, payload = _recv_typed(sock)
    if frame_type == _FRAME_TYPE_DATA:
        return payload
    if frame_type == _FRAME_TYPE_CONTROL:
        raise ControlMessage(_decode_json(payload))
    raise ProtocolError(f"Unknown frame type received: {frame_type}")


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
        هر بایت اضافی که از فریم‌های قبلی باقی مانده را برمی‌گردونه (مثلاً
        داده‌ای که برنامه بلافاصله بعد از هندشیک SOCKS5 فرستاده است)
        """
        extra = bytes(self._buffer)
        self._buffer.clear()
        return extra


# ---------------------------------------------------------------------------
# سطح بالا: پیام‌های کنترلی با فرمت جیسون (احراز هویت، Kick، اتمام سهمیه، ...)
# ---------------------------------------------------------------------------

def send_json(sock: socket.socket, message: dict) -> None:
    """ارسال یک پیام کنترلی به‌صورت JSON (نوع CONTROL)، از همان کانال امن"""
    payload = json.dumps(message).encode("utf-8")
    _send_typed(sock, _FRAME_TYPE_CONTROL, payload)


def recv_json(sock: socket.socket) -> dict:
    """
    دریافت مستقیم یک پیام کنترلی JSON - برای جایی که از قبل مطمئنیم قراره
    یک پیام کنترلی برسه (مثلاً مرحلهٔ احراز هویت، پیش از هر بسته‌ی داده‌ای)
    """
    frame_type, payload = _recv_typed(sock)
    if frame_type != _FRAME_TYPE_CONTROL:
        raise ProtocolError(f"Expected a control message but received frame type {frame_type}")
    return _decode_json(payload)
