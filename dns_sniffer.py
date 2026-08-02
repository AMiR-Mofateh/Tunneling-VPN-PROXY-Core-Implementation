"""
تشخیص دامنه از روی ترافیک 
DNS
عبوری
     ۴.۱  فاز ۲ 
(فقط برای TUN mode)

چرا این ماژول لازمه: تو 
Proxy mode
دامنه‌ی مقصد رایگان به‌دست میاد، چون
خودِ پروتکل 
SOCKS5
تو پیام 
CONNECT
دامنه رو می‌فرسته. اما تو 
TUN mode
سرور فقط بسته‌های 
IP
خام می‌بینه - مقصد یک اتصال 
HTTPS
فقط یک آیپی هست
(مثلاً 93.184.216.34)، نه "example.com".

راه‌حل: قبل از هر اتصال معمولاً یک پرس‌وجوی 
DNS
برای 
resolve
کردن همون دامنه از تونل رد می‌شه. اگه پاسخ‌های 
DNS
(که از پورت 53 میان و از مسیر
برگشتی/دانلود در 
server.py
عبور می‌کنن) رو پسیو گوش بدیم و جفت‌های
(IP -> دامنه)
رو تو یک کش نگه داریم، وقتی چند لحظه بعد یک 
Flow
جدید به همون 
IP
دیده بشه، می‌تونیم دامنه‌ش رو از کش پیدا کنیم


محدودیت شناخته‌شده: اگه کلاینت از 
DNS-over-HTTPS
استفاده کنه، یا جواب
از قبل تو کش سیستم‌عاملش باشه، این تونل اصلاً پرس‌وجوی 
DNS
رو نمی‌بینه و
دامنه ناشناخته می‌مونه (فقط آیپی لاگ می‌شه - هیچ‌وقت باعث خطا نمی‌شه).
"""

import socket
import struct
import threading
import time

_DNS_PORT = 53
_CACHE_TTL_SECONDS = 300  # فقط باید بین لحظه‌ی 
                          # resolve
                          # و لحظه‌ی اتصال رو پوشش بده


class DomainCache:
    """کش 
    IP -> دامنه،
    پر شده از روی پاسخ‌های 
    DNS
    دیده‌شده روی مسیر دانلود Thread-safe"""

    def __init__(self):
        self._entries = {}  # ip -> (domain, expires_at)
        self._lock = threading.Lock()

    def observe_dns_response(self, ip_packet: bytes, flow_info: dict) -> None:
        """
        اگه این بسته یک پاسخ DNS باشه (UDP از پورت 53)، جفت‌های دامنه/IP
        استخراج‌شده رو تو کش ذخیره می‌کنه. برای هر بستهٔ دیگه بی‌سروصدا
        هیچ کاری نمی‌کنه - صدا زدنش رو مسیر داغِ هر بسته‌ی دانلود امنه
        """
        if flow_info is None or flow_info["protocol"] != "UDP" or flow_info["src_port"] != _DNS_PORT:
            return

        udp_payload = _extract_udp_payload(ip_packet, flow_info["header_length"])
        if udp_payload is None:
            return

        for domain, ip in _parse_dns_answers(udp_payload):
            with self._lock:
                self._entries[ip] = (domain, time.monotonic() + _CACHE_TTL_SECONDS)

    def lookup(self, ip: str):
        """دامنه‌ی متناظر این 
        IP
        اگه اخیراً از روی 
        DNS
        دیده شده باشه، وگرنه 
        None"""
        with self._lock:
            entry = self._entries.get(ip)
            if entry is None:
                return None
            domain, expires_at = entry
            if time.monotonic() > expires_at:
                del self._entries[ip]
                return None
            return domain


# ---------------------------------------------------------
# پارس کردن خام پروتکل DNS (RFC 1035) - فقط رکوردهای نوع A
# ---------------------------------------------------------

def _extract_udp_payload(ip_packet: bytes, header_length: int):
    payload_start = header_length + 8  # هدر UDP همیشه دقیقاً ۸ بایته
    if len(ip_packet) < payload_start:
        return None
    return ip_packet[payload_start:]


def _decode_name(packet: bytes, offset: int) -> tuple:
    """
    خواندن یک نام دامنه از یک پیام 
    DNS
    با پشتیبانی از 
    Compression
    خروجی: (domain_name, آفست بلافاصله بعد از این فیلد در پیام اصلی)
    """
    labels = []
    jumped = False
    offset_after_field = offset
    visited_pointers = set()  # جلوگیری از حلقه‌ی بی‌نهایت در برابر پیام بد

    while True:
        if offset >= len(packet):
            break
        length = packet[offset]

        if length == 0:
            if not jumped:
                offset_after_field = offset + 1
            break

        if (length & 0xC0) == 0xC0:  # دو بیت بالا ست شده یعنی Pointer
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                offset_after_field = offset + 2
            if pointer in visited_pointers:
                break
            visited_pointers.add(pointer)
            offset = pointer
            jumped = True
            continue

        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length

    return ".".join(labels), offset_after_field


def _parse_dns_answers(payload: bytes) -> list:
    """
    اگه 
    payload
    یک پاسخ 
    DNS
    معتبر باشه، لیستی از 
    (دامنه, IP)
    که تو
    رکوردهای نوع 
    A
    پیدا شده رو برمی‌گردونه. هیچ‌وقت 
    Exception raise نمیکنه
    - یک بستهٔ بدفرمت یا غیر -
    DNS
    فقط لیست خالی می‌ده، چون این تابع رو سرور روی مسیر داغِ هر بستهٔ 
    UDP صدا می‌زنه.
    """
    try:
        if len(payload) < 12:
            return []

        flags = struct.unpack(">H", payload[2:4])[0]
        is_response = (flags & 0x8000) != 0
        if not is_response:
            return []

        qdcount, ancount = struct.unpack(">HH", payload[4:8])
        if ancount == 0:
            return []

        offset = 12
        for _ in range(qdcount):
            _, offset = _decode_name(payload, offset)
            offset += 4  # QTYPE (2 بایت) + QCLASS (2 بایت)

        results = []
        for _ in range(ancount):
            _name, offset = _decode_name(payload, offset)
            if offset + 10 > len(payload):
                break
            record_type, _record_class, _ttl, rdlength = struct.unpack(">HHIH", payload[offset:offset + 10])
            offset += 10
            if offset + rdlength > len(payload):
                break
            if record_type == 1 and rdlength == 4:  # نوع A: آدرس IPv4
                ip = socket.inet_ntoa(payload[offset:offset + 4])
                results.append((_name, ip))
            offset += rdlength

        return results
    except (struct.error, IndexError, UnicodeDecodeError):
        return []