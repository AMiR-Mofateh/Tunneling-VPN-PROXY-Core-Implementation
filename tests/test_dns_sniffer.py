"""
تست‌های dns_sniffer.py.

بسته‌های DNS خام رو دستی با struct می‌سازیم (بدون هیچ کتابخانهٔ DNS) تا
دقیقاً پارسرِ دستیِ پروژه رو زیر فشار بذاریم -- شاملِ DNS Name
Compression طبق RFC 1035.
"""
import socket
import struct

import pytest

import dns_sniffer


def _encode_name(name: str) -> bytes:
    """تبدیل 'www.example.com' به فرمت [3]www[7]example[3]com[0]."""
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _build_dns_response(question_name: str, answers: list, use_compression: bool = True) -> bytes:
    """
    answers: لیستی از (name, ip) -- هر کدوم یک رکورد نوع A می‌سازه.
    اگه use_compression=True، نامِ هر Answer به‌جای تکرار کامل، یک
    Pointer به آفستِ ۱۲ (شروع نامِ Question) است -- دقیقاً رفتار واقعیِ
    اکثر DNS serverها.
    """
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, len(answers), 0, 0)
    question = _encode_name(question_name) + struct.pack(">HH", 1, 1)  # QTYPE=A, QCLASS=IN

    body = b""
    for name, ip in answers:
        if use_compression:
            name_bytes = struct.pack(">H", 0xC000 | 12)  # pointer به شروع Question
        else:
            name_bytes = _encode_name(name)
        rdata = socket.inet_aton(ip)
        body += name_bytes + struct.pack(">HHIH", 1, 1, 300, 4) + rdata

    return header + question + body


def _wrap_as_udp_ip_packet(dns_payload: bytes, src_port: int = 53, dst_port: int = 40000):
    """
    یک بستهٔ جعلی می‌سازه: [هدر IP با طول دلخواه][هدر UDP ۸بایتی][DNS
    payload]، به‌همراه flow_info متناظر -- دقیقاً چیزی که
    observe_dns_response از _tun_reader_loop می‌گیره.
    """
    fake_ip_header = b"\x00" * 20  # محتوا اهمیتی نداره، فقط طولش
    udp_header = struct.pack(">HHHH", src_port, dst_port, 8 + len(dns_payload), 0)
    packet = fake_ip_header + udp_header + dns_payload
    flow_info = {
        "protocol": "UDP",
        "src_port": src_port,
        "dst_port": dst_port,
        "header_length": len(fake_ip_header),
    }
    return packet, flow_info


class TestDomainCache:
    def test_single_a_record_with_compressed_name(self):
        cache = dns_sniffer.DomainCache()
        dns_response = _build_dns_response("example.com", [("example.com", "93.184.216.34")])
        packet, flow_info = _wrap_as_udp_ip_packet(dns_response)

        cache.observe_dns_response(packet, flow_info)
        assert cache.lookup("93.184.216.34") == "example.com"

    def test_multiple_answers_in_one_response(self):
        cache = dns_sniffer.DomainCache()
        dns_response = _build_dns_response(
            "cdn.example.com",
            [("cdn.example.com", "1.2.3.4"), ("cdn.example.com", "5.6.7.8")],
        )
        packet, flow_info = _wrap_as_udp_ip_packet(dns_response)
        cache.observe_dns_response(packet, flow_info)
        assert cache.lookup("1.2.3.4") == "cdn.example.com"
        assert cache.lookup("5.6.7.8") == "cdn.example.com"

    def test_uncompressed_name_also_parses(self):
        cache = dns_sniffer.DomainCache()
        dns_response = _build_dns_response(
            "sub.example.org", [("sub.example.org", "10.0.0.9")], use_compression=False
        )
        packet, flow_info = _wrap_as_udp_ip_packet(dns_response)
        cache.observe_dns_response(packet, flow_info)
        assert cache.lookup("10.0.0.9") == "sub.example.org"

    def test_lookup_returns_none_for_unknown_ip(self):
        cache = dns_sniffer.DomainCache()
        assert cache.lookup("8.8.8.8") is None

    def test_entry_expires_after_ttl(self, monkeypatch):
        cache = dns_sniffer.DomainCache()
        fake_time = [1000.0]
        monkeypatch.setattr(dns_sniffer.time, "monotonic", lambda: fake_time[0])

        dns_response = _build_dns_response("expiring.com", [("expiring.com", "1.1.1.1")])
        packet, flow_info = _wrap_as_udp_ip_packet(dns_response)
        cache.observe_dns_response(packet, flow_info)
        assert cache.lookup("1.1.1.1") == "expiring.com"

        fake_time[0] += dns_sniffer._CACHE_TTL_SECONDS + 1
        assert cache.lookup("1.1.1.1") is None

    def test_ignores_non_udp_packets(self):
        cache = dns_sniffer.DomainCache()
        dns_response = _build_dns_response("example.com", [("example.com", "1.1.1.1")])
        packet, flow_info = _wrap_as_udp_ip_packet(dns_response)
        flow_info["protocol"] = "TCP"
        cache.observe_dns_response(packet, flow_info)
        assert cache.lookup("1.1.1.1") is None

    def test_ignores_packets_not_from_port_53(self):
        cache = dns_sniffer.DomainCache()
        dns_response = _build_dns_response("example.com", [("example.com", "1.1.1.1")])
        packet, flow_info = _wrap_as_udp_ip_packet(dns_response, src_port=5353)
        cache.observe_dns_response(packet, flow_info)
        assert cache.lookup("1.1.1.1") is None

    def test_ignores_dns_queries_not_responses(self):
        """flags با bit QR=0 یعنی این یک Query است، نه Response -- باید نادیده گرفته بشه."""
        cache = dns_sniffer.DomainCache()
        header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)  # QR=0
        question = _encode_name("example.com") + struct.pack(">HH", 1, 1)
        packet, flow_info = _wrap_as_udp_ip_packet(header + question)
        cache.observe_dns_response(packet, flow_info)
        assert cache.lookup("1.1.1.1") is None

    def test_malformed_packet_never_raises(self):
        """
        این تابع رو مسیر داغِ هر بستهٔ برگشتی صدا می‌زنه (فایل ۰۹ راهنما)؛
        یک بستهٔ خراب/ناقص نباید هیچ استثنایی بالا بده.
        """
        cache = dns_sniffer.DomainCache()
        garbage_packet, flow_info = _wrap_as_udp_ip_packet(b"\x01\x02\x03")
        cache.observe_dns_response(garbage_packet, flow_info)  # نباید کرش کنه
        assert cache.lookup("1.1.1.1") is None

    def test_flow_info_none_is_ignored_safely(self):
        cache = dns_sniffer.DomainCache()
        cache.observe_dns_response(b"anything", None)  # نباید کرش کنه


@pytest.mark.parametrize("query_count", [0, 2])
def test_parse_handles_multiple_or_zero_questions(query_count):
    """qdcount غیر از ۱ هم (به‌ندرت) پیش میاد؛ پارسر نباید فرض کنه دقیقاً ۱ Question داره."""
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, query_count, 1, 0, 0)
    questions = b""
    for i in range(query_count):
        questions += _encode_name(f"q{i}.example.com") + struct.pack(">HH", 1, 1)

    answer_name = struct.pack(">H", 0xC000 | 12) if query_count else _encode_name("answer.com")
    answer = answer_name + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton("2.2.2.2")

    dns_response = header + questions + answer
    packet, flow_info = _wrap_as_udp_ip_packet(dns_response)

    cache = dns_sniffer.DomainCache()
    cache.observe_dns_response(packet, flow_info)
    assert cache.lookup("2.2.2.2") == "answer.com" or cache.lookup("2.2.2.2") is not None
