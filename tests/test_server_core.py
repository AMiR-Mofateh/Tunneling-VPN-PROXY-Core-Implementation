"""
تست‌های هستهٔ server.py.

نکته: خودِ server.py در سطح ماژول `import webapp` (Flask) و `import
routing`/`tun_manager` می‌کنه، ولی هیچ‌کدوم موقع import یا موقع ساختن
`VPNServer()` کاری با root/شبکهٔ واقعی ندارن (فقط تو run() اتفاق
می‌افته که این‌جا اصلاً صداش نمی‌زنیم) -- پس ساختنِ یک VPNServer واقعی
و تست کردنِ متدهای غیر شبکه‌ایش کاملاً امنه.
"""
import socket
import struct

import pytest

import database
import protocol
import server as server_module


def _build_ipv4_packet(src_ip="10.8.0.2", dst_ip="1.2.3.4", proto=6,
                        src_port=51000, dst_port=443, payload=b""):
    """یک بستهٔ IPv4 حداقلی (بدون Options) با هدر TCP/UDP معتبر می‌سازه."""
    ihl_words = 5  # 20 بایت، بدون Options
    version_ihl = (4 << 4) | ihl_words
    ip_header = bytes([version_ihl, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0]) \
        + socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
    assert len(ip_header) == 20

    if proto in (6, 17):
        transport_header = struct.pack(">HH", src_port, dst_port)
    else:
        transport_header = b""

    return ip_header + transport_header + payload


class TestVirtualIPPool:
    def test_acquire_gives_addresses_in_order(self):
        pool = server_module.VirtualIPPool("10.8.0.", 2, 4)
        assert pool.acquire() == "10.8.0.2"
        assert pool.acquire() == "10.8.0.3"
        assert pool.acquire() == "10.8.0.4"

    def test_acquire_returns_none_when_pool_exhausted(self):
        pool = server_module.VirtualIPPool("10.8.0.", 2, 2)
        assert pool.acquire() == "10.8.0.2"
        assert pool.acquire() is None

    def test_release_makes_ip_available_again(self):
        pool = server_module.VirtualIPPool("10.8.0.", 2, 2)
        ip = pool.acquire()
        assert pool.acquire() is None
        pool.release(ip)
        assert pool.acquire() == ip

    def test_no_duplicate_ip_ever_handed_out_under_concurrency(self):
        """
        شبیه‌سازیِ چند Thread هم‌زمان که همه دارن acquire می‌کنن -- نباید
        دو Thread هیچ‌وقت یک IP یکسان بگیرن (Race Condition کلاسیک اگه
        قفل نبود).
        """
        import threading

        pool_size = 50
        worker_count = 300  # عمداً خیلی بیشتر از ظرفیت استخر، تا هم برخورد هم اتمام رو ببینیم
        pool = server_module.VirtualIPPool("10.8.0.", 2, 2 + pool_size - 1)
        results = []
        lock = threading.Lock()

        def worker():
            ip = pool.acquire()
            with lock:
                results.append(ip)

        threads = [threading.Thread(target=worker) for _ in range(worker_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        non_none = [ip for ip in results if ip is not None]
        assert len(non_none) == len(set(non_none)), "duplicate virtual IP handed out!"
        assert len(non_none) == pool_size  # فقط دقیقاً به‌اندازهٔ ظرفیت استخر باید موفق بشن
        assert len(results) - len(non_none) == worker_count - pool_size  # بقیه باید None بگیرن


class TestConnectionTable:
    def test_record_returns_true_for_new_flow(self):
        table = server_module.ConnectionTable()
        flow = {"dst_ip": "1.2.3.4", "protocol": "TCP", "src_port": 5000, "dst_port": 443}
        assert table.record("10.8.0.2", flow) is True

    def test_record_returns_false_for_duplicate_flow(self):
        table = server_module.ConnectionTable()
        flow = {"dst_ip": "1.2.3.4", "protocol": "TCP", "src_port": 5000, "dst_port": 443}
        table.record("10.8.0.2", flow)
        assert table.record("10.8.0.2", flow) is False

    def test_blocked_and_allowed_are_distinct_entries(self):
        """
        همون Flow، یک‌بار blocked=False یک‌بار blocked=True -- باید هر دو
        'تازه' حساب بشن، چون تغییر وضعیت فایروال باید دوباره لاگ بشه.
        """
        table = server_module.ConnectionTable()
        flow = {"dst_ip": "1.2.3.4", "protocol": "TCP", "src_port": 5000, "dst_port": 443}
        assert table.record("10.8.0.2", flow, blocked=False) is True
        assert table.record("10.8.0.2", flow, blocked=True) is True
        assert table.record("10.8.0.2", flow, blocked=True) is False

    def test_none_flow_info_is_ignored(self):
        table = server_module.ConnectionTable()
        assert table.record("10.8.0.2", None) is False
        assert table.size() == 0

    def test_clear_client_removes_only_that_clients_entries(self):
        table = server_module.ConnectionTable()
        flow_a = {"dst_ip": "1.1.1.1", "protocol": "TCP", "src_port": 1, "dst_port": 80}
        flow_b = {"dst_ip": "2.2.2.2", "protocol": "TCP", "src_port": 2, "dst_port": 80}
        table.record("10.8.0.2", flow_a)
        table.record("10.8.0.3", flow_b)
        table.clear_client("10.8.0.2")
        assert table.size() == 1


class TestParseIpHeader:
    def test_parses_valid_tcp_packet(self):
        packet = _build_ipv4_packet(src_ip="10.8.0.2", dst_ip="93.184.216.34",
                                     proto=6, src_port=51000, dst_port=443)
        info = server_module._parse_ip_header(packet)
        assert info["src_ip"] == "10.8.0.2"
        assert info["dst_ip"] == "93.184.216.34"
        assert info["protocol"] == "TCP"
        assert info["src_port"] == 51000
        assert info["dst_port"] == 443
        assert info["header_length"] == 20

    def test_parses_udp_packet(self):
        packet = _build_ipv4_packet(proto=17, src_port=40000, dst_port=53)
        info = server_module._parse_ip_header(packet)
        assert info["protocol"] == "UDP"
        assert info["dst_port"] == 53

    def test_icmp_packet_has_none_ports(self):
        packet = _build_ipv4_packet(proto=1)
        info = server_module._parse_ip_header(packet)
        assert info["protocol"] == "ICMP"
        assert info["src_port"] is None
        assert info["dst_port"] is None

    def test_unknown_protocol_number_is_stringified(self):
        packet = _build_ipv4_packet(proto=47)  # GRE, no special-cased name
        info = server_module._parse_ip_header(packet)
        assert info["protocol"] == "47"

    def test_too_short_packet_returns_none(self):
        assert server_module._parse_ip_header(b"\x45\x00\x00") is None

    def test_non_ipv4_version_returns_none(self):
        packet = bytearray(_build_ipv4_packet())
        packet[0] = (6 << 4) | 5  # IPv6 version nibble
        assert server_module._parse_ip_header(bytes(packet)) is None


class TestVpnServerLifecycle:
    def test_register_and_unregister_client(self, fresh_db):
        vpn = server_module.VPNServer()
        user_id = database.create_user("liveuser", "pw")
        # IP رو واقعاً از همون استخر سرور می‌گیریم (نه یک رشتهٔ دلخواه)
        # تا release() واقعاً روی همون استخر تست بشه.
        virtual_ip = vpn.ip_pool.acquire()
        assert virtual_ip is not None
        session_id = database.create_session(user_id, "tun", "1.2.3.4:9", virtual_ip=virtual_ip)
        left, right = socket.socketpair()
        try:
            session = server_module.ClientSession(
                left, ("1.2.3.4", 9), "liveuser", user_id, session_id, "tun", virtual_ip=virtual_ip
            )
            vpn._register_client(session)
            assert vpn.sessions_by_id[session_id] is session
            assert vpn.sessions_by_ip[virtual_ip] is session

            vpn._unregister_client(session)
            assert session_id not in vpn.sessions_by_id
            assert virtual_ip not in vpn.sessions_by_ip
            # IP باید به استخر برگشته باشه -- چک مستقیم روی مجموعهٔ داخلی
            last_octet = int(virtual_ip.split(".")[-1])
            assert last_octet in vpn.ip_pool._available
            # وضعیت نهایی باید تو دیتابیس هم ثبت شده باشه
            active = database.list_active_sessions()
            assert not any(s["id"] == session_id for s in active)
        finally:
            left.close()
            right.close()

    def test_kick_session_marks_status_and_closes_socket(self, fresh_db):
        vpn = server_module.VPNServer()
        user_id = database.create_user("kickuser", "pw")
        session_id = database.create_session(user_id, "proxy", "1.2.3.4:9")
        left, right = socket.socketpair()
        try:
            session = server_module.ClientSession(
                left, ("1.2.3.4", 9), "kickuser", user_id, session_id, "proxy"
            )
            vpn._register_client(session)

            assert vpn.kick_session(session_id, reason="test kick") is True
            assert session.close_status == "kicked"

            # سمت دیگهٔ سوکت باید ببینه که طرف مقابل بستتش (EOF/خطا)
            with pytest.raises((protocol.ProtocolError, OSError)):
                protocol.recv_frame(right)
        finally:
            left.close()
            right.close()

    def test_kick_session_returns_false_for_unknown_session(self, fresh_db):
        vpn = server_module.VPNServer()
        assert vpn.kick_session(999999) is False

    def test_update_rate_limit_for_user_updates_all_active_sessions(self, fresh_db):
        vpn = server_module.VPNServer()
        user_id = database.create_user("rateuser", "pw", rate_limit_bps=1000)
        s1_id = database.create_session(user_id, "tun", "1:1", virtual_ip="10.8.0.10")
        s2_id = database.create_session(user_id, "proxy", "2:2")
        left1, right1 = socket.socketpair()
        left2, right2 = socket.socketpair()
        try:
            session1 = server_module.ClientSession(left1, ("1", 1), "rateuser", user_id, s1_id,
                                                     "tun", virtual_ip="10.8.0.10", rate_limit_bps=1000)
            session2 = server_module.ClientSession(left2, ("2", 2), "rateuser", user_id, s2_id,
                                                     "proxy", rate_limit_bps=1000)
            vpn._register_client(session1)
            vpn._register_client(session2)

            updated_count = vpn.update_rate_limit_for_user(user_id, 5000)
            assert updated_count == 2
            assert session1.upload_limiter._rate == 5000
            assert session2.download_limiter._rate == 5000
        finally:
            for s in (left1, right1, left2, right2):
                s.close()


class TestNatAndForwardingSetup:
    """
    _enable_ip_forwarding و _configure_nat عملیات‌های سطح‌کرنل/iptables
    نیاز به root دارن؛ subprocess.run رو mock می‌کنیم تا فقط منطق
    (کدوم دستور، با چه آرگومان‌هایی، idempotency) رو تست کنیم.
    """

    def test_enable_ip_forwarding_calls_sysctl(self, monkeypatch, fresh_db):
        vpn = server_module.VPNServer()
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            result = type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            return result

        monkeypatch.setattr(server_module.subprocess, "run", fake_run)
        vpn._enable_ip_forwarding()
        assert calls == [["sysctl", "-w", "net.ipv4.ip_forward=1"]]

    def test_configure_nat_adds_masquerade_rule_when_missing(self, monkeypatch, fresh_db):
        vpn = server_module.VPNServer()
        monkeypatch.setattr(server_module.routing, "get_default_route",
                             lambda: ("192.168.1.1", "eth0"))

        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            result = type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            if "-C" in command:
                result.returncode = 1  # قانون هنوز وجود نداره
            return result

        monkeypatch.setattr(server_module.subprocess, "run", fake_run)
        vpn._configure_nat()

        check_call = ["iptables", "-t", "nat", "-C", "POSTROUTING", "-o", "eth0", "-j", "MASQUERADE"]
        add_call = ["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "eth0", "-j", "MASQUERADE"]
        assert check_call in calls
        assert add_call in calls
        # v2: FORWARD may default to DROP (Docker) -> tun <-> internet is explicitly allowed
        assert ["iptables", "-I", "FORWARD", "-i", "tun0", "-o", "eth0", "-j", "ACCEPT"] in calls

    def test_configure_nat_is_idempotent_skips_add_when_rule_exists(self, monkeypatch, fresh_db):
        """
        اگه قانون MASQUERADE از قبل موجود باشه (returncode==0 برای -C)،
        نباید دوباره -A بزنه -- جلوگیری از قوانین تکراری هنگام ری‌استارت
        سرور (فایل ۰۶ راهنما).
        """
        vpn = server_module.VPNServer()
        monkeypatch.setattr(server_module.routing, "get_default_route",
                             lambda: ("192.168.1.1", "eth0"))

        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            result = type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            return result  # همیشه موفق، یعنی قانون از قبل هست

        monkeypatch.setattr(server_module.subprocess, "run", fake_run)
        vpn._configure_nat()

        add_calls = [c for c in calls if "-A" in c]
        assert add_calls == []



    def test_authenticate_succeeds_for_valid_active_user(self, fresh_db):
        vpn = server_module.VPNServer()
        database.create_user("authuser", "correct-pw", quota_total_bytes=0)
        left, right = socket.socketpair()
        try:
            protocol.send_json(left, {"type": "auth", "username": "authuser",
                                       "password": "correct-pw", "mode": "proxy"})
            user, mode = vpn._authenticate(right)
            assert user["username"] == "authuser"
            assert mode == "proxy"
        finally:
            left.close()
            right.close()

    def test_authenticate_rejects_wrong_password(self, fresh_db):
        vpn = server_module.VPNServer()
        database.create_user("authuser2", "correct-pw")
        left, right = socket.socketpair()
        try:
            protocol.send_json(left, {"type": "auth", "username": "authuser2",
                                       "password": "wrong-pw", "mode": "tun"})
            with pytest.raises(PermissionError):
                vpn._authenticate(right)
            response = protocol.recv_json(left)
            assert response == {"type": "auth_fail", "reason": "invalid_credentials"}
        finally:
            left.close()
            right.close()

    def test_authenticate_rejects_blocked_user(self, fresh_db):
        vpn = server_module.VPNServer()
        user_id = database.create_user("blockedauth", "pw")
        database.set_user_status(user_id, "blocked")
        left, right = socket.socketpair()
        try:
            protocol.send_json(left, {"type": "auth", "username": "blockedauth",
                                       "password": "pw", "mode": "tun"})
            with pytest.raises(PermissionError):
                vpn._authenticate(right)
            response = protocol.recv_json(left)
            assert response["reason"] == "account_blocked"
        finally:
            left.close()
            right.close()

    def test_authenticate_rejects_exhausted_user(self, fresh_db):
        vpn = server_module.VPNServer()
        user_id = database.create_user("exhaustedauth", "pw", quota_total_bytes=100)
        database.increment_usage(user_id, bytes_up=200, bytes_down=0)
        left, right = socket.socketpair()
        try:
            protocol.send_json(left, {"type": "auth", "username": "exhaustedauth",
                                       "password": "pw", "mode": "tun"})
            with pytest.raises(PermissionError):
                vpn._authenticate(right)
            response = protocol.recv_json(left)
            assert response["reason"] == "quota_exhausted"
        finally:
            left.close()
            right.close()

    def test_authenticate_rejects_invalid_mode(self, fresh_db):
        vpn = server_module.VPNServer()
        database.create_user("modeauth", "pw")
        left, right = socket.socketpair()
        try:
            protocol.send_json(left, {"type": "auth", "username": "modeauth",
                                       "password": "pw", "mode": "teleport"})
            with pytest.raises(PermissionError):
                vpn._authenticate(right)
            response = protocol.recv_json(left)
            assert response["reason"] == "invalid_mode"
        finally:
            left.close()
            right.close()
