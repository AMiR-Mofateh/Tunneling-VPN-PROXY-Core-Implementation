import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

import accounting
import auth_guard
import cli_ui
import config
import database
import dns_sniffer
import firewall
import metrics
import protocol
import proxy_server
import rate_limiter
import routing
import webapp
from version import CODENAME, __version__

try:
    import tun_manager
    TUN_MODE_SUPPORTED = True
    _TUN_UNAVAILABLE_REASON = None
except (RuntimeError, ImportError) as _tun_import_error:
    tun_manager = None
    TUN_MODE_SUPPORTED = False
    _TUN_UNAVAILABLE_REASON = str(_tun_import_error)


_SERVER_PING_INTERVAL = 5.0


def _interrupt_socket(sock: socket.socket) -> None:
    """
    Make the thread blocked in recv() on this client socket return right away.
    shutdown() does that on Linux; Windows ignores it for a recv() that is
    already blocked, so there the socket is closed as well (closing wakes it).
    """
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    if os.name == "nt":
        try:
            sock.close()
        except OSError:
            pass


class ClientSession:
    """نگهداری اطلاعات یک کلاینت متصل و فعال (هم برای TUN mode و هم Proxy mode)"""

    def __init__(self, sock: socket.socket, address, username: str, user_id: int,
                 db_session_id: int, mode: str, virtual_ip: str = None, rate_limit_bps=None,
                 server: "VPNServer" = None):
        self.sock = sock
        self.address = address
        self.username = username
        self.user_id = user_id
        self.db_session_id = db_session_id
        self.mode = mode
        self.virtual_ip = virtual_ip
        self.connected_at = time.time()
        self.server = server
        self.channel = protocol.channel_for(sock)
        self.meter = None
        self.mux = None
        self.mux_enabled = False
        self.rate_limit_bps = rate_limit_bps

        self.close_status = "closed"
        self.close_reason = None

        self.upload_limiter = rate_limiter.create_limiter(rate_limit_bps)
        self.download_limiter = rate_limiter.create_limiter(rate_limit_bps)

    # -- hooks used by proxy_server (v2) ------------------------------------------

    def is_blocked(self, dest_ip: str, dest_port, domain: str = None) -> bool:
        if self.server is not None:
            return self.server.firewall.is_blocked(self.user_id, dest_ip, dest_port, domain)
        return firewall.is_blocked(self.user_id, dest_ip, dest_port, domain=domain)

    def account(self, bytes_up: int, bytes_down: int) -> str:
        if self.meter is not None:
            if bytes_up:
                self.meter.add_up(bytes_up)
            if bytes_down:
                self.meter.add_down(bytes_down)
        if self.server is not None:
            return self.server.accountant.record(self.user_id, self.db_session_id, bytes_up, bytes_down)
        database.update_session_bytes(self.db_session_id, bytes_up=bytes_up, bytes_down=bytes_down)
        return database.increment_usage(self.user_id, bytes_up=bytes_up, bytes_down=bytes_down)

    def record_flow(self, dest_ip, dest_port, protocol, domain=None, blocked=False) -> None:
        if self.server is not None:
            self.server.flow_log.add(self.user_id, self.db_session_id, dest_ip, dest_port, protocol, domain, blocked)
        else:
            database.log_traffic(self.user_id, self.db_session_id, dest_ip, dest_port, protocol,
                                 domain=domain, blocked=blocked)

    def on_blocked(self, host, port) -> None:
        if self.server is not None:
            self.server.metrics.incr("blocked_flows")

    def on_quota_exhausted(self) -> None:
        if self.server is not None:
            self.server._notify_and_close(self, "quota_exceeded", "Data quota exceeded.", close_reason="quota")

    def log(self, message: str) -> None:
        cli_ui.info(message)

    def snapshot(self, live: dict = None) -> dict:
        live = live or (self.meter.as_dict() if self.meter is not None else {})
        streams = self.mux.stream_list() if self.mux is not None else []
        return {
            "id": self.db_session_id,
            "username": self.username,
            "user_id": self.user_id,
            "mode": self.mode,
            "mux": self.mux_enabled,
            "virtual_ip": self.virtual_ip,
            "client_addr": f"{self.address[0]}:{self.address[1]}" if isinstance(self.address, tuple) else str(self.address),
            "connected_at": self.connected_at,
            "duration": round(time.time() - self.connected_at),
            "rate_limit_bps": self.upload_limiter.rate_bps,
            "channel": self.channel.describe(),
            "traffic": live,
            "streams": {"active": len(streams), "opened": self.mux.streams_opened if self.mux else 0,
                        "top": sorted(streams, key=lambda s: -(s["bytes_received"] + s["bytes_sent"]))[:6]},
        }


class VirtualIPPool:
    """استخر آی‌پی‌های مجازی برای تخصیص پویا و یکتا به کلاینت‌ها (فقط TUN mode)"""

    def __init__(self, subnet_prefix: str, start: int, end: int):
        self._prefix = subnet_prefix
        self._capacity = end - start + 1
        self._available = set(range(start, end + 1))
        self._lock = threading.Lock()

    def acquire(self):
        """گرفتن یک آی‌پی آزاد از استخر؛ در صورت پر بودن ظرفیت، None برمی‌گرداند"""
        with self._lock:
            if not self._available:
                return None
            last_octet = min(self._available)
            self._available.remove(last_octet)
            return f"{self._prefix}{last_octet}"

    def release(self, ip: str) -> None:
        """بازگرداندن یک آی‌پی به استخر، پس از قطع اتصال کلاینت"""
        with self._lock:
            last_octet = int(ip.split(".")[-1])
            self._available.add(last_octet)

    def usage(self) -> dict:
        with self._lock:
            return {"capacity": self._capacity, "in_use": self._capacity - len(self._available)}


class ConnectionTable:
    """
    هر ورودی یک جریان (Flow) نشان می‌دهد: کدام کلاینت، به کدام مقصد با کدام
    پروتکل و کدام پورت مبدأ/مقصد در ارتباط بوده است. هدف، جلوگیری از تداخل
    بسته‌ها، ردیابی ارتباطات فعال، و تشخیص «Flow تازه» برای این‌که فقط یک‌بار
    به‌ازای هر مقصد جدید در دیتابیس ثبت بشه، نه به‌ازای تک‌تک بسته‌ها.
    """

    def __init__(self):
        self._entries = {}
        self._lock = threading.Lock()

    def record(self, virtual_ip: str, flow_info: dict, blocked: bool = False) -> bool:
        """
        ثبت یا به‌روزرسانی یک ورودی. خروجی True یعنی این ترکیب (Flow + وضعیت
        Blocked) کاملاً تازه‌ست؛ blocked بخشی از کلیده تا تغییر قانون فایروال
        دوباره در تاریخچه ثبت بشه.
        """
        if flow_info is None:
            return False
        key = (virtual_ip, flow_info["dst_ip"], flow_info["protocol"],
               flow_info["src_port"], flow_info["dst_port"], blocked)
        with self._lock:
            is_new = key not in self._entries
            self._entries[key] = time.time()
        return is_new

    def clear_client(self, virtual_ip: str) -> None:
        """حذف تمام ورودی‌های مربوط به یک کلاینت، هنگام قطع اتصال آن"""
        with self._lock:
            stale_keys = [key for key in self._entries if key[0] == virtual_ip]
            for key in stale_keys:
                del self._entries[key]

    def size(self) -> int:
        with self._lock:
            return len(self._entries)


def _parse_ip_header(packet: bytes):
    """
    استخراج اطلاعات پایهٔ هدر IPv4 یک بسته، برای ثبت در جدول اتصالات.
    در صورت شکست پارس (بستهٔ خیلی کوتاه یا غیر IPv4)، None برمی‌گرداند.
    """
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None

    header_length = (packet[0] & 0x0F) * 4
    protocol_number = packet[9]
    src_ip = socket.inet_ntoa(packet[12:16])
    dst_ip = socket.inet_ntoa(packet[16:20])

    src_port = dst_port = None
    if protocol_number in (6, 17) and len(packet) >= header_length + 4:
        src_port, dst_port = struct.unpack(">HH", packet[header_length:header_length + 4])

    protocol_name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(protocol_number, str(protocol_number))
    return {"src_ip": src_ip, "dst_ip": dst_ip, "protocol": protocol_name,
            "src_port": src_port, "dst_port": dst_port, "header_length": header_length}


def _raise_keyboard_interrupt(signum, frame):
    """SIGTERM (systemctl stop, docker stop) -> same graceful shutdown as Ctrl+C."""
    raise KeyboardInterrupt


def _peer_ip(sock: socket.socket) -> str:
    try:
        peer = sock.getpeername()
    except OSError:
        return "unknown"
    return peer[0] if isinstance(peer, tuple) and peer else "local"


class VPNServer:
    """نگهداری وضعیت مشترک بین تردهای مختلف و اجرای منطق اصلی سرور"""

    def __init__(self):
        self.ip_pool = VirtualIPPool(config.VPN_SUBNET_PREFIX,
                                     config.CLIENT_IP_POOL_START,
                                     config.CLIENT_IP_POOL_END)
        self.connection_table = ConnectionTable()
        self.domain_cache = dns_sniffer.DomainCache()

        self.sessions_by_id = {}
        self.sessions_by_ip = {}
        self.sessions_lock = threading.Lock()

        self.metrics = metrics.MetricsHub(config.METRICS_HISTORY_SECONDS)
        self.accountant = accounting.UsageAccountant(on_revoked=self._on_user_revoked)
        self.flow_log = accounting.FlowLogWriter()
        self.firewall = firewall.RuleCache()
        self.auth_guard = auth_guard.FailureTracker()
        self.started_at = time.time()

        self.server_tun_fd = None
        self.tun_enabled = False
        self.running = True

    # -- session registry ------------------------------------------------------------

    def _register_client(self, session: ClientSession, user: dict = None) -> None:
        if session.server is None:
            session.server = self
        session.meter = self.metrics.register(session.db_session_id)
        user = user or database.get_user_by_id(session.user_id)
        if user is not None:
            self.accountant.track_user(user)

        with self.sessions_lock:
            self.sessions_by_id[session.db_session_id] = session
            if session.mode == "tun":
                self.sessions_by_ip[session.virtual_ip] = session
            client_count = len(self.sessions_by_id)

        flavour = "TUN" if session.mode == "tun" else ("PROXY·MUX" if session.mux_enabled else "PROXY")
        ip_note = f" - Assigned IP: {session.virtual_ip}" if session.mode == "tun" else ""
        cli_ui.ok(f"Client '{session.username}' connected in {flavour} mode{ip_note} "
                  f"| {session.channel.suite} | Online clients: {client_count}")
        database.touch_user(session.user_id)
        database.log_event("session", f"{session.username} connected · {flavour}"
                           + (f" · {session.virtual_ip}" if session.virtual_ip else ""),
                           level="success", user_id=session.user_id)

    def _unregister_client(self, session: ClientSession) -> None:
        with self.sessions_lock:
            self.sessions_by_id.pop(session.db_session_id, None)
            if session.mode == "tun" and session.virtual_ip:
                self.sessions_by_ip.pop(session.virtual_ip, None)
            client_count = len(self.sessions_by_id)

        if session.mode == "tun" and session.virtual_ip:
            self.ip_pool.release(session.virtual_ip)
            self.connection_table.clear_client(session.virtual_ip)

        try:
            self.flow_log.flush()
            self.accountant.flush()
        except Exception as exc:
            cli_ui.warn(f"Accounting flush failed while closing session {session.db_session_id}: {exc}")
        self.accountant.untrack_user(session.user_id)
        self.metrics.unregister(session.db_session_id)

        reason = session.close_reason or ("kicked" if session.close_status == "kicked" else "client_disconnect")
        database.close_session(session.db_session_id, status=session.close_status, reason=reason)
        database.touch_user(session.user_id)
        level = "warn" if session.close_status == "kicked" or reason in ("timeout", "quota") else "info"
        database.log_event("session", f"{session.username} disconnected · {reason.replace('_', ' ')}",
                           level=level, user_id=session.user_id)
        cli_ui.gone(f"Client '{session.username}' ({session.mode}) disconnected [{reason}] "
                    f"| Online clients: {client_count}")

    def active_sessions(self) -> list:
        with self.sessions_lock:
            return list(self.sessions_by_id.values())

    # -- administrative actions ---------------------------------------------------------

    def _notify_and_close(self, session: ClientSession, msg_type: str, reason: str, close_reason: str = None) -> None:
        """
        ارسال best-effort یک پیام کنترلی، و بعد shutdown سوکت تا هر recv
        بلاک‌شده‌ای بلافاصله بیدار بشه و ترد مسئول همون کلاینت پاکسازی کنه.
        """
        if close_reason and not session.close_reason:
            session.close_reason = close_reason
        try:
            session.sock.settimeout(2)
            protocol.send_json(session.sock, {"type": msg_type, "reason": reason})
        except OSError:
            pass
        _interrupt_socket(session.sock)

    def kick_session(self, session_id: int, reason: str = "Disconnected by administrator") -> bool:
        """قطع اجباری یک نشست فعال (از پنل ادمین). True یعنی نشست پیدا و قطع شد."""
        with self.sessions_lock:
            session = self.sessions_by_id.get(session_id)
        if session is None:
            return False

        session.close_status = "kicked"
        session.close_reason = session.close_reason or "kicked"
        self.metrics.incr("kicks")
        self._notify_and_close(session, "kick", reason)
        return True

    def kick_user_sessions(self, user_id: int, reason: str, close_reason: str = "kicked") -> int:
        sessions = [s for s in self.active_sessions() if s.user_id == user_id]
        for session in sessions:
            session.close_status = "kicked"
            session.close_reason = close_reason
            self._notify_and_close(session, "kick", reason)
        return len(sessions)

    def update_rate_limit_for_user(self, user_id: int, rate_limit_bps) -> int:
        """
        وقتی ادمین محدودیت سرعت یک کاربر رو عوض می‌کنه، نشست‌های همین حالا
        فعال اون کاربر هم فوراً به‌روز می‌شن. خروجی: تعداد نشست‌های آپدیت‌شده.
        """
        with self.sessions_lock:
            sessions = [s for s in self.sessions_by_id.values() if s.user_id == user_id]
        for session in sessions:
            session.upload_limiter.update_rate(rate_limit_bps)
            session.download_limiter.update_rate(rate_limit_bps)
            session.rate_limit_bps = rate_limit_bps
        return len(sessions)

    def _on_user_revoked(self, user_id: int, status: str) -> None:
        """Called by the accountant when a user's DB status leaves 'active' (e.g. blocked from another process)."""
        if status == "blocked":
            self.kick_user_sessions(user_id, "Account blocked by administrator", close_reason="blocked")
        elif status == "exhausted":
            for session in [s for s in self.active_sessions() if s.user_id == user_id]:
                self._notify_and_close(session, "quota_exceeded", "Data quota exceeded.", close_reason="quota")

    # -- authentication --------------------------------------------------------------------

    def _authenticate(self, client_sock: socket.socket, details: dict = None) -> tuple:
        """
        دریافت اطلاعات کاربری و حالت درخواستی (tun/proxy) از کلاینت، اعتبارسنجی
        در برابر دیتابیس (Authentication) و بررسی سطح‌دسترسی (Authorization).
        v2: هر IP بعد از چند تلاش ناموفق پشت سر هم، موقتاً قفل می‌شه.
        موفق: (user، mode) برمی‌گردونه. ناموفق: PermissionError raise می‌کنه.
        """
        client_sock.settimeout(config.AUTH_TIMEOUT)
        try:
            request = protocol.recv_json(client_sock)
        except (protocol.ProtocolError, OSError, socket.timeout) as exc:
            raise PermissionError(f"Failed to receive authentication request: {exc}") from exc

        peer_ip = _peer_ip(client_sock)
        username = request.get("username")
        password = request.get("password")
        mode = request.get("mode", "tun")

        retry_after = self.auth_guard.retry_after(peer_ip)
        if retry_after > 0:
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "too_many_attempts",
                                             "retry_after": int(retry_after) + 1})
            raise PermissionError(f"Client {peer_ip} is locked out for {retry_after:.0f}s after repeated failures")

        user = database.verify_credentials(username, password)
        if user is None:
            self.metrics.incr("auth_failures")
            locked = self.auth_guard.record_failure(peer_ip)
            database.log_event("auth", f"Failed tunnel login for '{username}' from {peer_ip}", level="warn")
            if locked:
                database.log_event("auth", f"{peer_ip} locked out for {config.AUTH_LOCKOUT_SECONDS}s "
                                           f"after {config.AUTH_MAX_FAILURES} failed logins", level="alert")
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "invalid_credentials"})
            raise PermissionError(f"Authentication failed for user '{username}'")

        if user["status"] == "blocked":
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "account_blocked"})
            raise PermissionError(f"User '{username}' is blocked by the administrator")

        if user["status"] == "exhausted":
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "quota_exhausted"})
            raise PermissionError(f"User '{username}' has exhausted their data quota")

        if mode not in ("tun", "proxy"):
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "invalid_mode"})
            raise PermissionError(f"Invalid mode requested: '{mode}'")

        if mode == "tun" and not TUN_MODE_SUPPORTED:
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "tun_mode_unavailable_on_server"})
            raise PermissionError(
                f"Client requested TUN mode, but it is not supported on this server ({_TUN_UNAVAILABLE_REASON})"
            )

        self.auth_guard.record_success(peer_ip)
        if details is not None:
            details.update(request)
        return user, mode

    # -- connection handling -------------------------------------------------------------------

    def _handle_client(self, client_sock: socket.socket, address) -> None:
        session = None
        client_sock.settimeout(config.AUTH_TIMEOUT)
        try:
            try:
                channel = protocol.server_accept(client_sock)
            except protocol.HandshakeError as exc:
                self.metrics.incr("handshake_failures")
                cli_ui.warn(f"Handshake from {address[0]} rejected: {exc}")
                database.log_event("security", f"Handshake from {address[0]} rejected: {exc}", level="alert")
                return
            self.metrics.incr("handshakes")

            details = {}
            user, mode = self._authenticate(client_sock, details)
            client_addr = f"{address[0]}:{address[1]}"

            if mode == "proxy":
                use_mux = bool(details.get("mux"))
                db_session_id = database.create_session(user["id"], "proxy", client_addr, cipher=channel.suite)
                session = ClientSession(client_sock, address, user["username"], user["id"],
                                        db_session_id, "proxy", rate_limit_bps=user["rate_limit_bps"], server=self)
                session.mux_enabled = use_mux

                protocol.send_json(client_sock, {"type": "auth_ok", "mux": use_mux, "session_id": db_session_id,
                                                 "server": f"aurora/{__version__}"})
                client_sock.settimeout(None)
                self._register_client(session, user)
                if use_mux:
                    proxy_server.handle_mux_session(session, on_control=lambda message: self._on_client_control(session, message))
                else:
                    proxy_server.handle_proxy_session(session)
                return

            virtual_ip = self.ip_pool.acquire()
            if virtual_ip is None:
                protocol.send_json(client_sock, {"type": "auth_fail", "reason": "server_full"})
                cli_ui.warn(f"Server IP pool is full - Connection rejected for {address[0]}:{address[1]}")
                return

            db_session_id = database.create_session(user["id"], "tun", client_addr, virtual_ip=virtual_ip,
                                                    cipher=channel.suite)
            session = ClientSession(client_sock, address, user["username"], user["id"],
                                    db_session_id, "tun", virtual_ip=virtual_ip,
                                    rate_limit_bps=user["rate_limit_bps"], server=self)

            protocol.send_json(client_sock, {
                "type": "auth_ok",
                "assigned_ip": virtual_ip,
                "subnet_cidr": config.VPN_CIDR,
                "mtu": config.MTU,
                "session_id": db_session_id,
                "server": f"aurora/{__version__}",
            })

            client_sock.settimeout(None)
            self._register_client(session, user)
            self._forward_client_to_tun(session)

        except PermissionError as exc:
            cli_ui.warn(f"Connection rejected from {address[0]}:{address[1]}: {exc}")
        except protocol.ProtocolError as exc:
            if session is not None and not session.close_reason and not isinstance(exc, protocol.ConnectionClosed):
                session.close_reason = "protocol_error"
        except OSError:
            pass
        except Exception as exc:
            cli_ui.error(f"Unexpected error while handling client {address}: {exc}")
        finally:
            if session is not None:
                self._unregister_client(session)
            client_sock.close()

    def _on_client_control(self, session: ClientSession, message: dict) -> None:
        if message.get("type") == "bye":
            session.close_reason = session.close_reason or "client_exit"
            _interrupt_socket(session.sock)

    def _forward_client_to_tun(self, session: ClientSession) -> None:
        """
        خواندن پیوستهٔ بسته از کلاینت، فایروال، محدودیت سرعت، ثبت Flow های
        تازه در تاریخچه، حسابداری مصرف (در حافظه، با Flush دوره‌ای) و تزریق به TUN.
        """
        while self.running:
            try:
                ip_packet = protocol.recv_ip_packet(session.sock)
            except protocol.ControlMessage as exc:
                if exc.message.get("type") == "bye":
                    session.close_reason = session.close_reason or "client_exit"
                    return
                continue

            flow_info = _parse_ip_header(ip_packet)
            domain = self.domain_cache.lookup(flow_info["dst_ip"]) if flow_info else None

            if flow_info is not None and self.firewall.is_blocked(session.user_id, flow_info["dst_ip"],
                                                                  flow_info["dst_port"], domain):
                self.metrics.incr("blocked_packets")
                if self.connection_table.record(session.virtual_ip, flow_info, blocked=True):
                    self.metrics.incr("blocked_flows")
                    session.record_flow(flow_info["dst_ip"], flow_info["dst_port"], flow_info["protocol"],
                                        domain, blocked=True)
                continue

            packet_size = len(ip_packet)
            if not session.upload_limiter.consume_or_drop(packet_size):
                self.metrics.incr("policed_packets")
                continue

            if self.connection_table.record(session.virtual_ip, flow_info, blocked=False):
                session.record_flow(flow_info["dst_ip"], flow_info["dst_port"], flow_info["protocol"], domain)

            status = session.account(packet_size, 0)
            tun_manager.write_packet(self.server_tun_fd, ip_packet)

            if status == "exhausted":
                self._notify_and_close(session, "quota_exceeded", "Data quota exceeded.", close_reason="quota")
                return

    def _tun_reader_loop(self) -> None:
        """
        بسته‌هایی که از اینترنت برمی‌گردن (بعد از NAT) روی TUN سرور ظاهر می‌شن؛
        آدرس مقصد بسته (آی‌پی مجازی یکتای هر کلاینت) مشخص می‌کنه به کدوم
        کلاینت برگرده. پاسخ‌های DNS هم این‌جا برای تشخیص دامنه شنود می‌شن.
        """
        while self.running:
            try:
                ip_packet = tun_manager.read_packet(self.server_tun_fd, config.MTU)

                flow_info = _parse_ip_header(ip_packet)
                if flow_info is None:
                    continue

                self.domain_cache.observe_dns_response(ip_packet, flow_info)

                with self.sessions_lock:
                    session = self.sessions_by_ip.get(flow_info["dst_ip"])
                if session is None:
                    continue

                packet_size = len(ip_packet)
                if not session.download_limiter.consume_or_drop(packet_size):
                    self.metrics.incr("policed_packets")
                    continue

                status = session.account(0, packet_size)
                try:
                    protocol.send_ip_packet(session.sock, ip_packet)
                except OSError:
                    pass

                if status == "exhausted":
                    self._notify_and_close(session, "quota_exceeded", "Data quota exceeded.", close_reason="quota")
            except Exception as exc:
                if self.running:
                    cli_ui.error(f"Unexpected error in TUN reader loop: {exc}")

    def _heartbeat_reaper(self) -> None:
        """Dead-peer detection: drop v2 sessions whose client stopped sending anything (not even PINGs)."""
        last_tick = time.monotonic()
        quiet_until = 0.0
        while self.running:
            time.sleep(2)
            now = time.monotonic()
            if now - last_tick > 6:
                # The server itself was suspended: clients could not reach us, so
                # give them a full heartbeat interval to check in before judging.
                quiet_until = now + config.HEARTBEAT_INTERVAL + 5
            last_tick = now
            if now < quiet_until:
                continue
            for session in self.active_sessions():
                channel = session.channel
                if "heartbeat" not in channel.peer_features:
                    continue  # v1/legacy peers would not understand a PING frame
                if now - channel.stats.last_ping >= _SERVER_PING_INTERVAL:
                    try:
                        channel.send_ping()  # the PONG gives the dashboard a live RTT per client
                    except OSError:
                        pass
                if channel.silence_seconds() > config.HEARTBEAT_TIMEOUT:
                    self.metrics.incr("heartbeat_timeouts")
                    cli_ui.warn(f"Client '{session.username}' missed its heartbeats - dropping the session")
                    self._notify_and_close(session, "timeout", "No heartbeat received", close_reason="timeout")

    # -- system configuration ------------------------------------------------------------------

    def _enable_ip_forwarding(self) -> None:
        """فعال‌سازی IP Forwarding در هستهٔ لینوکس - پیش‌نیاز NAT"""
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=True,
                       capture_output=True, text=True)
        cli_ui.info("IP Forwarding enabled")

    def _configure_nat(self) -> None:
        """
        فعال‌سازی خودکار NAT/Masquerade روی اینترفیس متصل به اینترنت سرور.
        بدون این تنظیم، بسته‌های خارج‌شده از TUN هرگز به اینترنت نمی‌رسند.
        """
        _, internet_interface = routing.get_default_route()
        if not internet_interface:
            raise RuntimeError("the server has no default route, so there is no internet interface to NAT onto")

        already_exists = subprocess.run(
            ["iptables", "-t", "nat", "-C", "POSTROUTING", "-o", internet_interface, "-j", "MASQUERADE"],
            capture_output=True,
        ).returncode == 0

        if not already_exists:
            subprocess.run(
                ["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", internet_interface, "-j", "MASQUERADE"],
                check=True, capture_output=True, text=True,
            )

        # Hosts with Docker (and many hardened distros) default the FORWARD chain to DROP,
        # which silently black-holes tunneled packets; allow tun <-> internet explicitly.
        for rule in (["-i", config.TUN_NAME, "-o", internet_interface, "-j", "ACCEPT"],
                     ["-i", internet_interface, "-o", config.TUN_NAME, "-m", "conntrack",
                      "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]):
            if subprocess.run(["iptables", "-C", "FORWARD", *rule], capture_output=True).returncode != 0:
                subprocess.run(["iptables", "-I", "FORWARD", *rule], check=True, capture_output=True, text=True)

        cli_ui.info(f"NAT/Masquerade rule enabled on internet interface '{internet_interface}'")

    # -- dashboard data ----------------------------------------------------------------------------

    def live_snapshot(self) -> dict:
        snapshot = self.metrics.snapshot()
        per_session = snapshot.pop("sessions")
        sessions = [s.snapshot(per_session.get(s.db_session_id)) for s in self.active_sessions()]
        return {
            "server": {
                "version": __version__,
                "codename": CODENAME,
                "uptime_seconds": round(time.time() - self.started_at),
                "tun_enabled": self.tun_enabled,
                "cipher_suite": config.CIPHER_SUITE,
                "legacy_clients": bool(config.ALLOW_LEGACY_CLIENTS),
                "listen": f"{config.BIND_IP}:{config.SERVER_PORT}",
                "fragment_size": config.FRAGMENT_SIZE,
                "heartbeat_interval": config.HEARTBEAT_INTERVAL,
                "heartbeat_timeout": config.HEARTBEAT_TIMEOUT,
                "mux": config.MUX_ENABLED,
            },
            "metrics": snapshot,
            "sessions": sessions,
            "connection_table": self.connection_table.size(),
            "ip_pool": self.ip_pool.usage(),
            "auth_lockouts": self.auth_guard.locked_keys(),
        }

    # -- main loop -----------------------------------------------------------------------------------

    @staticmethod
    def _warn_about_default_secrets() -> None:
        """Loud start-up reminders when the publicly documented defaults are still in use."""
        if config.CIPHER_SUITE == "aead" and config.TUNNEL_PSK == config.DEFAULT_TUNNEL_PSK:
            cli_ui.warn("The tunnel PSK is the public default from config.py - set VPN_TUNNEL_PSK "
                        "(same value on the server and every client) outside a lab")
        if database.verify_credentials(config.DEFAULT_ADMIN_USERNAME, config.DEFAULT_ADMIN_PASSWORD):
            cli_ui.warn(f"Panel login '{config.DEFAULT_ADMIN_USERNAME}' still has the default password "
                        f"'{config.DEFAULT_ADMIN_PASSWORD}' - change it after the first login")

    def run(self) -> None:
        cli_ui.banner("Server", [
            ("Tunnel", f"{config.BIND_IP}:{config.SERVER_PORT}  ({'TUN + Proxy' if TUN_MODE_SUPPORTED else 'Proxy only'})"),
            ("Web panel", f"http://{config.WEB_HOST}:{config.WEB_PORT}"),
            ("Cipher", f"{config.CIPHER_SUITE}"
                       + ("  (+ legacy v1 clients)" if config.ALLOW_LEGACY_CLIENTS else "")),
            ("Keep-alive", f"ping every {config.HEARTBEAT_INTERVAL:g}s · timeout {config.HEARTBEAT_TIMEOUT:g}s"),
            ("Fragmentation", f"> {config.FRAGMENT_SIZE} B per frame" if config.FRAGMENT_SIZE else "off"),
            ("Database", config.DB_PATH),
        ])

        database.init_db()
        stale = database.close_stale_sessions()
        if stale:
            cli_ui.warn(f"Closed {stale} session(s) left active by a previous run")
        cli_ui.info(f"Database ready at '{config.DB_PATH}'")
        database.log_event("system", f"Server started · v{__version__} \"{CODENAME}\"", level="success")

        self.metrics.start()
        self.accountant.start()
        self.flow_log.start()

        webapp.configure_request_logging()
        web_app = webapp.create_app(vpn_server=self)
        threading.Thread(
            target=lambda: web_app.run(host=config.WEB_HOST, port=config.WEB_PORT,
                                       debug=False, use_reloader=False, threaded=True),
            daemon=True,
        ).start()
        cli_ui.info(f"Web panel listening on http://{config.WEB_HOST}:{config.WEB_PORT}")
        self._warn_about_default_secrets()

        if TUN_MODE_SUPPORTED:
            server_tun_ip_cidr = f"{config.SERVER_TUN_IP}/{config.VPN_CIDR}"
            self.server_tun_fd = tun_manager.create_configured_tun(
                config.TUN_NAME, server_tun_ip_cidr, config.MTU
            )
            self.tun_enabled = True

            try:
                self._enable_ip_forwarding()
                self._configure_nat()
            except (subprocess.CalledProcessError, RuntimeError) as exc:
                cli_ui.warn(f"Automatic NAT/Forwarding configuration failed ({exc})")
                cli_ui.warn("Please run the manual commands listed in README.md")

            threading.Thread(target=self._tun_reader_loop, daemon=True).start()
        else:
            cli_ui.warn("TUN mode needs Linux (/dev/net/tun) - this server accepts proxy-mode clients only")

        threading.Thread(target=self._heartbeat_reaper, daemon=True).start()

        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((config.BIND_IP, config.SERVER_PORT))
        server_socket.listen(config.LISTEN_BACKLOG)
        cli_ui.ok(f"VPN server listening on {config.BIND_IP}:{config.SERVER_PORT}")

        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _raise_keyboard_interrupt)

        try:
            while True:
                client_sock, address = server_socket.accept()
                client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                # Small control frames (stream replies, PONGs) must not wait for Nagle + delayed ACK.
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                threading.Thread(
                    target=self._handle_client, args=(client_sock, address), daemon=True
                ).start()
        except KeyboardInterrupt:
            print()
            cli_ui.info("Shutting down server...")
        finally:
            self.shutdown()
            server_socket.close()

    def shutdown(self) -> None:
        sessions = self.active_sessions()
        for session in sessions:
            self._notify_and_close(session, "server_shutdown", "The server is shutting down", close_reason="server_shutdown")
        deadline = time.time() + 3
        while self.active_sessions() and time.time() < deadline:
            time.sleep(0.1)
        self.running = False
        self.flow_log.stop()
        self.accountant.stop()
        self.metrics.stop()
        database.log_event("system", "Server stopped", level="info")
        if self.server_tun_fd is not None:
            tun_manager.close_tun(self.server_tun_fd)
            self.server_tun_fd = None


if __name__ == "__main__":
    if TUN_MODE_SUPPORTED and os.geteuid() != 0:
        sys.exit("[!] Root privileges are required for TUN mode. Please run with sudo.")

    VPNServer().run()
