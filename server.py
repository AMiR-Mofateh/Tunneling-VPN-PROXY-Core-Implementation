import os
import socket
import struct
import subprocess
import sys
import threading
import time

import config
import database
import dns_sniffer
import firewall
import protocol
import proxy_server
import rate_limiter
import routing
import webapp


try:
    import tun_manager
    TUN_MODE_SUPPORTED = True
except RuntimeError as _tun_import_error:
    tun_manager = None
    TUN_MODE_SUPPORTED = False
    _TUN_UNAVAILABLE_REASON = str(_tun_import_error)


# ====================
# ساختارهای داده کمکی
# ====================

class ClientSession:
    """نگهداری اطلاعات یک کلاینت متصل و فعال (هم برای TUN mode و هم Proxy mode)"""

    def __init__(self, sock: socket.socket, address, username: str, user_id: int,
                 db_session_id: int, mode: str, virtual_ip: str = None, rate_limit_bps=None):
        self.sock = sock
        self.address = address
        self.username = username
        self.user_id = user_id
        self.db_session_id = db_session_id
        self.mode = mode                # "tun" یا "proxy"
        self.virtual_ip = virtual_ip    # فقط برای TUN mode پر می‌شه
        self.connected_at = time.time()
        # پیش‌فرض یعنی قط  عادی؛ kick_session این رو به "kicked" تغییر
        # می‌ده تا _unregister_client وضعیت درست رو تو دیتابیس ثبت کنه
        self.close_status = "closed"

        # بخش ۳.۱: هر جهت (آپلود/دانلود) سطل توکن مستقل خودش رو داره تا
        # اشباع یکی، اون‌یکی رو محدود نکنه. rate_limit_bps=None یعنی نامحدود.
        self.upload_limiter = rate_limiter.create_limiter(rate_limit_bps)
        self.download_limiter = rate_limiter.create_limiter(rate_limit_bps)


class VirtualIPPool:
    """استخر آی‌پی‌های مجازی برای تخصیص پویا و یکتا به کلاینت‌ها (فقط TUN mode)"""

    def __init__(self, subnet_prefix: str, start: int, end: int):
        self._prefix = subnet_prefix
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


class ConnectionTable:
    """
    هر ورودی یک جریان (Flow) نشان می‌دهد: کدام کلاینت، به کدام مقصد با
    کدام پروتکل و کدام پورت مبدأ/مقصد در ارتباط بوده است. هدف، جلوگیری
    از تداخل بسته‌ها، امکان ردیابی/دیباگ ارتباطات فعال در لایهٔ انتقال، و
    (فاز ۲) تشخیص «Flow تازه» برای این‌که فقط یک‌بار به‌ازای هر مقصد
    جدید در دیتابیس ثبت بشه، نه به‌ازای تک‌تک بسته‌ها.
    """

    def __init__(self):
        self._entries = {}
        self._lock = threading.Lock()

    def record(self, virtual_ip: str, flow_info: dict, blocked: bool = False) -> bool:
        """
        ثبت یا به‌روزرسانی یک ورودی جدول بر اساس بستهٔ IP دریافت‌شده.
        خروجی True یعنی این ترکیب (Flow + وضعیت Blocked) کاملاً تازه‌ست.
        blocked عمداً بخشی از کلید یکتایی‌ست: وقتی ادمین یک قانون فایروال
        رو حذف/اضافه می‌کنه، همون Flow قبلی حالا با وضعیت متفاوتی دیده
        می‌شه و باید دوباره در تاریخچهٔ ترافیک ثبت بشه (بخش ۶.۳).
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
    if protocol_number in (6, 17) and len(packet) >= header_length + 4:  # TCP=6, UDP=17
        src_port, dst_port = struct.unpack(">HH", packet[header_length:header_length + 4])

    protocol_name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(protocol_number, str(protocol_number))
    return {"src_ip": src_ip, "dst_ip": dst_ip, "protocol": protocol_name,
            "src_port": src_port, "dst_port": dst_port, "header_length": header_length}


# =============
# کلاس اصلی سرور
# =============

class VPNServer:
    """نگهداری وضعیت مشترک بین تردهای مختلف و اجرای منطق اصلی سرور"""

    def __init__(self):
        self.ip_pool = VirtualIPPool(config.VPN_SUBNET_PREFIX,
                                     config.CLIENT_IP_POOL_START,
                                     config.CLIENT_IP_POOL_END)
        self.connection_table = ConnectionTable()
        # بخش ۴.۱: کش سراسری IP->دامنه، پر شده از روی پاسخ‌های DNS دیده‌شده
        # (فقط TUN mode بهش نیاز داره - Proxy mode دامنه رو مستقیم از SOCKS5 داره)
        self.domain_cache = dns_sniffer.DomainCache()

        # کلید universal (هم TUN هم Proxy) - همون id ردیف sessions تو
        # دیتابیس. پنل ادمین (لایه ۵) دقیقاً با همین id، Kick می‌کنه.
        self.sessions_by_id = {}
        # فقط TUN mode: برای مسیریابی بستهٔ برگشتی (بخش ۴.۲)، چون هر
        # کلاینت TUN یک آی‌پی مجازی یکتا داره
        self.sessions_by_ip = {}
        self.sessions_lock = threading.Lock()

        self.server_tun_fd = None
        self.running = True

    # ----------------------------
    # مانیتورینگ کلاینت‌ها (بخش‌های ۴.۱ / ۴.۳)
    # ----------------------------
    def _register_client(self, session: ClientSession) -> None:
        with self.sessions_lock:
            self.sessions_by_id[session.db_session_id] = session
            if session.mode == "tun":
                self.sessions_by_ip[session.virtual_ip] = session
            client_count = len(self.sessions_by_id)
        ip_note = f" - Assigned IP: {session.virtual_ip}" if session.mode == "tun" else ""
        print(f"[+] Client '{session.username}' connected in {session.mode.upper()} mode{ip_note} "
              f"| Online clients: {client_count}")

    def _unregister_client(self, session: ClientSession) -> None:
        with self.sessions_lock:
            self.sessions_by_id.pop(session.db_session_id, None)
            if session.mode == "tun" and session.virtual_ip:
                self.sessions_by_ip.pop(session.virtual_ip, None)
            client_count = len(self.sessions_by_id)

        if session.mode == "tun" and session.virtual_ip:
            self.ip_pool.release(session.virtual_ip)
            self.connection_table.clear_client(session.virtual_ip)

        database.close_session(session.db_session_id, status=session.close_status)
        print(f"[-] Client '{session.username}' ({session.mode}) disconnected "
              f"| Online clients: {client_count}")

    # ------------------------------------------------------------
    # ارسال پیام کنترلی + قطع  اجباری سوکت (Kick دستی یا اتمام سهمیه)
    # ------------------------------------------------------------
    def _notify_and_close(self, session: ClientSession, msg_type: str, reason: str) -> None:
        """
        ارسال best-effort یک پیام کنترلی، و بعد shutdown سوکت تا هر recv
        بلاک‌شده‌ای (چه تو ترد این کلاینت، چه تو ترد _tun_reader_loop)
        بلافاصله بیدار بشه و ترد مسئول همون کلاینت وارد مسیر پاکسازی بشه.
        """
        try:
            session.sock.settimeout(2)
            protocol.send_json(session.sock, {"type": msg_type, "reason": reason})
        except OSError:
            pass
        try:
            session.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def kick_session(self, session_id: int, reason: str = "Disconnected by administrator") -> bool:
        """
        قط  اجباری یک نشست فعال، صدا زده می‌شه از پنل ادمین (بخش ۴.۳).
        خروجی True یعنی نشستی با این id فعال پیدا و قط  شد، وگرنه False.
        """
        with self.sessions_lock:
            session = self.sessions_by_id.get(session_id)
        if session is None:
            return False

        session.close_status = "kicked"
        self._notify_and_close(session, "kick", reason)
        return True

    def update_rate_limit_for_user(self, user_id: int, rate_limit_bps) -> int:
        """
        وقتی ادمین از پنل وب محدودیت سرعت یک کاربر رو عوض می‌کنه (علاوه بر
        ذخیره تو دیتابیس با database.set_rate_limit)، این متد صدا زده
        می‌شه تا نشست‌های همین حالا فعال آن کاربر هم فوراً به‌روز بشن، نه
        فقط اتصال‌های بعدی. خروجی: تعداد نشست‌هایی که آپدیت شدن.
        """
        with self.sessions_lock:
            sessions = [s for s in self.sessions_by_id.values() if s.user_id == user_id]
        for session in sessions:
            session.upload_limiter.update_rate(rate_limit_bps)
            session.download_limiter.update_rate(rate_limit_bps)
        return len(sessions)

    # --------------------
    # احراز هویت (بخش ۲)
    # --------------------
    def _authenticate(self, client_sock: socket.socket) -> tuple:
        """
        دریافت اطلاعات کاربری و حالت درخواستی (tun/proxy) از کلاینت،
        اعتبارسنجی در برابر دیتابیس (Authentication) و بررسی سطح‌دسترسی
        (Authorization: بلاک نبودن، اتمام‌نیافتن سهمیه).
        موفق: (user، mode) برمی‌گردونه. ناموفق: PermissionError raise می‌کنه.
        """
        client_sock.settimeout(config.AUTH_TIMEOUT)
        try:
            request = protocol.recv_json(client_sock)
        except (protocol.ProtocolError, OSError, socket.timeout) as exc:
            raise PermissionError(f"Failed to receive authentication request: {exc}") from exc

        username = request.get("username")
        password = request.get("password")
        mode = request.get("mode", "tun")

        # ---- Authentication ----
        user = database.verify_credentials(username, password)
        if user is None:
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "invalid_credentials"})
            raise PermissionError(f"Authentication failed for user '{username}'")

        # ---- Authorization ----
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

        return user, mode

    # -------------------------------------------------------------------
    # رشتهٔ اختصاصی هر کلاینت: احراز هویت + مسیر TUN یا Proxy
    # -------------------------------------------------------------------
    def _handle_client(self, client_sock: socket.socket, address) -> None:
        session = None
        try:
            user, mode = self._authenticate(client_sock)
            client_addr = f"{address[0]}:{address[1]}"

            if mode == "proxy":
                db_session_id = database.create_session(user["id"], "proxy", client_addr)
                session = ClientSession(client_sock, address, user["username"], user["id"],
                                         db_session_id, "proxy", rate_limit_bps=user["rate_limit_bps"])

                protocol.send_json(client_sock, {"type": "auth_ok"})
                client_sock.settimeout(None)
                self._register_client(session)
                proxy_server.handle_proxy_session(session)
                return

            # از اینجا به بعد فقط مسیر TUN mode است
            virtual_ip = self.ip_pool.acquire()
            if virtual_ip is None:
                protocol.send_json(client_sock, {"type": "auth_fail", "reason": "server_full"})
                print(f"[!] Server IP pool is full - Connection rejected for {address}")
                return

            db_session_id = database.create_session(user["id"], "tun", client_addr, virtual_ip=virtual_ip)
            session = ClientSession(client_sock, address, user["username"], user["id"],
                                     db_session_id, "tun", virtual_ip=virtual_ip,
                                     rate_limit_bps=user["rate_limit_bps"])

            protocol.send_json(client_sock, {
                "type": "auth_ok",
                "assigned_ip": virtual_ip,
                "subnet_cidr": config.VPN_CIDR,
            })

            client_sock.settimeout(None)  # از اینجا به بعد، یک اتصال بلندمدت تونل است
            self._register_client(session)
            self._forward_client_to_tun(session)

        except PermissionError as exc:
            print(f"[!] Connection rejected from {address}: {exc}")
        except protocol.ProtocolError:
            pass  # قطع عادی یا ناگهانی اتصال کلاینت
        except OSError:
            pass
        except Exception as exc:
            # محافظت در برابر خطاهای غیرمنتظره (مثلاً یک قفل موقت دیتابیس)
            # تا فقط ترد همین یک کلاینت متاثر بشه، نه کل سرور
            print(f"[!] Unexpected error while handling client {address}: {exc}")
        finally:
            if session is not None:
                self._unregister_client(session)
            client_sock.close()

    def _forward_client_to_tun(self, session: ClientSession) -> None:
        """
        خواندن پیوستهٔ بسته از کلاینت، ثبت در جدول اتصالات + تاریخچهٔ
        ترافیک (بخش ۴.۱)، به‌روزرسانی آمار مصرف (بخش ۲: Accounting)،
        بررسی اتمام سهمیه (بخش ۳.۲)، و در نهایت تزریق به TUN.
        """
        while self.running:
            ip_packet = protocol.recv_ip_packet(session.sock)
            flow_info = _parse_ip_header(ip_packet)

            # بخش ۶.۲: فایروال - همین اول چک می‌شه، قبل از محدودیت سرعت یا
            # حسابداری، چون یک بستهٔ مسدودشده اصلاً نباید به مقصد برسه یا
            # روی سهمیهٔ کاربر حساب بشه
            if flow_info is not None and firewall.is_blocked(session.user_id, flow_info["dst_ip"], flow_info["dst_port"]):
                if self.connection_table.record(session.virtual_ip, flow_info, blocked=True):
                    domain = self.domain_cache.lookup(flow_info["dst_ip"])
                    database.log_traffic(session.user_id, session.db_session_id, flow_info["dst_ip"],
                                          flow_info["dst_port"], flow_info["protocol"], domain=domain, blocked=True)
                continue

            packet_size = len(ip_packet)

            # بخش ۳.۱: محدودیت سرعت (Policing) - اول از همه، چون اگه بسته
            # همین‌جا دور انداخته بشه نباید حساب مصرف/تاریخچه‌ی ترافیک رو درگیر کنه
            if not session.upload_limiter.consume_or_drop(packet_size):
                continue

            is_new_flow = self.connection_table.record(session.virtual_ip, flow_info, blocked=False)
            if is_new_flow:
                domain = self.domain_cache.lookup(flow_info["dst_ip"]) if flow_info else None
                database.log_traffic(session.user_id, session.db_session_id, flow_info["dst_ip"],
                                      flow_info["dst_port"], flow_info["protocol"], domain=domain)

            database.update_session_bytes(session.db_session_id, bytes_up=packet_size, bytes_down=0)
            new_status = database.increment_usage(session.user_id, bytes_up=packet_size, bytes_down=0)

            tun_manager.write_packet(self.server_tun_fd, ip_packet)

            if new_status == "exhausted":
                self._notify_and_close(session, "quota_exceeded", "Data quota exceeded.")
                return

    # -------------------------------------------------------------------
    # رشتهٔ خواندن از TUN سرور و هدایت بسته به کلاینت مناسب (مسیر برگشتی)
    # -------------------------------------------------------------------
    def _tun_reader_loop(self) -> None:
        """
        بسته‌هایی که از اینترنت به سرور برمی‌گردند (پس از NAT توسط کرنل)،
        روی همین اینترفیس TUN سرور ظاهر می‌شوند. چون هر کلاینت یک آی‌پی
        مجازی یکتا دارد، آدرس مقصد بسته دقیقاً مشخص می‌کند این بسته باید
        به کدام کلاینت برگردد (بخش ۴.۲). این مسیر دانلود هم باید در آمار
        مصرف کاربر لحاظ بشه (بخش ۲: Accounting).
        """
        while self.running:
            try:
                ip_packet = tun_manager.read_packet(self.server_tun_fd, config.MTU)

                flow_info = _parse_ip_header(ip_packet)
                if flow_info is None:
                    continue

                # بخش ۴.۱: اگه این بسته یک پاسخ DNS باشه، جفت دامنه/IP رو تو کش ذخیره کن
                self.domain_cache.observe_dns_response(ip_packet, flow_info)

                with self.sessions_lock:
                    session = self.sessions_by_ip.get(flow_info["dst_ip"])

                if session is None:
                    continue  # مقصدی برای این بسته بین کلاینت‌های فعال پیدا نشد

                packet_size = len(ip_packet)

                # بخش ۳.۱: محدودیت سرعت (Policing، نه Shaping) - این ترد
                # بین همه‌ی کلاینت‌ها مشترکه؛ اگه اینجا sleep می‌کردیم، کند
                # بودن دانلود یک کلاینت، دانلود بقیه رو هم قفل می‌کرد
                if not session.download_limiter.consume_or_drop(packet_size):
                    continue

                database.update_session_bytes(session.db_session_id, bytes_up=0, bytes_down=packet_size)
                new_status = database.increment_usage(session.user_id, bytes_up=0, bytes_down=packet_size)

                try:
                    protocol.send_ip_packet(session.sock, ip_packet)
                except OSError:
                    pass  # کلاینت به‌تازگی قطع شده؛ ترد خودِ آن کلاینت مسئول پاک‌سازی است

                if new_status == "exhausted":
                    self._notify_and_close(session, "quota_exceeded", "Data quota exceeded.")
            except Exception as exc:
                # این ترد پس‌زمینه بین همهٔ کلاینت‌ها مشترکه؛ یک خطای موقت
                # (مثلاً قفل دیتابیس) نباید کل مسیر بازگشتی رو از کار بندازه
                print(f"[!] Unexpected error in TUN reader loop: {exc}")

    # -------------------------------------------------
    # تنظیمات حیاتی سیستم‌عامل: IP Forwarding و NAT (بخش ۵.۲ فاز ۱)
    # -------------------------------------------------
    def _enable_ip_forwarding(self) -> None:
        """فعال‌سازی IP Forwarding در هستهٔ لینوکس - پیش‌نیاز NAT"""
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=True,
                       capture_output=True, text=True)
        print("[*] IP Forwarding enabled")

    def _configure_nat(self) -> None:
        """
        فعال‌سازی خودکار NAT/Masquerade روی اینترفیس متصل به اینترنت سرور.
        بدون این تنظیم، بسته‌های خارج‌شده از TUN هرگز به اینترنت نمی‌رسند.
        """
        _, internet_interface = routing.get_default_route()

        already_exists = subprocess.run(
            ["iptables", "-t", "nat", "-C", "POSTROUTING", "-o", internet_interface, "-j", "MASQUERADE"],
            capture_output=True,
        ).returncode == 0

        if not already_exists:
            subprocess.run(
                ["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", internet_interface, "-j", "MASQUERADE"],
                check=True, capture_output=True, text=True,
            )

        print(f"[*] NAT/Masquerade rule enabled on internet interface '{internet_interface}'")

    # -------------
    # نقطهٔ ورود اصلی
    # -------------
    def run(self) -> None:
        database.init_db()
        print(f"[*] Database ready at '{config.DB_PATH}'")

        # پنل وب (بخش‌های ۴ و ۵) روی یک ترد داخل همین پراسس اجرا می‌شه، نه
        # سرویس جدا، دقیقاً چون Kick (بخش ۴.۳) و تغییر زنده‌ی نرخ باید به
        # نمونهٔ همین self دسترسی مستقیم داشته باشن تا سوکت‌های زنده رو ببندن/آپدیت کنن
        web_app = webapp.create_app(vpn_server=self)
        threading.Thread(
            target=lambda: web_app.run(host=config.WEB_HOST, port=config.WEB_PORT,
                                        debug=False, use_reloader=False),
            daemon=True,
        ).start()
        print(f"[*] Web panel listening on http://{config.WEB_HOST}:{config.WEB_PORT} "
              f"(login: {config.DEFAULT_ADMIN_USERNAME} / change-this-password-after-first-login)")

        if TUN_MODE_SUPPORTED:
            server_tun_ip_cidr = f"{config.SERVER_TUN_IP}/{config.VPN_CIDR}"
            self.server_tun_fd = tun_manager.create_configured_tun(
                config.TUN_NAME, server_tun_ip_cidr, config.MTU
            )

            try:
                self._enable_ip_forwarding()
                self._configure_nat()
            except (subprocess.CalledProcessError, RuntimeError) as exc:
                print(f"[!] Warning: Automatic NAT/Forwarding configuration failed ({exc})")
                print("[!] Please run the manual commands listed in README.md")

            threading.Thread(target=self._tun_reader_loop, daemon=True).start()
        else:
            print(f"[!] TUN mode is disabled on this server ({_TUN_UNAVAILABLE_REASON})")
            print("[!] This server only responds to Proxy mode clients")

        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((config.BIND_IP, config.SERVER_PORT))
        server_socket.listen(config.LISTEN_BACKLOG)
        print(f"[*] VPN server listening on {config.BIND_IP}:{config.SERVER_PORT}")

        try:
            while True:
                client_sock, address = server_socket.accept()
                threading.Thread(
                    target=self._handle_client, args=(client_sock, address), daemon=True
                ).start()
        except KeyboardInterrupt:
            print("\n[*] Shutting down server...")
        finally:
            self.running = False
            server_socket.close()
            if TUN_MODE_SUPPORTED and self.server_tun_fd is not None:
                tun_manager.close_tun(self.server_tun_fd)


if __name__ == "__main__":
    if TUN_MODE_SUPPORTED and os.geteuid() != 0:
        sys.exit("[!] Root privileges are required for TUN mode. Please run with sudo.")

    VPNServer().run()
