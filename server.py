import os
import socket
import struct
import subprocess
import sys
import threading
import time

import config
import protocol
import proxy_server
import routing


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
    """نگهداری اطلاعات یک کلاینت متصل و فعال"""

    def __init__(self, sock: socket.socket, address, username: str, virtual_ip: str):
        self.sock = sock
        self.address = address
        self.username = username
        self.virtual_ip = virtual_ip
        self.connected_at = time.time()


class VirtualIPPool:
    """استخر آی‌پی‌های مجازی برای تخصیص پویا و یکتا به کلاینت‌ها"""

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
    هر ورودی یک جریان (Flow)  نشان می‌دهد: کدام کلاینت، به کدام مقصد
    با کدام پروتکل و کدام پورت مبدأ/مقصد در ارتباط بوده است. هدف، جلوگیری
    از تداخل بسته‌ها و امکان ردیابی/دیباگ ارتباطات فعال در لایهٔ انتقال است.
    """

    def __init__(self):
        self._entries = {}
        self._lock = threading.Lock()

    def record(self, virtual_ip: str, flow_info: dict) -> None:
        """ثبت یا به‌روزرسانی یک ورودی جدول بر اساس بستهٔ IP دریافت‌شده"""
        if flow_info is None:
            return
        key = (virtual_ip, flow_info["dst_ip"], flow_info["protocol"],
               flow_info["src_port"], flow_info["dst_port"])
        with self._lock:
            self._entries[key] = time.time()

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
            "src_port": src_port, "dst_port": dst_port}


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
        self.sessions_by_ip = {}          # virtual_ip -> ClientSession (برای مسیریابی برگشتی)
        self.sessions_lock = threading.Lock()
        self.server_tun_fd = None
        self.running = True

    # ----------------------------
    # مانیتورینگ کلاینت‌ها (بخش ۴.۱)
    # ----------------------------
    def _register_client(self, session: ClientSession) -> None:
        with self.sessions_lock:
            self.sessions_by_ip[session.virtual_ip] = session
            client_count = len(self.sessions_by_ip)
        print(f"[+] Client '{session.username}' connected - Assigned IP: {session.virtual_ip} "
              f"| Online clients: {client_count}")

    def _unregister_client(self, session: ClientSession) -> None:
        with self.sessions_lock:
            self.sessions_by_ip.pop(session.virtual_ip, None)
            client_count = len(self.sessions_by_ip)
        self.ip_pool.release(session.virtual_ip)
        self.connection_table.clear_client(session.virtual_ip)
        print(f"[-] Client '{session.username}' ({session.virtual_ip}) disconnected "
              f"| Online clients: {client_count}")

    # --------------------
    # احراز هویت (بخش ۲.۲)
    # --------------------
    def _authenticate(self, client_sock: socket.socket) -> tuple:
        """
        دریافت اطلاعات کاربری و حالت درخواستی (tun/proxy) از کلاینت و
        اعتبارسنجی اونا
        در صورت موفقیت (نام کاربری، حالت) را برمی‌گرداند، در غیر این
        صورت PermissionError raise می‌کند.
        """
        client_sock.settimeout(config.AUTH_TIMEOUT)
        try:
            request = protocol.recv_json(client_sock)
        except (protocol.ProtocolError, OSError, socket.timeout) as exc:
            raise PermissionError(f"Failed to receive authentication request: {exc}") from exc

        username = request.get("username")
        password = request.get("password")
        mode = request.get("mode", "tun")

        if config.VALID_USERS.get(username) != password:
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "invalid_credentials"})
            raise PermissionError(f"Authentication failed for user '{username}'")

        if mode not in ("tun", "proxy"):
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "invalid_mode"})
            raise PermissionError(f"Invalid mode requested: '{mode}'")

        if mode == "tun" and not TUN_MODE_SUPPORTED:
            protocol.send_json(client_sock, {"type": "auth_fail", "reason": "tun_mode_unavailable_on_server"})
            raise PermissionError(
                f"Client requested TUN mode, but it is not supported on this server ({_TUN_UNAVAILABLE_REASON})"
            )

        return username, mode

    # -------------------------------------------------------------------
    # رشتهٔ اختصاصی هر کلاینت: احراز هویت + انتقال بسته کلاینت -> TUN سرور
    # -------------------------------------------------------------------
    def _handle_client(self, client_sock: socket.socket, address) -> None:
        session = None
        try:
            username, mode = self._authenticate(client_sock)

            if mode == "proxy":
                # Proxy mode نیازی به IP مجازی یا رابط TUN ندارد؛ فقط یک
                # اتصال TCP معمولی است که سرور روی آن SOCKS5 صحبت می‌کند.
                protocol.send_json(client_sock, {"type": "auth_ok"})
                client_sock.settimeout(None)
                print(f"[+] Client '{username}' connected in Proxy mode ({address})")
                proxy_server.handle_proxy_session(client_sock)
                print(f"[-] Proxy mode connection closed for '{username}' ({address})")
                return

            # از اینجا به بعد فقط مسیر TUN mode است
            virtual_ip = self.ip_pool.acquire()
            if virtual_ip is None:
                protocol.send_json(client_sock, {"type": "auth_fail", "reason": "server_full"})
                print(f"[!] Server IP pool is full - Connection rejected for {address}")
                return

            session = ClientSession(client_sock, address, username, virtual_ip)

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
        finally:
            if session is not None:
                self._unregister_client(session)
            client_sock.close()

    def _forward_client_to_tun(self, session: ClientSession) -> None:
        """خواندن پیوستهٔ بسته از کلاینت، رمزگشایی (در protocol.py)، ثبت در جدول و تزریق به TUN"""
        while self.running:
            ip_packet = protocol.recv_ip_packet(session.sock)

            flow_info = _parse_ip_header(ip_packet)
            self.connection_table.record(session.virtual_ip, flow_info)

            tun_manager.write_packet(self.server_tun_fd, ip_packet)

    # -------------------------------------------------------------------
    # رشتهٔ خواندن از TUN سرور و هدایت بسته به کلاینت مناسب (مسیر برگشتی)
    # -------------------------------------------------------------------
    def _tun_reader_loop(self) -> None:
        """
        بسته‌هایی که از اینترنت به سرور برمی‌گردند (پس از NAT توسط کرنل)،
        روی همین اینترفیس TUN سرور ظاهر می‌شوند. چون هر کلاینت یک آی‌پی
        مجازی یکتا دارد، آدرس مقصد بسته دقیقاً مشخص می‌کند این بسته باید
        به کدام کلاینت برگردد (بخش ۴.۲: مدیریت صحیح ارتباطات).
        """
        while self.running:
            ip_packet = tun_manager.read_packet(self.server_tun_fd, config.MTU)

            flow_info = _parse_ip_header(ip_packet)
            if flow_info is None:
                continue

            with self.sessions_lock:
                session = self.sessions_by_ip.get(flow_info["dst_ip"])

            if session is None:
                continue  # مقصدی برای این بسته بین کلاینت‌های فعال پیدا نشد

            try:
                protocol.send_ip_packet(session.sock, ip_packet)
            except OSError:
                pass  # کلاینت به‌تازگی قطع شده؛ ترد خودِ آن کلاینت مسئول پاک‌سازی است

    # -------------------------------------------------------
    # تنظیمات حیاتی سیستم‌عامل: IP Forwarding و NAT (بخش ۵.۲)
    # -------------------------------------------------------
    def _enable_ip_forwarding(self) -> None:
        """فعال‌سازی IP Forwarding در هستهٔ لینوکس - پیش‌نیاز NAT"""
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=True,
                       capture_output=True, text=True)
        print("[*] IP Forwarding enabled")

    def _configure_nat(self) -> None:
        """
        فعال‌سازی خودکار NAT/Masquerade روی اینترفیس متصل به اینترنت سرور.
        بدون این تنظیم، بسته‌های خارج‌شده از TUN هرگز به اینترنت نمی‌رسند
        و تست بخش ۵.۲ داکیومنت (عبور از فیلترینگ) قطعاً fail می‌شود.
        """
        _, internet_interface = routing.get_default_route()

        # اول بررسی می‌کنیم قانون از قبل وجود ندارد (برای جلوگیری از تکراری‌شدن
        # آن در صورت ری‌استارت مکرر سرور)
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