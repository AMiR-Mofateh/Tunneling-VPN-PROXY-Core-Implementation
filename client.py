import argparse
import os
import select
import socket
import sys

import config
import protocol
import proxy_client
import routing

# مشابه server.py: ایمپورت tun_manager عمداً conditional است، چون
# Proxy mode به آن نیازی نداره و باید حتی روی ویندوز هم قابل اجرا باشد
try:
    import tun_manager
    TUN_MODE_SUPPORTED = True
except RuntimeError as _tun_import_error:
    tun_manager = None
    TUN_MODE_SUPPORTED = False
    _TUN_UNAVAILABLE_REASON = str(_tun_import_error)


class TunModeClient:
    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password

        self.sock = None
        self.tun_fd = None
        self.assigned_ip = None

        self._original_gateway = None
        self._original_interface = None

    # -------------------------------------------------------------------
    def connect_and_authenticate(self) -> None:
        """اتصال TCP به سرور و انجام مرحلهٔ احراز هویت"""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(config.AUTH_TIMEOUT)
        self.sock.connect((config.SERVER_IP, config.SERVER_PORT))

        protocol.send_json(self.sock, {
            "type": "auth", "username": self.username, "password": self.password, "mode": "tun",
        })
        response = protocol.recv_json(self.sock)

        if response.get("type") != "auth_ok":
            reason = response.get("reason", "Unknown")
            raise PermissionError(f"Authentication failed: {reason}")

        self.assigned_ip = response["assigned_ip"]
        self.sock.settimeout(None)  # از اینجا به بعد یک اتصال بلندمدت تونل است
        print(f"[*] Authentication successful - Assigned IP: {self.assigned_ip}")

    # -------------------------------------------------------------------
    def setup_tunnel_interface(self) -> None:
        """ساخت و پیکربندی رابط TUN با آی‌پیِ دریافتی از سرور"""
        ip_with_cidr = f"{self.assigned_ip}/{config.VPN_CIDR}"
        self.tun_fd = tun_manager.create_configured_tun(config.TUN_NAME, ip_with_cidr, config.MTU)

    def setup_routing(self) -> None:
        """هدایت ترافیک پیش‌فرض سیستم به سمت تونل (به‌جز ترافیک خودِ سرور)"""
        self._original_gateway, self._original_interface = routing.apply_tunnel_routes(
            config.SERVER_IP, config.TUN_NAME
        )

    # -------------------------------------------------------------------
    def _handle_control_message(self, message: dict) -> None:
        """
        پیام‌های کنترلی که سرور ممکنه وسط یک تونل فعال بفرسته (فاز ۲):
        Kick دستی توسط ادمین (۴.۳) یا اتمام سهمیه (۳.۲)
        """
        msg_type = message.get("type")
        reason = message.get("reason", "No reason given")
        if msg_type == "kick":
            print(f"[!] Disconnected by the administrator: {reason}")
        elif msg_type == "quota_exceeded":
            print(f"[!] {reason}")
            print("[!] Request more quota from the user portal, then reconnect.")
        else:
            print(f"[!] Unexpected control message from server: {message}")

    # -------------------------------------------------------------------
    def run_forwarding_loop(self) -> None:
        """حلقهٔ اصلی: انتقال دوطرفهٔ بسته‌ها بین رابط TUN و سوکت TCP"""
        print("[*] Tunnel established - Waiting for traffic... (Ctrl+C to exit)")
        while True:
            readable, _, _ = select.select([self.tun_fd, self.sock], [], [])

            for ready_fd in readable:
                if ready_fd == self.tun_fd:
                    # ترافیک از سیستم‌عامل کاربر آمده؛ باید رمزگذاری و به سرور ارسال بشع
                    ip_packet = tun_manager.read_packet(self.tun_fd, config.MTU)
                    protocol.send_ip_packet(self.sock, ip_packet)
                else:
                    # پاسخ از سرور آمده؛ باید رمزگشایی و به سیستم‌عامل تحویل داده شه
                    try:
                        ip_packet = protocol.recv_ip_packet(self.sock)
                    except protocol.ControlMessage as exc:
                        self._handle_control_message(exc.message)
                        return
                    tun_manager.write_packet(self.tun_fd, ip_packet)

    # -------------------------------------------------------------------
    def cleanup(self) -> None:
        """بازگرداندن سیستم به حالت قبل از اجرای کلاینت"""
        print("\n[*] Disconnecting and cleaning up settings...")
        if self._original_gateway is not None:
            routing.revert_tunnel_routes(config.SERVER_IP, self._original_gateway, self._original_interface)
        if self.tun_fd is not None:
            tun_manager.close_tun(self.tun_fd)
        if self.sock is not None:
            self.sock.close()
        print("[*] Client completely stopped.")

    # -------------------------------------------------------------------
    def start(self) -> None:
        try:
            self.connect_and_authenticate()
            self.setup_tunnel_interface()
            self.setup_routing()
            self.run_forwarding_loop()
        except PermissionError as exc:
            print(f"[!] Error: {exc}")
        except protocol.ProtocolError as exc:
            print(f"[!] Protocol error: {exc}")
        except OSError as exc:
            print(f"[!] Server connection lost: {exc}")
        except KeyboardInterrupt:
            pass
        finally:
            self.cleanup()


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="VPN Client - Support for TUN mode and Proxy mode")
    parser.add_argument("--mode", choices=["tun", "proxy"], default="tun",
                        help="Execution mode: tun (default, requires root) or proxy (no root required)")
    parser.add_argument("--username", default=config.CLIENT_USERNAME, help="Username")
    parser.add_argument("--password", default=config.CLIENT_PASSWORD, help="Password")
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()

    if args.mode == "tun":
        if not TUN_MODE_SUPPORTED:
            sys.exit(f"[!] TUN mode is not available on this system ({_TUN_UNAVAILABLE_REASON})\n"
                     "    Use Proxy mode instead: python3 client.py --mode proxy")
        if os.geteuid() != 0:
            sys.exit("[!] TUN mode requires root access to create a TUN interface. Please run with sudo.\n"
                     "    (Proxy mode does not require root: python3 client.py --mode proxy)")
        TunModeClient(args.username, args.password).start()
    else:
        proxy_client.ProxyModeClient(args.username, args.password).start()
