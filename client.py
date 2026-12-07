import argparse
import getpass
import os
import select
import sys
import time

import cli_ui
import client_core
import config
import protocol
import proxy_client
import routing

try:
    import tun_manager
    TUN_MODE_SUPPORTED = True
    _TUN_UNAVAILABLE_REASON = None
except (RuntimeError, ImportError) as _tun_import_error:
    tun_manager = None
    TUN_MODE_SUPPORTED = False
    _TUN_UNAVAILABLE_REASON = str(_tun_import_error)


_SUSPEND_GAP = 5.0     # a loop iteration this late means the machine was asleep
_RESUME_GRACE = 8.0    # ... so the server gets this long to answer a fresh PING


class ConnectionLost(Exception):
    """The tunnel died in a way worth reconnecting after (timeout, server restart, network)."""


class TunModeClient:
    def __init__(self, username: str, password: str, server: str = None, port: int = None,
                 balancer: str = None, reconnect: bool = True):
        self.username = username
        self.password = password
        self.server = server
        self.port = port
        self.balancer = balancer
        self.reconnect = reconnect

        self.sock = None
        self.channel = None
        self.tun_fd = None
        self.assigned_ip = None
        self.endpoint = None
        self.server_ip = None

        self._original_gateway = None
        self._original_interface = None
        self._routing_applied = False
        self._packets = [0, 0]

    def connect_and_authenticate(self) -> None:
        """اتصال TCP به سرور، Handshake رمزنگاری v2 و مرحلهٔ احراز هویت"""
        self.endpoint = client_core.resolve_endpoint(self.server, self.port, self.balancer)
        self.sock, self.channel, response = client_core.open_tunnel(
            self.endpoint, self.username, self.password, "tun")
        self.assigned_ip = response["assigned_ip"]
        self.server_ip = self.sock.getpeername()[0]
        suite = f"AEAD {self.channel.fingerprint}" if self.channel.secure else "LEGACY CAESAR"
        cli_ui.ok(f"Authenticated with {self.endpoint} · {suite} · Assigned IP: {self.assigned_ip}")

    def setup_tunnel_interface(self) -> None:
        """ساخت و پیکربندی رابط TUN با آی‌پیِ دریافتی از سرور"""
        ip_with_cidr = f"{self.assigned_ip}/{config.VPN_CIDR}"
        self.tun_fd = tun_manager.create_configured_tun(config.TUN_NAME, ip_with_cidr, config.MTU)

    def setup_routing(self) -> None:
        """هدایت ترافیک پیش‌فرض سیستم به سمت تونل (به‌جز ترافیک خودِ سرور)"""
        self._original_gateway, self._original_interface = routing.apply_tunnel_routes(
            self.server_ip, config.TUN_NAME
        )
        self._routing_applied = True

    def _handle_control_message(self, message: dict) -> str:
        """
        پیام‌های کنترلی که سرور ممکنه وسط یک تونل فعال بفرسته. خروجی: "stop"
        (قطع دائمی: Kick / اتمام سهمیه) یا "reconnect" (سرور ری‌استارت شد / timeout).
        """
        msg_type = message.get("type")
        reason = message.get("reason", "No reason given")
        if msg_type == "kick":
            cli_ui.error(f"Disconnected by the administrator: {reason}")
            return "stop"
        if msg_type == "quota_exceeded":
            cli_ui.error(reason)
            cli_ui.error("Request more quota from the user portal, then reconnect.")
            return "stop"
        if msg_type in ("server_shutdown", "timeout"):
            cli_ui.warn(f"Server closed the tunnel: {reason}")
            return "reconnect"
        cli_ui.warn(f"Unexpected control message from server: {message}")
        return "reconnect"

    def run_forwarding_loop(self) -> str:
        """حلقهٔ اصلی: انتقال دوطرفهٔ بسته‌ها بین TUN و تونل، به‌همراه Keep-alive"""
        cli_ui.info("Tunnel established - Waiting for traffic... (Ctrl+C to exit)")
        last_status = 0.0
        last_tick = time.monotonic()
        grace_until = 0.0
        while True:
            readable, _, _ = select.select([self.tun_fd, self.sock], [], [], 1.0)
            tick = time.monotonic()
            resumed = tick - last_tick > _SUSPEND_GAP
            last_tick = tick
            if resumed:
                grace_until = tick + _RESUME_GRACE
                self.channel.send_ping()

            for ready_fd in readable:
                if ready_fd == self.tun_fd:
                    ip_packet = tun_manager.read_packet(self.tun_fd, config.MTU)
                    protocol.send_ip_packet(self.sock, ip_packet)
                    self._packets[0] += 1
                else:
                    frame = self.channel.recv_record()
                    if frame is None:
                        continue
                    frame_type, payload = frame
                    if frame_type == protocol.FRAME_DATA:
                        tun_manager.write_packet(self.tun_fd, payload)
                        self._packets[1] += 1
                    elif frame_type == protocol.FRAME_CONTROL:
                        outcome = self._handle_control_message(protocol._decode_json(payload))
                        if outcome == "stop":
                            return "stop"
                        raise ConnectionLost("server requested reconnect")

            if self.channel.heartbeat_due(config.HEARTBEAT_INTERVAL):
                self.channel.send_ping()
            if tick >= grace_until and self.channel.silence_seconds() > config.HEARTBEAT_TIMEOUT:
                raise ConnectionLost("server stopped answering heartbeats")

            now = time.monotonic()
            if now - last_status >= 1.0:
                last_status = now
                stats = self.channel.stats
                rtt = f"{stats.rtt_ms:.1f} ms" if stats.rtt_ms is not None else "–"
                cli_ui.status(f"{self.assigned_ip}  ↑ {self._packets[0]} pkts  ↓ {self._packets[1]} pkts  "
                              f"↑ {cli_ui.human_bytes(stats.bytes_sent)}  ↓ {cli_ui.human_bytes(stats.bytes_received)}  "
                              f"rtt {rtt}")

    def cleanup(self) -> None:
        """بازگرداندن سیستم به حالت قبل از اجرای کلاینت"""
        if self._routing_applied:
            routing.revert_tunnel_routes(self.server_ip, self._original_gateway, self._original_interface)
            self._routing_applied = False
        if self.tun_fd is not None:
            tun_manager.close_tun(self.tun_fd)
            self.tun_fd = None
        if self.sock is not None:
            try:
                protocol.send_json(self.sock, {"type": "bye"})
            except OSError:
                pass
            self.sock.close()
            self.sock = None

    def start(self) -> None:
        delays = client_core.backoff_delays()
        while True:
            outcome = "reconnect"
            try:
                self.connect_and_authenticate()
                self.setup_tunnel_interface()
                self.setup_routing()
                outcome = self.run_forwarding_loop()
                delays = client_core.backoff_delays()
            except PermissionError as exc:
                cli_ui.error(client_core.explain_auth_error(str(exc)))
                outcome = "stop"
            except protocol.HandshakeError as exc:
                cli_ui.error(f"Secure handshake failed: {exc}")
                outcome = "stop"
            except (ConnectionLost, protocol.ProtocolError, OSError) as exc:
                cli_ui.warn(f"Connection lost: {exc}")
            except KeyboardInterrupt:
                print()
                outcome = "stop"
            finally:
                cli_ui.info("Disconnecting and cleaning up settings...")
                self.cleanup()

            if outcome == "stop" or not self.reconnect:
                break
            delay = next(delays)
            cli_ui.info(f"Reconnecting in {delay:.0f}s ... (Ctrl+C to quit)")
            try:
                time.sleep(delay)
            except KeyboardInterrupt:
                break
        cli_ui.info("Client completely stopped.")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Aurora VPN client - full-tunnel (TUN) or multiplexed SOCKS5 proxy mode",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--mode", choices=["tun", "proxy"], default="tun",
                        help="tun: route all OS traffic (Linux, root). proxy: local SOCKS5 (any OS, no root)")
    parser.add_argument("--server", default=config.SERVER_IP, help="VPN server address")
    parser.add_argument("--port", type=int, default=config.SERVER_PORT, help="VPN server port")
    parser.add_argument("--lb", metavar="HOST[:PORT]", help="ask this load balancer which server to use")
    parser.add_argument("--username", default=config.CLIENT_USERNAME, help="Username")
    parser.add_argument("--password", default=None, help="Password (prompted when omitted and no default is set)")
    parser.add_argument("--psk", default=None, help="tunnel pre-shared key (default: VPN_TUNNEL_PSK / config)")
    parser.add_argument("--cipher", choices=["aead", "caesar"], default=config.CIPHER_SUITE,
                        help="aead = v2 authenticated encryption; caesar = legacy v1 (server must allow it)")
    parser.add_argument("--no-mux", action="store_true", help="proxy mode: one tunnel per connection (v1 behaviour)")
    parser.add_argument("--no-reconnect", action="store_true", help="exit instead of reconnecting automatically")
    parser.add_argument("--socks-port", type=int, default=config.PROXY_LISTEN_PORT, help="local SOCKS5 port")
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    if args.psk:
        config.TUNNEL_PSK = args.psk
    config.CIPHER_SUITE = args.cipher
    config.PROXY_LISTEN_PORT = args.socks_port
    password = args.password
    if password is None:
        password = config.CLIENT_PASSWORD if args.username == config.CLIENT_USERNAME else getpass.getpass("Password: ")

    cli_ui.banner("Client", [
        ("Mode", {"tun": "Full tunnel (TUN)", "proxy": "SOCKS5 proxy" + ("" if args.no_mux else " · multiplexed")}[args.mode]),
        ("Server", f"load balancer {args.lb}" if args.lb else f"{args.server}:{args.port}"),
        ("User", args.username),
        ("Cipher", args.cipher),
        ("Reconnect", "off" if args.no_reconnect else "automatic"),
    ])

    if args.mode == "tun":
        if not TUN_MODE_SUPPORTED:
            sys.exit(f"[!] TUN mode is not available on this system ({_TUN_UNAVAILABLE_REASON})\n"
                     "    Use Proxy mode instead: python3 client.py --mode proxy")
        if os.geteuid() != 0:
            sys.exit("[!] TUN mode requires root access to create a TUN interface. Please run with sudo.\n"
                     "    (Proxy mode does not require root: python3 client.py --mode proxy)")
        TunModeClient(args.username, password, args.server, args.port, args.lb,
                      reconnect=not args.no_reconnect).start()
    elif args.no_mux:
        endpoint = client_core.resolve_endpoint(args.server, args.port, args.lb)
        proxy_client.ProxyModeClient(args.username, password, endpoint).start()
    else:
        proxy_client.MuxProxyClient(args.username, password, args.server, args.port, args.lb,
                                    reconnect=not args.no_reconnect, listen_port=args.socks_port).start()


if __name__ == "__main__":
    main()
