import socket
import threading

import config
import protocol


def _authenticate_proxy_connection(tunnel_sock: socket.socket, username: str, password: str) -> None:
    """اتصال به سرور با mode='proxy' و انجام احراز هویت (بدون تخصیص IP مجازی)"""
    protocol.send_json(tunnel_sock, {
        "type": "auth", "username": username, "password": password, "mode": "proxy",
    })
    response = protocol.recv_json(tunnel_sock)
    if response.get("type") != "auth_ok":
        raise PermissionError(f"Authentication failed: {response.get('reason', 'Unknown')}")


def _half_close(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _relay_local_to_tunnel(local_sock: socket.socket, tunnel_sock: socket.socket) -> None:
    """خواندن بایت خام از برنامهٔ محلی، رمزگذاری، و ارسال به سرور"""
    try:
        while True:
            chunk = local_sock.recv(4096)
            if not chunk:
                break
            protocol.send_frame(tunnel_sock, chunk)
    except (protocol.ProtocolError, OSError):
        pass
    finally:
        _half_close(tunnel_sock)


def _relay_tunnel_to_local(tunnel_sock: socket.socket, local_sock: socket.socket) -> None:
    """دریافت فریم رمزگذاری‌شده از سرور، رمزگشایی، و تحویل خام به برنامهٔ محلی"""
    try:
        while True:
            chunk = protocol.recv_frame(tunnel_sock)
            local_sock.sendall(chunk)
    except protocol.ControlMessage as exc:
        # سرور وسط این اتصال یک پیام کنترلی فرستاده (مثلاً اتمام سهمیه)؛
        # همین یک اتصال SOCKS5 باید ببنده، دقیقاً مثل هر قط  دیگه‌ای
        reason = exc.message.get("reason", "")
        print(f"[Proxy][!] Server sent a control message ({exc.message.get('type')}): {reason}")
    except (protocol.ProtocolError, OSError):
        pass
    finally:
        _half_close(local_sock)


def _handle_local_connection(local_sock: socket.socket, username: str, password: str) -> None:
    """
    برای هر اتصال جدید به پورت محلی پروکسی: یک اتصال تی‌سی‌پی کاملاً جدید
    و جداگانه به سرور باز می‌کند، احراز هویت می‌کند و رلهٔ دوطرفهٔ بایت خام
    رو بین اتصال محلی و تونل برقرار می‌کنه
    """
    tunnel_sock = None
    try:
        tunnel_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tunnel_sock.settimeout(config.AUTH_TIMEOUT)
        tunnel_sock.connect((config.SERVER_IP, config.SERVER_PORT))

        _authenticate_proxy_connection(tunnel_sock, username, password)
        tunnel_sock.settimeout(None)

        to_local_thread = threading.Thread(
            target=_relay_tunnel_to_local, args=(tunnel_sock, local_sock), daemon=True
        )
        to_local_thread.start()
        _relay_local_to_tunnel(local_sock, tunnel_sock)
        to_local_thread.join(timeout=2)

    except (PermissionError, protocol.ProtocolError, OSError) as exc:
        print(f"[Proxy][!] Connection failed: {exc}")
    finally:
        local_sock.close()
        if tunnel_sock is not None:
            tunnel_sock.close()


class ProxyModeClient:
    """راه‌اندازی یک SOCKS5 proxy محلی که هر اتصال ورودی را جداگانه به سرور تونل می‌کند"""

    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password
        self._listener = None

    def start(self) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((config.PROXY_LISTEN_HOST, config.PROXY_LISTEN_PORT))
        self._listener.listen(config.LISTEN_BACKLOG)

        print(f"[*] Proxy mode: SOCKS5 server listening on {config.PROXY_LISTEN_HOST}:{config.PROXY_LISTEN_PORT}")
        print("[*] Configure your applications to use this address as a SOCKS5 proxy, for example:")
        print(f"    curl --socks5 {config.PROXY_LISTEN_HOST}:{config.PROXY_LISTEN_PORT} https://example.com")

        try:
            while True:
                local_sock, _address = self._listener.accept()
                threading.Thread(
                    target=_handle_local_connection,
                    args=(local_sock, self.username, self.password),
                    daemon=True,
                ).start()
        except KeyboardInterrupt:
            print("\n[*] Shutting down Proxy mode...")
        finally:
            self._listener.close()
