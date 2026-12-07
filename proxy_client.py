"""
Client side of proxy mode: a local SOCKS5 server on PROXY_LISTEN_HOST:PORT.

* MuxProxyClient (v2, default) keeps ONE authenticated, encrypted tunnel and
  carries every local connection as a multiplexed stream (see mux.py). It
  sends keep-alive pings, detects a dead server and reconnects by itself.
* ProxyModeClient (v1, legacy, --no-mux) opens a new tunnel per connection
  and relays the raw SOCKS5 bytes to the server.
"""
import socket
import threading
import time

import cli_ui
import client_core
import config
import mux
import protocol
import socks5

# A supervisor tick that arrives this late means the process was suspended
# (sleep/hibernate); the peer then gets a grace period instead of being
# declared dead on the spot.
_SUSPEND_GAP = 5.0
_RESUME_GRACE = 8.0


# --- v1 legacy helpers (one tunnel per local connection) ------------------------------------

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
            chunk = local_sock.recv(16384)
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
        reason = exc.message.get("reason", "")
        print(f"[Proxy][!] Server sent a control message ({exc.message.get('type')}): {reason}")
    except (protocol.ProtocolError, OSError):
        pass
    finally:
        _half_close(local_sock)


def _handle_local_connection(local_sock: socket.socket, username: str, password: str,
                             endpoint: "client_core.Endpoint" = None) -> None:
    """
    برای هر اتصال جدید به پورت محلی پروکسی: یک اتصال TCP کاملاً جدید به سرور
    باز می‌کنه، Handshake + احراز هویت می‌کنه و رلهٔ دوطرفهٔ بایت خام رو برقرار می‌کنه.
    """
    tunnel_sock = None
    try:
        endpoint = endpoint or client_core.resolve_endpoint()
        tunnel_sock, _channel, _response = client_core.open_tunnel(endpoint, username, password, "proxy", mux=False)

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


def _open_listener(host: str, port: int) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(config.LISTEN_BACKLOG)
    return listener


class ProxyModeClient:
    """v1 (legacy): یک SOCKS5 proxy محلی که هر اتصال ورودی را جداگانه به سرور تونل می‌کند"""

    def __init__(self, username: str, password: str, endpoint: "client_core.Endpoint" = None):
        self.username = username
        self.password = password
        self.endpoint = endpoint
        self._listener = None

    def start(self) -> None:
        self._listener = _open_listener(config.PROXY_LISTEN_HOST, config.PROXY_LISTEN_PORT)
        cli_ui.info(f"Proxy mode (legacy, one tunnel per connection): SOCKS5 server listening on "
                    f"{config.PROXY_LISTEN_HOST}:{config.PROXY_LISTEN_PORT}")
        cli_ui.info(f"Example: curl --socks5-hostname {config.PROXY_LISTEN_HOST}:{config.PROXY_LISTEN_PORT} https://example.com")

        try:
            while True:
                local_sock, _address = self._listener.accept()
                threading.Thread(
                    target=_handle_local_connection,
                    args=(local_sock, self.username, self.password, self.endpoint),
                    daemon=True,
                ).start()
        except KeyboardInterrupt:
            print()
            cli_ui.info("Shutting down Proxy mode...")
        finally:
            self._listener.close()


# --- v2: multiplexed proxy -----------------------------------------------------------------------------

class MuxProxyClient:
    def __init__(self, username: str, password: str, server: str = None, port: int = None,
                 balancer: str = None, reconnect: bool = True, listen_host: str = None, listen_port: int = None):
        self.username = username
        self.password = password
        self.server = server
        self.port = port
        self.balancer = balancer
        self.reconnect = reconnect
        self.listen_host = listen_host or config.PROXY_LISTEN_HOST
        self.listen_port = listen_port or config.PROXY_LISTEN_PORT

        self._mux = None
        self._sock = None
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._stopping = threading.Event()
        self._fatal = None
        self.connections = 0
        self._last_totals = (0, 0, time.monotonic())

    # -- tunnel management -------------------------------------------------------------

    def _connect(self) -> None:
        endpoint = client_core.resolve_endpoint(self.server, self.port, self.balancer)
        sock, channel, response = client_core.open_tunnel(endpoint, self.username, self.password, "proxy", mux=True)
        if not response.get("mux"):
            sock.close()
            raise PermissionError("Authentication failed: the server does not support multiplexing (use --no-mux)")
        multiplexer = mux.Multiplexer(channel, role="client", on_control=self._on_control)
        with self._lock:
            self._sock, self._mux = sock, multiplexer
        threading.Thread(target=multiplexer.run, name="mux-reader", daemon=True).start()
        self._ready.set()
        suite = "AEAD " + channel.fingerprint if channel.secure else "LEGACY CAESAR"
        cli_ui.ok(f"Tunnel up to {endpoint} · {suite} · handshake {channel.stats.handshake_ms or 0:.0f} ms")

    def _on_control(self, message: dict) -> None:
        kind = message.get("type")
        reason = message.get("reason", "")
        if kind in ("kick", "quota_exceeded"):
            self._fatal = f"{kind}: {reason}"
            self._stopping.set()
            cli_ui.error("Disconnected by the administrator: " + reason if kind == "kick"
                         else reason + " Request more quota from the user portal, then reconnect.")
        elif kind == "server_shutdown":
            cli_ui.warn("Server is shutting down - will reconnect when it is back")
        elif kind == "timeout":
            cli_ui.warn("Server dropped the session after missed heartbeats")
        else:
            cli_ui.warn(f"Control message from server: {message}")

    def _supervise(self) -> None:
        """Heartbeats, dead-peer detection, live status line and automatic reconnection."""
        delays = None
        last_tick = time.monotonic()
        grace_until = 0.0
        while not self._stopping.is_set():
            time.sleep(1)
            now = time.monotonic()
            resumed = now - last_tick > _SUSPEND_GAP
            last_tick = now
            if resumed:
                grace_until = now + _RESUME_GRACE  # the laptop slept: give the peer a chance to answer
            with self._lock:
                multiplexer = self._mux
            if multiplexer is not None and not multiplexer.closed:
                delays = None
                channel = multiplexer.channel
                try:
                    if resumed or channel.heartbeat_due(config.HEARTBEAT_INTERVAL):
                        channel.send_ping()
                except OSError:
                    pass
                if now >= grace_until and channel.silence_seconds() > config.HEARTBEAT_TIMEOUT:
                    cli_ui.warn("Server stopped answering heartbeats - tearing the tunnel down")
                    self._drop_tunnel("heartbeat timeout")
                    continue
                self._show_status(multiplexer)
                continue

            if multiplexer is not None and multiplexer.closed:
                cli_ui.warn(f"Tunnel closed ({multiplexer.close_reason})")
                self._drop_tunnel(multiplexer.close_reason)
            if self._stopping.is_set() or not self.reconnect:
                self._stopping.set()
                return
            delays = delays or client_core.backoff_delays()
            delay = next(delays)
            cli_ui.info(f"Reconnecting in {delay:.0f}s ...")
            if self._stopping.wait(delay):
                return
            try:
                self._connect()
            except PermissionError as exc:
                cli_ui.error(client_core.explain_auth_error(str(exc)))
                self._fatal = str(exc)
                self._stopping.set()
            except (OSError, protocol.ProtocolError) as exc:
                cli_ui.warn(f"Reconnect failed: {exc}")

    def _drop_tunnel(self, reason: str) -> None:
        with self._lock:
            multiplexer, sock = self._mux, self._sock
            self._mux = self._sock = None
            self._ready.clear()
        if multiplexer is not None:
            multiplexer.close(reason)
        if sock is not None:
            try:  # shutdown() wakes the reader thread on Linux, close() does on Windows
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def _show_status(self, multiplexer: "mux.Multiplexer") -> None:
        stats = multiplexer.channel.stats
        now = time.monotonic()
        sent, received, then = self._last_totals
        elapsed = max(now - then, 1e-3)
        up = (stats.bytes_sent - sent) / elapsed
        down = (stats.bytes_received - received) / elapsed
        self._last_totals = (stats.bytes_sent, stats.bytes_received, now)
        rtt = f"{stats.rtt_ms:.1f} ms" if stats.rtt_ms is not None else "–"
        cli_ui.status(f"↑ {cli_ui.human_rate(up):>10}   ↓ {cli_ui.human_rate(down):>10}   "
                      f"streams {multiplexer.active_streams:<3}  total {self.connections:<5}  rtt {rtt}")

    # -- local SOCKS5 side ------------------------------------------------------------------------

    def _serve_local(self, local_sock: socket.socket) -> None:
        reader = socks5.SocketReader(local_sock)
        try:
            methods = socks5.read_greeting(reader)
            if socks5.METHOD_NO_AUTH not in methods:
                local_sock.sendall(bytes([socks5.VERSION, socks5.METHOD_NO_ACCEPTABLE]))
                return
            local_sock.sendall(bytes([socks5.VERSION, socks5.METHOD_NO_AUTH]))
            try:
                host, port, _is_domain = socks5.read_connect_request(reader)
            except socks5.SocksError as exc:
                local_sock.sendall(socks5.build_reply(exc.reply_code))
                return

            with self._lock:
                multiplexer = self._mux
            if multiplexer is None and self._ready.wait(5):
                with self._lock:
                    multiplexer = self._mux
            if multiplexer is None or multiplexer.closed:
                local_sock.sendall(socks5.build_reply(socks5.REP_NETWORK_UNREACHABLE))
                return

            try:
                stream = multiplexer.open_stream(host, port)
            except mux.StreamClosed:
                local_sock.sendall(socks5.build_reply(socks5.REP_GENERAL_FAILURE))
                return
            if stream.status != socks5.REP_SUCCESS:
                local_sock.sendall(socks5.build_reply(stream.status))
                if stream.status == socks5.REP_NOT_ALLOWED:
                    cli_ui.warn(f"{host}:{port} is blocked by the server's firewall")
                multiplexer.forget(stream.id)
                return

            local_sock.sendall(socks5.build_reply(socks5.REP_SUCCESS))
            self.connections += 1
            try:
                mux.splice(local_sock, stream, multiplexer.chunk_size)
            finally:
                multiplexer.forget(stream.id)
        except (socks5.SocksError, OSError):
            pass
        finally:
            local_sock.close()

    def start(self) -> None:
        listener = _open_listener(self.listen_host, self.listen_port)
        try:
            self._connect()
        except PermissionError as exc:
            listener.close()
            cli_ui.error(client_core.explain_auth_error(str(exc)))
            return
        except (OSError, protocol.ProtocolError) as exc:
            if not self.reconnect:
                listener.close()
                cli_ui.error(f"Could not reach the server: {exc}")
                return
            cli_ui.warn(f"Server not reachable yet ({exc}) - will keep retrying")

        cli_ui.info(f"SOCKS5 proxy listening on {self.listen_host}:{self.listen_port} "
                    f"(all connections share one encrypted tunnel)")
        cli_ui.info(f"Example: curl --socks5-hostname {self.listen_host}:{self.listen_port} https://example.com")
        threading.Thread(target=self._supervise, name="mux-supervisor", daemon=True).start()
        threading.Thread(target=self._accept_loop, args=(listener,), name="socks-accept", daemon=True).start()

        try:
            while not self._stopping.wait(0.5):
                pass
        except KeyboardInterrupt:
            print()
            cli_ui.info("Shutting down Proxy mode...")
        finally:
            self._stopping.set()
            self._say_goodbye()
            listener.close()

    def _accept_loop(self, listener: socket.socket) -> None:
        while not self._stopping.is_set():
            try:
                local_sock, _address = listener.accept()
                local_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                if self._stopping.is_set():
                    return
                continue
            threading.Thread(target=self._serve_local, args=(local_sock,), daemon=True).start()

    def _say_goodbye(self) -> None:
        with self._lock:
            sock = self._sock
        if sock is not None:
            try:
                protocol.send_json(sock, {"type": "bye"})
            except OSError:
                pass
        self._drop_tunnel("client exit")
