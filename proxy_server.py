"""
Server side of proxy mode.

* handle_mux_session()   v2: one authenticated tunnel carries many SOCKS
                         connections as multiplexed streams (see mux.py).
* handle_proxy_session() v1 (legacy): one tunnel per SOCKS connection; the
                         SOCKS5 handshake itself travels through the tunnel.

Both paths check the firewall before connecting upstream, log the destination
(with its domain when the client sent one), rate-limit and account every byte.
When the session object provides the v2 hooks (is_blocked / account / on_*),
they are used; otherwise the legacy module-level calls are used, so the v1
behaviour (and its tests) still hold.
"""
import socket
import threading

import database
import firewall
import mux
import protocol
import socks5

_SOCKS_VERSION = socks5.VERSION
_METHOD_NO_AUTH = socks5.METHOD_NO_AUTH
_CMD_CONNECT = socks5.CMD_CONNECT
_ATYP_IPV4 = socks5.ATYP_IPV4
_ATYP_DOMAIN = socks5.ATYP_DOMAIN
_ATYP_IPV6 = socks5.ATYP_IPV6
_REP_SUCCESS = socks5.REP_SUCCESS
_REP_GENERAL_FAILURE = socks5.REP_GENERAL_FAILURE
_REP_NOT_ALLOWED = socks5.REP_NOT_ALLOWED
_REP_ATYP_NOT_SUPPORTED = socks5.REP_ATYP_NOT_SUPPORTED

_UPSTREAM_CONNECT_TIMEOUT = 10

SocksError = socks5.SocksError
_read_greeting = socks5.read_greeting
_read_connect_request = socks5.read_connect_request
_build_reply = socks5.build_reply


# --- hooks: v2 session methods when available, v1 module calls otherwise --------------

def _resolve(host: str, is_domain: bool):
    if not is_domain:
        return host
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def _check_firewall(session, ip, port, domain) -> bool:
    hook = getattr(session, "is_blocked", None)
    if callable(hook):
        return hook(ip, port, domain)
    return firewall.is_blocked(session.user_id, ip, port, domain=domain)


def _account(session, bytes_up: int, bytes_down: int) -> str:
    hook = getattr(session, "account", None)
    if callable(hook):
        return hook(bytes_up, bytes_down)
    database.update_session_bytes(session.db_session_id, bytes_up=bytes_up, bytes_down=bytes_down)
    return database.increment_usage(session.user_id, bytes_up=bytes_up, bytes_down=bytes_down)


def _record_flow(session, dest_ip, port, domain, blocked=False) -> None:
    hook = getattr(session, "record_flow", None)
    if callable(hook):
        hook(dest_ip, port, "TCP", domain, blocked)
    else:
        database.log_traffic(session.user_id, session.db_session_id, dest_ip, port, "TCP",
                             domain=domain, blocked=blocked)


def _notify(session, name: str, *args) -> None:
    hook = getattr(session, name, None)
    if callable(hook):
        hook(*args)


def _log(session, message: str) -> None:
    hook = getattr(session, "log", None)
    if callable(hook):
        hook(message)
    else:
        print(message)


def _open_upstream(session, host: str, port: int, is_domain: bool):
    """
    Firewall check + traffic log + upstream connect, shared by both modes.
    Returns (upstream_socket, reply_code); upstream_socket is None on failure.
    """
    domain = host if is_domain else None
    ip_to_check = _resolve(host, is_domain)

    if ip_to_check and _check_firewall(session, ip_to_check, port, domain):
        _log(session, f"[Proxy] '{session.username}': destination {host}:{port} blocked by firewall policy")
        _record_flow(session, ip_to_check, port, domain, blocked=True)
        _notify(session, "on_blocked", host, port)
        return None, _REP_NOT_ALLOWED

    try:
        upstream = socket.create_connection((host, port), timeout=_UPSTREAM_CONNECT_TIMEOUT)
    except OSError as exc:
        _log(session, f"[Proxy][!] '{session.username}': connection to {host}:{port} failed: {exc}")
        return None, socks5.reply_for_error(exc)

    upstream.settimeout(None)
    try:
        upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        resolved_ip = upstream.getpeername()[0]
    except (OSError, IndexError, TypeError):
        resolved_ip = ip_to_check or host
    _record_flow(session, resolved_ip, port, domain)
    _log(session, f"[Proxy] '{session.username}': -> {host}:{port}")
    return upstream, _REP_SUCCESS


# --- v2: multiplexed streams ----------------------------------------------------------------

def handle_mux_session(session, on_control=None) -> mux.Multiplexer:
    """Serve every stream of one multiplexed proxy tunnel until it closes (blocking)."""
    channel = protocol.channel_for(session.sock)
    multiplexer = mux.Multiplexer(channel, role="server", on_control=on_control,
                                  open_handler=lambda stream, request: _serve_stream(session, multiplexer, stream, request))
    session.mux = multiplexer
    multiplexer.run()
    return multiplexer


def _serve_stream(session, multiplexer: "mux.Multiplexer", stream: "mux.MuxStream", request: dict) -> None:
    host = str(request.get("host", ""))
    try:
        port = int(request.get("port"))
    except (TypeError, ValueError):
        port = 0
    if not host or not 0 < port < 65536:
        multiplexer.reply(stream, _REP_GENERAL_FAILURE)
        return

    is_domain = not _looks_like_ip(host)
    upstream, reply_code = _open_upstream(session, host, port, is_domain)
    multiplexer.reply(stream, reply_code)
    if upstream is None:
        return

    def before_upload(size):
        session.upload_limiter.consume(size)

    def after_upload(size):
        if _account(session, size, 0) == "exhausted":
            _quota_exhausted(session, stream)

    def before_download(size):
        session.download_limiter.consume(size)

    def after_download(size):
        if _account(session, 0, size) == "exhausted":
            _quota_exhausted(session, stream)

    try:
        mux.splice(upstream, stream, multiplexer.chunk_size,
                   inbound_hooks=(before_download, after_download),
                   outbound_hooks=(before_upload, after_upload))
    finally:
        upstream.close()


def _quota_exhausted(session, stream: "mux.MuxStream") -> None:
    """Stop this stream; the v2 server hook also tears down the whole tunnel."""
    _notify(session, "on_quota_exhausted")
    stream.reset("quota exceeded")


def _looks_like_ip(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return host.count(".") == 3
    except OSError:
        return False


# --- v1: one tunnel per SOCKS connection -------------------------------------------------

def _half_close(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _notify_quota_exceeded(tunnel_sock: socket.socket) -> None:
    """اطلاع best-effort به کلاینت پیش از قطع شدن رله"""
    try:
        protocol.send_json(tunnel_sock, {"type": "quota_exceeded", "reason": "Data quota exceeded."})
    except OSError:
        pass


def _relay_upstream_to_tunnel(upstream_sock: socket.socket, tunnel_sock: socket.socket, session) -> None:
    """خواندن بایت خام از مقصد واقعی (دانلود)، رمزگذاری، ارسال به تونل، و ثبت آمار مصرف"""
    try:
        while True:
            chunk = upstream_sock.recv(16384)
            if not chunk:
                break
            session.download_limiter.consume(len(chunk))
            protocol.send_frame(tunnel_sock, chunk)
            if _account(session, 0, len(chunk)) == "exhausted":
                _notify_quota_exceeded(tunnel_sock)
                break
    except (protocol.ProtocolError, OSError):
        pass
    finally:
        _half_close(tunnel_sock)


def _relay_tunnel_to_upstream(tunnel_sock: socket.socket, upstream_sock: socket.socket, session) -> None:
    """خوندن فریم رمزگذاری‌شده از تونل (آپلود)، رمزگشایی، ارسال به مقصد واقعی، و ثبت آمار مصرف"""
    try:
        while True:
            chunk = protocol.recv_frame(tunnel_sock)
            session.upload_limiter.consume(len(chunk))
            upstream_sock.sendall(chunk)
            if _account(session, len(chunk), 0) == "exhausted":
                _notify_quota_exceeded(tunnel_sock)
                break
    except (protocol.ProtocolError, OSError):
        pass
    finally:
        _half_close(upstream_sock)


def handle_proxy_session(session) -> None:
    """
    یک نشست تازه احراز هویت‌شده (mode == "proxy"، بدون Multiplexing) رو
    می‌گیره، هندشیک SOCKS5 رو کامل می‌کنه، به مقصد وصل می‌شه، مقصد رو در
    تاریخچهٔ ترافیک ثبت می‌کنه و رلهٔ دوطرفه رو با حسابداری مصرف ادامه می‌ده.
    """
    tunnel_sock = session.sock
    reader = protocol.FrameStreamReader(tunnel_sock)
    upstream_sock = None

    try:
        _read_greeting(reader)
        protocol.send_frame(tunnel_sock, bytes([_SOCKS_VERSION, _METHOD_NO_AUTH]))

        try:
            host, port, is_domain = _read_connect_request(reader)
        except SocksError as exc:
            protocol.send_frame(tunnel_sock, _build_reply(exc.reply_code))
            raise

        upstream_sock, reply_code = _open_upstream(session, host, port, is_domain)
        protocol.send_frame(tunnel_sock, _build_reply(reply_code))
        if upstream_sock is None:
            raise SocksError(reply_code, f"Destination {host}:{port}: {socks5.REPLY_TEXT.get(reply_code)}")

        leftover = reader.take_buffered_extra()
        if leftover:
            upstream_sock.sendall(leftover)

        to_tunnel_thread = threading.Thread(
            target=_relay_upstream_to_tunnel, args=(upstream_sock, tunnel_sock, session), daemon=True
        )
        to_tunnel_thread.start()
        _relay_tunnel_to_upstream(tunnel_sock, upstream_sock, session)
        to_tunnel_thread.join(timeout=2)

    except SocksError as exc:
        print(f"[Proxy][!] SOCKS5 error: {exc}")
    except protocol.ProtocolError:
        pass
    finally:
        if upstream_sock is not None:
            upstream_sock.close()
