"""
Connection logic shared by every client flavour (TUN, multiplexed proxy,
legacy per-connection proxy): optional load-balancer lookup, TCP connect,
secure-channel handshake and authentication.
"""
import json
import random
import socket

import config
import protocol
from version import __version__

AUTH_ERRORS = {
    "invalid_credentials": "wrong username or password",
    "account_blocked": "this account is blocked by the administrator",
    "quota_exhausted": "the data quota is used up - request more from the user portal",
    "too_many_attempts": "too many failed logins from this address - wait a minute",
    "legacy_cipher_disabled": "the server only accepts v2 encrypted clients",
    "tun_mode_unavailable_on_server": "the server cannot run TUN mode (try --mode proxy)",
    "server_full": "the server's virtual IP pool is full",
    "invalid_mode": "unknown mode",
}


class Endpoint:
    def __init__(self, host: str, port: int, via_balancer: str = None, load: dict = None):
        self.host = host
        self.port = port
        self.via_balancer = via_balancer
        self.load = load or {}

    def __str__(self) -> str:
        return f"{self.host}:{self.port}" + (f" (picked by {self.via_balancer})" if self.via_balancer else "")


def parse_host_port(value: str, default_port: int) -> tuple:
    if value.count(":") == 1:
        host, port = value.rsplit(":", 1)
        return host, int(port)
    return value, default_port


def ask_load_balancer(balancer: str, timeout: float = 5.0) -> Endpoint:
    """Ask a load_balancer.py instance which server to use (one JSON line each way)."""
    host, port = parse_host_port(balancer, config.LB_PORT)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(json.dumps({"op": "pick", "agent": f"aurora-client/{__version__}"}).encode() + b"\n")
        buffer = b""
        while not buffer.endswith(b"\n"):
            chunk = sock.recv(4096)
            if not chunk:
                break
            buffer += chunk
    try:
        answer = json.loads(buffer.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConnectionError(f"Load balancer sent an invalid answer: {exc}") from exc
    if "error" in answer:
        raise ConnectionError(f"Load balancer: {answer['error']}")
    return Endpoint(answer["server"], int(answer["port"]), via_balancer=f"{host}:{port}", load=answer.get("load"))


def resolve_endpoint(server: str = None, port: int = None, balancer: str = None) -> Endpoint:
    if balancer:
        return ask_load_balancer(balancer)
    return Endpoint(server or config.SERVER_IP, port or config.SERVER_PORT)


def open_tunnel(endpoint: Endpoint, username: str, password: str, mode: str, mux: bool = False,
                suite: str = None) -> tuple:
    """
    Connect, run the handshake and authenticate.
    Returns (socket, channel, auth_ok_message); raises PermissionError on refusal.
    """
    sock = socket.create_connection((endpoint.host, endpoint.port), timeout=config.AUTH_TIMEOUT)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        channel = protocol.open_client_channel(sock, suite)
        protocol.send_json(sock, {
            "type": "auth", "username": username, "password": password, "mode": mode,
            "mux": mux, "agent": f"aurora-client/{__version__}",
        })
        response = protocol.recv_json(sock)
        if response.get("type") != "auth_ok":
            reason = response.get("reason", "Unknown")
            raise PermissionError(f"Authentication failed: {reason}")
        sock.settimeout(None)
        return sock, channel, response
    except BaseException:
        sock.close()
        raise


def explain_auth_error(message: str) -> str:
    for code, text in AUTH_ERRORS.items():
        if code in message:
            return f"{message} ({text})"
    return message


def backoff_delays(maximum: float = 30.0):
    """1, 2, 4, 8 ... seconds (capped), with jitter so many clients don't reconnect in lockstep."""
    delay = 1.0
    while True:
        yield delay * random.uniform(0.8, 1.2)
        delay = min(delay * 2, maximum)
