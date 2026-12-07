"""
Load balancer for several VPN servers (v2 -- course bonus 6.5).

Clients started with `--lb host:port` first ask this service which server to
use. The balancer polls every backend's web panel (GET /api/health, public,
no credentials) for liveness and its number of online clients, and answers
with the healthy backend that has the lowest load (online / capacity),
breaking ties round-robin.

Wire format: one JSON line each way over plain TCP.
    client -> {"op": "pick"}
    lb     -> {"server": "10.0.0.5", "port": 4444, "strategy": "least-load", "load": {...}}
The answer only names a server: the real tunnel still authenticates the
server with the PSK handshake, so a spoofed answer cannot redirect a client to
an impostor that would be trusted.

Run:  python3 load_balancer.py --backends 192.168.56.101:4444:8080,192.168.56.103:4444:8080
"""
import argparse
import itertools
import json
import socket
import threading
import time
import urllib.error
import urllib.request

import cli_ui
import config


class Backend:
    def __init__(self, host: str, vpn_port: int, web_port: int):
        self.host = host
        self.vpn_port = vpn_port
        self.web_port = web_port
        self.healthy = False
        self.online_clients = 0
        self.capacity = 253
        self.version = None
        self.latency_ms = None
        self.last_error = "not checked yet"
        self.picks = 0

    @property
    def name(self) -> str:
        return f"{self.host}:{self.vpn_port}"

    @property
    def load(self) -> float:
        return self.online_clients / max(1, self.capacity)

    def as_dict(self) -> dict:
        return {"server": self.host, "port": self.vpn_port, "healthy": self.healthy,
                "online_clients": self.online_clients, "capacity": self.capacity,
                "load": round(self.load, 4), "latency_ms": self.latency_ms, "picks": self.picks,
                "version": self.version, "error": None if self.healthy else self.last_error}


def parse_backends(spec: str) -> list:
    backends = []
    for item in filter(None, (part.strip() for part in spec.split(","))):
        pieces = item.split(":")
        if len(pieces) != 3:
            raise ValueError(f"backend {item!r} must look like host:vpn_port:web_port")
        backends.append(Backend(pieces[0], int(pieces[1]), int(pieces[2])))
    if not backends:
        raise ValueError("no backends configured")
    return backends


class LoadBalancer:
    def __init__(self, backends: list, health_interval: float = None, fetch=None):
        self.backends = backends
        self.health_interval = config.LB_HEALTH_INTERVAL if health_interval is None else health_interval
        self._fetch = fetch or self._fetch_health
        self._lock = threading.Lock()
        self._round_robin = itertools.count()

    @staticmethod
    def _fetch_health(backend: Backend) -> dict:
        url = f"http://{backend.host}:{backend.web_port}/api/health"
        with urllib.request.urlopen(url, timeout=2) as response:
            return json.loads(response.read().decode("utf-8"))

    def check(self, backend: Backend) -> None:
        started = time.monotonic()
        try:
            health = self._fetch(backend)
            healthy = health.get("status") == "ok"
            with self._lock:
                backend.healthy = healthy
                backend.online_clients = int(health.get("online_clients", 0))
                backend.capacity = int(health.get("capacity", backend.capacity)) or backend.capacity
                backend.version = health.get("version")
                backend.latency_ms = round((time.monotonic() - started) * 1000, 1)
                backend.last_error = None if healthy else f"status {health.get('status')!r}"
        except (OSError, ValueError, urllib.error.URLError) as exc:
            with self._lock:
                backend.healthy = False
                backend.last_error = str(exc)

    def check_all(self) -> None:
        for backend in self.backends:
            self.check(backend)

    def pick(self):
        with self._lock:
            healthy = [backend for backend in self.backends if backend.healthy]
            if not healthy:
                return None
            lowest = min(backend.load for backend in healthy)
            candidates = [backend for backend in healthy if backend.load == lowest]
            chosen = candidates[next(self._round_robin) % len(candidates)]
            chosen.picks += 1
            chosen.online_clients += 1  # optimistic: count the client before the next health check
            return chosen

    def answer(self, request: dict) -> dict:
        if request.get("op") == "status":
            return {"backends": [backend.as_dict() for backend in self.backends]}
        if request.get("op") != "pick":
            return {"error": "unknown op (expected 'pick' or 'status')"}
        chosen = self.pick()
        if chosen is None:
            return {"error": "no healthy VPN server available"}
        return {"server": chosen.host, "port": chosen.vpn_port, "strategy": "least-load",
                "load": chosen.as_dict()}

    def _health_loop(self) -> None:
        while True:
            self.check_all()
            time.sleep(self.health_interval)

    def _serve_client(self, conn: socket.socket, address) -> None:
        with conn:
            conn.settimeout(5)
            try:
                raw = b""
                while not raw.endswith(b"\n") and len(raw) < 4096:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                request = json.loads(raw.decode("utf-8") or "{}")
                reply = self.answer(request if isinstance(request, dict) else {})
            except (OSError, ValueError) as exc:
                reply = {"error": f"bad request: {exc}"}
            try:
                conn.sendall(json.dumps(reply).encode("utf-8") + b"\n")
            except OSError:
                return
            if "server" in reply:
                cli_ui.ok(f"{address[0]} -> {reply['server']}:{reply['port']} "
                          f"(load {reply['load']['online_clients']}/{reply['load']['capacity']})")
            elif "error" in reply:
                cli_ui.warn(f"{address[0]}: {reply['error']}")

    def serve(self, host: str, port: int) -> None:
        threading.Thread(target=self._health_loop, name="lb-health", daemon=True).start()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(config.LISTEN_BACKLOG)
        cli_ui.ok(f"Load balancer listening on {host}:{port}")
        try:
            while True:
                conn, address = listener.accept()
                threading.Thread(target=self._serve_client, args=(conn, address), daemon=True).start()
        except KeyboardInterrupt:
            print()
            cli_ui.info("Load balancer stopped")
        finally:
            listener.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Aurora VPN load balancer (least-load, health-checked)")
    parser.add_argument("--backends", default=config.LB_BACKENDS,
                        help="comma-separated host:vpn_port:web_port list")
    parser.add_argument("--bind", default=config.LB_BIND_IP)
    parser.add_argument("--port", type=int, default=config.LB_PORT)
    args = parser.parse_args()

    balancer = LoadBalancer(parse_backends(args.backends))
    cli_ui.banner("Load Balancer", [
        ("Listen", f"{args.bind}:{args.port}"),
        ("Strategy", "least-load (online clients / capacity), round-robin on ties"),
        ("Health", f"GET /api/health every {balancer.health_interval:g}s"),
        ("Backends", ", ".join(backend.name for backend in balancer.backends)),
    ])
    balancer.serve(args.bind, args.port)


if __name__ == "__main__":
    main()
