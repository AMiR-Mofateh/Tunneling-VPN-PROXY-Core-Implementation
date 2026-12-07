"""
Local proxy-mode benchmark: SOCKS5 client -> local proxy client -> tunnel ->
server -> local byte source, everything on 127.0.0.1 (no internet used).

    python tools/benchmark.py                      # this checkout (v2)
    python tools/benchmark.py --repo ../v1 --v1     # a v1 checkout, configured by patching config.py

Measures
  * bulk      single --bulk-mb download (default 64 MB), MB/s (median of 3)
  * setup     40 sequential connections: SOCKS handshake + 1 KB response, ms each (median);
              on a Windows server this includes ~15 ms of select() granularity in the
              server's upstream connect-with-timeout (absent on Linux)
  * parallel  16 concurrent --parallel-mb downloads (default 4 MB), aggregate MB/s
The test user's speed cap and quota are lifted so the tunnel itself is measured.
"""
import argparse
import os
import shutil
import socket
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

TUNNEL_PORT, WEB_PORT, SOCKS_PORT, SOURCE_PORT = 4545, 8095, 10900, 18190


def byte_source() -> None:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", SOURCE_PORT))
    listener.listen(64)
    block = os.urandom(256 * 1024)

    def serve(conn):
        with conn:
            try:
                size = struct.unpack(">Q", conn.recv(8))[0]
                while size > 0:
                    chunk = block[:min(size, len(block))]
                    conn.sendall(chunk)
                    size -= len(chunk)
            except (OSError, struct.error):
                pass

    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


def socks_fetch(size: int) -> int:
    # Blocking connect, then a timeout: on Windows, connect-with-timeout alone costs ~15 ms of
    # select() timer granularity, which would be harness overhead rather than tunnel latency.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.connect(("127.0.0.1", SOCKS_PORT))
    sock.settimeout(60)
    with sock:
        sock.sendall(b"\x05\x01\x00")
        sock.recv(2)
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", SOURCE_PORT))
        reply = b""
        while len(reply) < 10:
            reply += sock.recv(10 - len(reply))
        if reply[1] != 0:
            raise OSError(f"SOCKS reply {reply[1]}")
        sock.sendall(struct.pack(">Q", size))
        received = 0
        while received < size:
            chunk = sock.recv(1 << 18)
            if not chunk:
                break
            received += len(chunk)
        return received


def wait_port(port: int, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port {port} never opened")


def prepare_v1(repo: str, workdir: str) -> str:
    """Copy a v1 checkout and point its hard-coded config at this benchmark."""
    target = os.path.join(workdir, "v1")
    shutil.copytree(repo, target, ignore=shutil.ignore_patterns(".git", "images", "docs", "*.db*"))
    with open(os.path.join(target, "config.py"), "a", encoding="utf-8") as handle:
        handle.write(f"\nSERVER_IP = '127.0.0.1'\nBIND_IP = '127.0.0.1'\nSERVER_PORT = {TUNNEL_PORT}\n"
                     f"PROXY_LISTEN_PORT = {SOCKS_PORT}\nWEB_HOST = '127.0.0.1'\nWEB_PORT = {WEB_PORT}\n"
                     f"DB_PATH = {os.path.join(workdir, 'bench.db')!r}\n")
    for name in ("server.py", "client.py"):  # v1 crashed off-Linux (fcntl imported before the guard)
        path = os.path.join(target, name)
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source.replace("except RuntimeError as _tun_import_error:",
                                        "except (RuntimeError, ImportError) as _tun_import_error:"))
    return target


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--v1", action="store_true", help="the checkout is a v1 release (configure via config.py)")
    parser.add_argument("--label", default=None)
    parser.add_argument("--bulk-mb", type=int, default=64, help="size of each bulk download")
    parser.add_argument("--parallel-mb", type=int, default=4, help="size of each of the 16 parallel downloads")
    args = parser.parse_args()

    workdir = tempfile.mkdtemp(prefix="vpn-bench-")
    db_path = os.path.join(workdir, "bench.db")
    repo = prepare_v1(args.repo, workdir) if args.v1 else args.repo
    env = dict(os.environ, PYTHONUNBUFFERED="1", NO_COLOR="1", VPN_DB_PATH=db_path, VPN_SERVER_IP="127.0.0.1",
               VPN_BIND_IP="127.0.0.1", VPN_SERVER_PORT=str(TUNNEL_PORT), VPN_WEB_HOST="127.0.0.1",
               VPN_WEB_PORT=str(WEB_PORT), VPN_PROXY_LISTEN_PORT=str(SOCKS_PORT))
    logs = open(os.path.join(workdir, "bench.log"), "w")
    threading.Thread(target=byte_source, daemon=True).start()

    server = subprocess.Popen([sys.executable, "server.py"], cwd=repo, env=env, stdout=logs, stderr=logs)
    processes = [server]
    try:
        wait_port(TUNNEL_PORT)
        time.sleep(1.0)
        with sqlite3.connect(db_path) as conn:  # lift the speed cap and quota of the test user
            conn.execute("UPDATE users SET rate_limit_bps = NULL, quota_total_bytes = 0 WHERE username = 'student'")
        client_cmd = [sys.executable, "client.py", "--mode", "proxy"]
        if not args.v1:
            client_cmd += ["--server", "127.0.0.1", "--port", str(TUNNEL_PORT), "--socks-port", str(SOCKS_PORT)]
        processes.append(subprocess.Popen(client_cmd, cwd=repo, env=env, stdout=logs, stderr=logs))
        wait_port(SOCKS_PORT)
        time.sleep(1.5)

        socks_fetch(4 * 1024 * 1024)  # warm-up
        bulk = []
        for _ in range(3):
            started = time.perf_counter()
            received = socks_fetch(args.bulk_mb * 1024 * 1024)
            bulk.append(received / (time.perf_counter() - started) / 1e6)

        setup = []
        for _ in range(40):
            started = time.perf_counter()
            socks_fetch(1024)
            setup.append((time.perf_counter() - started) * 1000)

        totals = []
        started = time.perf_counter()
        parallel_bytes = args.parallel_mb * 1024 * 1024
        threads = [threading.Thread(target=lambda: totals.append(socks_fetch(parallel_bytes))) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        parallel = sum(totals) / (time.perf_counter() - started) / 1e6

        label = args.label or ("v1" if args.v1 else "v2")
        print(f"{label}: bulk {statistics.median(bulk):.1f} MB/s | setup {statistics.median(setup):.1f} ms/conn "
              f"| parallel(16) {parallel:.1f} MB/s | complete={sum(totals) == 16 * parallel_bytes}")
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        logs.close()


if __name__ == "__main__":
    main()
