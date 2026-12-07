"""
Render real server / client terminal output as images/v2/cli.png for the README.

Starts a throw-away server (temporary database, local ports, one firewall
rule), a client with a wrong password and a multiplexed proxy client, all with
FORCE_COLOR=1, sends a few requests through the SOCKS5 port, then draws the
captured ANSI output in two terminal windows using the panel's monospace font.
Nothing is staged by hand: every line in the picture was printed by the code.

    pip install playwright
    python tools/terminal_shot.py --out images/v2
"""
import argparse
import html
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time

from playwright.sync_api import sync_playwright

REPO = pathlib.Path(__file__).resolve().parent.parent
TUNNEL_PORT, WEB_PORT, SOCKS_PORT = 4747, 8097, 10947

_BASIC = ["#1b1f2e", "#ff5c7a", "#34f5a2", "#ffb547", "#5ab8ff", "#b48cff", "#22e4ff", "#d6dcf0",
          "#4b5470", "#ff7a93", "#5dffb8", "#ffc970", "#7cc8ff", "#c7a6ff", "#62ecff", "#ffffff"]
_SGR = re.compile(r"\x1b\[([0-9;]*)m")


def wait_port(port: int, timeout: float = 40) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port {port} never opened")


def socks_request(host: str, port: int, payload: bytes = b"") -> None:
    """One CONNECT through the local SOCKS5 port (the server resolves the name)."""
    with socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=15) as sock:
        sock.sendall(b"\x05\x01\x00")
        sock.recv(2)
        name = host.encode("ascii")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
        reply = sock.recv(10)
        if payload and len(reply) > 1 and reply[1] == 0:
            sock.sendall(payload)
            try:
                sock.recv(4096)
            except OSError:
                pass


def xterm_color(index: int) -> str:
    if index < 16:
        return _BASIC[index]
    if index < 232:
        index -= 16
        levels = [0, 95, 135, 175, 215, 255]
        red, green, blue = levels[index // 36], levels[(index // 6) % 6], levels[index % 6]
        return f"#{red:02x}{green:02x}{blue:02x}"
    gray = 8 + (index - 232) * 10
    return f"#{gray:02x}{gray:02x}{gray:02x}"


def visible_lines(raw: str) -> list:
    """What a terminal would show: carriage returns overwrite, erase-line codes vanish."""
    lines = []
    for line in raw.replace("\r\n", "\n").split("\n"):
        line = line.replace("\x1b[2K", "")
        if "\r" in line:
            line = line.split("\r")[-1]
        lines.append(line)
    while lines and not _SGR.sub("", lines[-1]).strip():
        lines.pop()
    return lines


def ansi_to_html(line: str) -> str:
    out, style, position = [], {}, 0
    for match in _SGR.finditer(line):
        out.append(_span(line[position:match.start()], style))
        position = match.end()
        codes = [int(code) for code in match.group(1).split(";") if code] or [0]
        index = 0
        while index < len(codes):
            code = codes[index]
            if code == 0:
                style = {}
            elif code == 1:
                style["font-weight"] = "700"
            elif code == 2:
                style["opacity"] = "0.55"
            elif code == 38 and index + 2 < len(codes) and codes[index + 1] == 5:
                style["color"] = xterm_color(codes[index + 2])
                index += 2
            elif 30 <= code <= 37:
                style["color"] = _BASIC[code - 30]
            elif 90 <= code <= 97:
                style["color"] = _BASIC[code - 90 + 8]
            index += 1
    out.append(_span(line[position:], style))
    return "".join(out) or "&nbsp;"


def _span(text: str, style: dict) -> str:
    if not text:
        return ""
    escaped = html.escape(text)
    if not style:
        return escaped
    css = ";".join(f"{key}:{value}" for key, value in style.items())
    return f'<span style="{css}">{escaped}</span>'


def prompt(command: str) -> str:
    return f"\x1b[38;5;84m❯\x1b[0m \x1b[1m{command}\x1b[0m"


def window(title: str, lines: list) -> str:
    body = "".join(f"<div>{ansi_to_html(line)}</div>" for line in lines)
    return (f'<section class="term"><header><i></i><i></i><i></i><span>{html.escape(title)}</span></header>'
            f'<pre>{body}</pre></section>')


def render(out_path: str, server_lines: list, client_lines: list, channel: str) -> None:
    fonts = (REPO / "static" / "fonts").as_uri()
    page_html = f"""<!doctype html><html><head><meta charset="utf-8"><style>
    @font-face {{ font-family: "JetBrains Mono"; src: url("{fonts}/jetbrains-mono-latin-var.woff2") format("woff2"); font-weight: 400 800; }}
    body {{ margin: 0; background: #02040a; }}
    #stage {{ width: 1600px; padding: 36px; box-sizing: border-box; display: grid; grid-template-columns: 1fr 1fr; gap: 26px;
      background: radial-gradient(700px 380px at 10% 0%, rgba(34,228,255,.16), transparent 60%),
                  radial-gradient(700px 420px at 95% 100%, rgba(255,61,200,.16), transparent 60%), #02040a; }}
    .term {{ border-radius: 14px; overflow: hidden; border: 1px solid rgba(150,172,255,.2);
      background: rgba(7,10,20,.94); box-shadow: 0 30px 80px -30px rgba(0,0,0,.9), 0 0 0 1px rgba(255,255,255,.03) inset; }}
    header {{ display: flex; align-items: center; gap: 8px; padding: 12px 16px; background: rgba(255,255,255,.035);
      border-bottom: 1px solid rgba(150,172,255,.12); font: 500 13px "JetBrains Mono", monospace; color: #8a96b8; }}
    header i {{ width: 12px; height: 12px; border-radius: 50%; background: #ff5f57; }}
    header i:nth-child(2) {{ background: #febc2e; }} header i:nth-child(3) {{ background: #28c840; }}
    header span {{ margin-left: 10px; }}
    pre {{ margin: 0; padding: 16px 18px 20px; font: 400 12.6px/1.6 "JetBrains Mono", monospace; color: #d6dcf0;
      white-space: pre-wrap; word-break: break-all; }}
    </style></head><body><div id="stage">
    {window("server.py", server_lines)}
    {window("client.py --mode proxy", client_lines)}
    </div></body></html>"""
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as handle:
        handle.write(page_html)
        page_file = handle.name
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(channel=channel)
            page = browser.new_page(viewport={"width": 1600, "height": 900}, device_scale_factor=1)
            page.goto(pathlib.Path(page_file).as_uri())
            page.evaluate("document.fonts.ready.then(() => true)")
            time.sleep(0.4)
            page.locator("#stage").screenshot(path=out_path)
            browser.close()
    finally:
        os.unlink(page_file)
    print("saved", out_path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="images/v2")
    parser.add_argument("--channel", default="msedge", help="installed browser to drive: msedge or chrome")
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)

    workdir = tempfile.mkdtemp(prefix="aurora-cli-")
    env = dict(os.environ, FORCE_COLOR="1", PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8",
               VPN_DB_PATH="vpn_service.db", VPN_SERVER_IP="127.0.0.1",
               VPN_BIND_IP="127.0.0.1", VPN_SERVER_PORT=str(TUNNEL_PORT), VPN_WEB_HOST="127.0.0.1",
               VPN_WEB_PORT=str(WEB_PORT), VPN_PROXY_LISTEN_PORT=str(SOCKS_PORT),
               VPN_TUNNEL_PSK="lab-" + os.urandom(6).hex())
    env.pop("NO_COLOR", None)
    # the server runs from a scratch directory, so its banner shows a short, real database path
    subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {str(REPO)!r}); import database; "
                    "database.init_db(); database.add_firewall_rule('global', 'block', "
                    "dest_domain='doubleclick.net', note='ads')"],
                   cwd=workdir, env=env, check=True, capture_output=True)

    server_log = os.path.join(workdir, "server.log")
    client_log = os.path.join(workdir, "client.log")
    client_args = ["--mode", "proxy", "--server", "127.0.0.1", "--port", str(TUNNEL_PORT),
                   "--socks-port", str(SOCKS_PORT)]
    processes = []
    try:
        with open(server_log, "w", encoding="utf-8") as server_out:
            processes.append(subprocess.Popen([sys.executable, str(REPO / "server.py")], cwd=workdir, env=env,
                                              stdout=server_out, stderr=subprocess.STDOUT))
        wait_port(TUNNEL_PORT)
        time.sleep(1.0)

        refused = subprocess.run([sys.executable, "client.py", *client_args, "--password", "letmein",
                                  "--no-reconnect"], cwd=REPO, env=env, capture_output=True, timeout=60)
        with open(client_log, "w", encoding="utf-8") as client_out:
            client_env = dict(env, VPN_HEARTBEAT_INTERVAL="2")  # show a measured RTT within seconds
            processes.append(subprocess.Popen([sys.executable, "client.py", *client_args], cwd=REPO,
                                              env=client_env, stdout=client_out, stderr=subprocess.STDOUT))
        wait_port(SOCKS_PORT)
        time.sleep(1.0)
        socks_request("example.com", 80, b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        for host in ("www.wikipedia.org", "github.com", "ad.doubleclick.net", "pypi.org"):
            socks_request(host, 443)
            time.sleep(0.4)
        time.sleep(3.5)  # a few status-line refreshes on the client
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in processes:
            process.wait(timeout=15)

    with open(server_log, encoding="utf-8", errors="replace", newline="") as handle:  # keep bare \r
        server_lines = [prompt("python3 server.py")] + visible_lines(handle.read())
    with open(client_log, encoding="utf-8", errors="replace", newline="") as handle:
        client_good = handle.read()
    client_lines = ([prompt("python3 client.py " + " ".join(client_args) + " --password letmein")]
                    + visible_lines(refused.stdout.decode("utf-8", "replace") + refused.stderr.decode("utf-8", "replace"))
                    + ["", prompt("python3 client.py " + " ".join(client_args))]
                    + visible_lines(client_good))
    render(os.path.join(args.out, "cli.png"), server_lines, client_lines, args.channel)


if __name__ == "__main__":
    main()
