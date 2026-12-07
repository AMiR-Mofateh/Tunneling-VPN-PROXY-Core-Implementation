"""
Terminal presentation for server.py / client.py / load_balancer.py (v2):
a gradient banner, timestamped colour-coded log lines and a live status line.
Colours are used only on a real terminal (or with FORCE_COLOR=1) and are
disabled by NO_COLOR, so logs redirected to a file stay plain text.
"""
import os
import sys
import threading
import time

from version import CODENAME, __version__

_FORCE_COLOR = os.environ.get("FORCE_COLOR", "") not in ("", "0")
_COLOR = (sys.stdout.isatty() or _FORCE_COLOR) and "NO_COLOR" not in os.environ
if _COLOR and os.name == "nt":
    os.system("")  # turns on ANSI escape processing in the Windows console

_RESET = "\033[0m"
_STYLES = {
    "bold": "\033[1m",
    "dim": "\033[2m",
    "cyan": "\033[38;5;51m",
    "teal": "\033[38;5;43m",
    "violet": "\033[38;5;141m",
    "pink": "\033[38;5;205m",
    "green": "\033[38;5;84m",
    "amber": "\033[38;5;214m",
    "red": "\033[38;5;203m",
    "grey": "\033[38;5;245m",
}
_GRADIENT = ["\033[38;5;51m", "\033[38;5;45m", "\033[38;5;39m", "\033[38;5;99m", "\033[38;5;135m", "\033[38;5;171m"]

_LOGO = [
    '   ___    __  __    ___    ____     ___     ___',
    '  / _ |  / / / /   / _ \\  / __ \\   / _ \\   / _ |',
    ' / __ | / /_/ /   / , _/ / /_/ /  / , _/  / __ |',
    '/_/ |_| \\____/   /_/|_|  \\____/  /_/|_|  /_/ |_|',
]

_print_lock = threading.Lock()
_status_visible = [False]


def paint(text: str, *styles: str) -> str:
    if not _COLOR or not styles:
        return text
    return "".join(_STYLES[style] for style in styles) + text + _RESET


def human_bytes(value) -> str:
    value = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def human_rate(bytes_per_second) -> str:
    return human_bytes(bytes_per_second) + "/s"


def banner(role: str, details: list) -> None:
    """Print the startup banner: logo, version line and aligned key/value details."""
    lines = [""]
    for row in _LOGO:
        if _COLOR:
            colored = "".join(_GRADIENT[min(len(_GRADIENT) - 1, index * len(_GRADIENT) // max(1, len(row)))] + char
                              for index, char in enumerate(row))
            lines.append("  " + colored + _RESET)
        else:
            lines.append("  " + row)
    lines.append("  " + paint(f"Secure Tunnel {role}", "bold") + paint(f"  ·  v{__version__} \"{CODENAME}\"", "grey"))
    lines.append("")
    width = max((len(label) for label, _ in details), default=0)
    for label, value in details:
        lines.append("  " + paint(label.ljust(width), "grey") + "  " + str(value))
    lines.append("")
    with _print_lock:
        print("\n".join(lines), flush=True)


def _emit(symbol: str, color: str, message: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    line = f"{paint(stamp, 'dim')} {paint(symbol, color, 'bold')} {message}"
    with _print_lock:
        if _status_visible[0]:
            sys.stdout.write("\r\033[2K")
            _status_visible[0] = False
        print(line, flush=True)


def info(message: str) -> None:
    _emit("[*]", "cyan", message)


def ok(message: str) -> None:
    _emit("[+]", "green", message)


def gone(message: str) -> None:
    _emit("[-]", "violet", message)


def warn(message: str) -> None:
    _emit("[!]", "amber", message)


def error(message: str) -> None:
    _emit("[x]", "red", message)


def status(message: str) -> None:
    """Live single-line status (overwritten in place on a terminal, skipped otherwise)."""
    if not _COLOR:
        return
    with _print_lock:
        sys.stdout.write("\r\033[2K" + paint("  ⟳ ", "teal") + message)
        sys.stdout.flush()
        _status_visible[0] = True
