"""
Client-side routing for Full-Tunnel (TUN) mode.

v2 restores the "server exception" route that v1 had commented out: before
the default route is pointed at tun0, the route that *currently* reaches the
VPN server is pinned as a /32. Without it, the tunnel's own TCP connection
would be routed into the tunnel as soon as the server is not on the same L2
subnet (e.g. a real VPS) -- a routing loop. On a host-only lab network the
pin is simply an on-link /32 and is harmless.
"""
import re
import subprocess


def get_default_route() -> tuple:
    """
    خوندن 'گتوی' و اینترفیسی که سیستم در حال حاضر از آن‌ها استفاده می‌کنه.
    اگر گتوی وجود نداشت (مثلاً VM با شبکهٔ Host-Only)، به جای کرش کردن،
    (None, None) برمی‌گرداند.
    """
    result = subprocess.run(
        ["ip", "route", "show", "default"],
        capture_output=True, text=True, check=True,
    )
    match = re.search(r"default via (\S+) dev (\S+)", result.stdout)
    if not match:
        return None, None
    return match.group(1), match.group(2)


def get_route_to(destination_ip: str) -> tuple:
    """
    The (gateway, interface) the kernel would use *right now* to reach
    destination_ip, parsed from `ip route get`. gateway is None for on-link
    destinations; (None, None) if the kernel has no route at all.
    """
    result = subprocess.run(
        ["ip", "route", "get", destination_ip],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return None, None
    via = re.search(r"\bvia (\S+)", result.stdout)
    dev = re.search(r"\bdev (\S+)", result.stdout)
    return (via.group(1) if via else None), (dev.group(1) if dev else None)


def apply_tunnel_routes(server_ip: str, tun_name: str) -> tuple:
    """اعمال تغییرات مسیریابی برای فعال‌سازی حالت Full-Tunnel"""
    original_gateway, original_interface = get_default_route()

    server_gateway, server_interface = get_route_to(server_ip)
    if server_interface:
        pin = ["ip", "route", "replace", f"{server_ip}/32"]
        if server_gateway:
            pin += ["via", server_gateway]
        pin += ["dev", server_interface]
        _run(pin)

    _run(["ip", "route", "replace", "default", "dev", tun_name])

    print(f"[Routing] The system's default traffic is now routed through {tun_name}"
          + (f" (tunnel itself stays on {server_interface})" if server_interface else ""))
    return original_gateway, original_interface


def revert_tunnel_routes(server_ip: str, original_gateway: str, original_interface: str) -> None:
    """بازگرداندن جدول مسیریابی به حالت قبل اتصال VPN"""
    _run(["ip", "route", "del", f"{server_ip}/32"])

    if original_gateway and original_interface:
        _run(["ip", "route", "replace", "default", "via", original_gateway, "dev", original_interface])
    else:
        _run(["ip", "route", "del", "default"])

    print("[Routing] The system's routing table has been restored to its original state")


def _run(command: list) -> None:
    """اجرای دستور سیستمی با نمایش هشدار به‌جای توقف برنامه در صورت خطا"""
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[Routing][Warning] Command '{' '.join(command)}' failed: {result.stderr.strip()}")
