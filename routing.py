import re
import subprocess

def get_default_route() -> tuple:
    """
    خوندن 'گتوی' و اینترفیسی که سیستم در حال حاضر (پیش از هر تغییری) از
    آن‌ها برای مسیر پیش‌فرض استفاده می‌کنه
    خروجی: (gateway_ip, interface_name)
    """
    result = subprocess.run(
        ["ip", "route", "show", "default"],
        capture_output=True, text=True, check=True,
    )
    # نمونه خروجی: "default via 192.168.1.1 dev eth0 proto dhcp metric 100"
    match = re.search(r"default via (\S+) dev (\S+)", result.stdout)
    if not match:
        raise RuntimeError("The system's default route was not found.")

    gateway_ip, interface_name = match.group(1), match.group(2)
    return gateway_ip, interface_name


def apply_tunnel_routes(server_ip: str, tun_name: str) -> tuple:
    """
    اعمال تغییرات مسیریابی برای فعال‌سازی حالت Full-Tunnel:
    """
    original_gateway, original_interface = get_default_route()

    _run(["ip", "route", "add", f"{server_ip}/32", "via", original_gateway, "dev", original_interface])
    _run(["ip", "route", "replace", "default", "dev", tun_name])

    print(f"[Routing] The system's default traffic is now routed through {tun_name} "
          f"(server traffic still passes through {original_interface})")
    return original_gateway, original_interface


def revert_tunnel_routes(server_ip: str, original_gateway: str, original_interface: str) -> None:
    """بازگرداندن جدول مسیریابی به حالت قبل اتصال VPN (هنگام خروج برنامه)"""
    _run(["ip", "route", "del", f"{server_ip}/32"])
    _run(["ip", "route", "replace", "default", "via", original_gateway, "dev", original_interface])
    print("[Routing] The system's routing table has been restored to its original state")


def _run(command: list) -> None:
    """اجرای دستور سیستمی با نمایش هشدار به‌جای توقف برنامه در صورت خطا"""
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[Routing][Warning] Command '{' '.join(command)}' failed: {result.stderr.strip()}")