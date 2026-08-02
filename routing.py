import re
import subprocess

def get_default_route() -> tuple:
    """
    خوندن 'گتوی' و اینترفیسی که سیستم در حال حاضر از آن‌ها استفاده می‌کنه.
    اگر گتوی وجود نداشت، به جای کرش کردن، مقدار None برمی‌گرداند.
    """
    result = subprocess.run(
        ["ip", "route", "show", "default"],
        capture_output=True, text=True, check=True,
    )
    match = re.search(r"default via (\S+) dev (\S+)", result.stdout)
    if not match:
        # تغییر مهم: به جای ارور دادن، مقادیر خالی برمی‌گردانیم
        return None, None

    gateway_ip, interface_name = match.group(1), match.group(2)
    return gateway_ip, interface_name


def apply_tunnel_routes(server_ip: str, tun_name: str) -> tuple:
    """اعمال تغییرات مسیریابی برای فعال‌سازی حالت Full-Tunnel"""
    original_gateway, original_interface = get_default_route()

    # این خط کامنت شد چون در شبکه محلی نیازی به استثنا کردن مسیر سرور نداریم
    # if original_gateway:
    #    _run(["ip", "route", "add", f"{server_ip}/32", "via", original_gateway, "dev", original_interface])
    
    _run(["ip", "route", "replace", "default", "dev", tun_name])

    print(f"[Routing] The system's default traffic is now routed through {tun_name}")
    return original_gateway, original_interface


def revert_tunnel_routes(server_ip: str, original_gateway: str, original_interface: str) -> None:
    """بازگرداندن جدول مسیریابی به حالت قبل اتصال VPN"""
    
    # این خط هم کامنت شد
    # _run(["ip", "route", "del", f"{server_ip}/32"])
    
    if original_gateway and original_interface:
        _run(["ip", "route", "replace", "default", "via", original_gateway, "dev", original_interface])
    else:
        # اگر از اول سیستم گتوی نداشت، روت دیفالت ساخته شده برای تونل رو پاک می‌کنیم
        _run(["ip", "route", "del", "default"])
        
    print("[Routing] The system's routing table has been restored to its original state")


def _run(command: list) -> None:
    """اجرای دستور سیستمی با نمایش هشدار به‌جای توقف برنامه در صورت خطا"""
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[Routing][Warning] Command '{' '.join(command)}' failed: {result.stderr.strip()}")
