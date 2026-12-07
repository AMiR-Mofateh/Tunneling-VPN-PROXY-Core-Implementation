"""
Linux TUN interface management (userspace, via /dev/net/tun + ioctl).

The platform guard below must run *before* `import fcntl`: fcntl only exists
on Unix, so on Windows/macOS importing this module raises a clear
RuntimeError (which server.py / client.py catch to fall back to proxy-only
mode) instead of an opaque ModuleNotFoundError.
"""
import os
import platform
import struct
import subprocess

if platform.system() != "Linux":
    raise RuntimeError(
        "tun_manager only works on Linux (/dev/net/tun + ioctl are Linux-only). "
        f"Current system: {platform.system()}. If your server is Windows, run it "
        "inside a Linux VM (or WSL2 with TUN support) - see README.md. "
        "Proxy mode has no such restriction and works on any OS."
    )

import fcntl  # noqa: E402  (Linux-only, deliberately imported after the guard)

_TUNSETIFF = 0x400454CA
_IFF_TUN = 0x0001
_IFF_NO_PI = 0x1000
_TUN_DEVICE_PATH = "/dev/net/tun"


def create_tun_device(interface_name: str) -> int:
    """ساخت و ثبت اینترفیس TUN"""
    tun_fd = os.open(_TUN_DEVICE_PATH, os.O_RDWR)

    interface_request = struct.pack("16sH", interface_name.encode("utf-8"), _IFF_TUN | _IFF_NO_PI)
    fcntl.ioctl(tun_fd, _TUNSETIFF, interface_request)

    return tun_fd


def configure_interface(interface_name: str, ip_with_cidr: str, mtu: int) -> None:
    """
    تخصیص آدرس IP و MTU به اینترفیس و سپس بالا آوردن (UP) آن.
    مثال ip_with_cidr: "10.8.0.2/24"
    """
    _run(["ip", "addr", "add", ip_with_cidr, "dev", interface_name])
    _run(["ip", "link", "set", "dev", interface_name, "mtu", str(mtu)])
    _run(["ip", "link", "set", "dev", interface_name, "up"])


def create_configured_tun(interface_name: str, ip_with_cidr: str, mtu: int) -> int:
    tun_fd = create_tun_device(interface_name)
    configure_interface(interface_name, ip_with_cidr, mtu)
    print(f"[TUN] Interface '{interface_name}' up with {ip_with_cidr}, MTU={mtu}")
    return tun_fd


def read_packet(tun_fd: int, mtu: int) -> bytes:
    """خواندن یک بستهٔ IP کامل از رابط TUN"""
    return os.read(tun_fd, mtu)


def write_packet(tun_fd: int, ip_packet: bytes) -> None:
    """نوشتن یک بستهٔ IP در رابط TUN، برای تحویل به سیستم‌عامل"""
    os.write(tun_fd, ip_packet)


def close_tun(tun_fd: int) -> None:
    """بستن فایل‌دیسکریپتور TUN"""
    os.close(tun_fd)


def _run(command: list) -> None:
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"Command '{' '.join(command)}' failed with error: {result.stderr.strip()}")
