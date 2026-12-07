"""
تست‌های tun_manager.py.

ساختن یک TUN واقعی نیاز به root و /dev/net/tun داره -- چیزی که در محیط
CI/تست معمولی وجود نداره. پس os.open/fcntl.ioctl/subprocess.run رو
Mock می‌کنیم تا مطمئن بشیم *منطق* درست است (ساختار ioctl درست ساخته
می‌شه، دستورهای ip به ترتیب درست صدا زده می‌شن)، بدون این‌که واقعاً به
کرنل دست بزنیم. تست end-to-end واقعی (ساختن TUN واقعی) طبق طبیعتِ خودش
فقط در یک VM لینوکسی با root معنی داره -- همون تستی که در بخش
"Proof of Work" ریدمی پروژه با اسکرین‌شات مستند شده.
"""
import struct
import sys
from unittest.mock import MagicMock

import pytest

if not sys.platform.startswith("linux"):
    pytest.skip("tun_manager is Linux-only (/dev/net/tun + fcntl)", allow_module_level=True)

import tun_manager  # noqa: E402


class TestCreateTunDevice:
    def test_opens_correct_device_path_read_write(self, monkeypatch):
        fake_open = MagicMock(return_value=42)
        monkeypatch.setattr(tun_manager.os, "open", fake_open)
        monkeypatch.setattr(tun_manager.fcntl, "ioctl", MagicMock())

        fd = tun_manager.create_tun_device("tun0")

        assert fd == 42
        fake_open.assert_called_once_with("/dev/net/tun", tun_manager.os.O_RDWR)

    def test_builds_correct_ifreq_struct(self, monkeypatch):
        """
        دقیقاً چک می‌کنه ساختار ifreq (۱۶ بایت اسم + ۲ بایت پرچم) که به
        ioctl پاس داده می‌شه، درست ساخته شده -- این خط دقیقاً همون چیزیه
        که فایل ۰۳ راهنما بایت‌به‌بایت توضیح داده.
        """
        monkeypatch.setattr(tun_manager.os, "open", MagicMock(return_value=7))
        fake_ioctl = MagicMock()
        monkeypatch.setattr(tun_manager.fcntl, "ioctl", fake_ioctl)

        tun_manager.create_tun_device("tun0")

        assert fake_ioctl.call_count == 1
        called_fd, called_request, called_struct = fake_ioctl.call_args[0]
        assert called_fd == 7
        assert called_request == tun_manager._TUNSETIFF

        name_bytes, flags = struct.unpack("16sH", called_struct)
        assert name_bytes.rstrip(b"\x00") == b"tun0"
        assert flags == (tun_manager._IFF_TUN | tun_manager._IFF_NO_PI)

    def test_long_interface_name_is_encoded_correctly(self, monkeypatch):
        monkeypatch.setattr(tun_manager.os, "open", MagicMock(return_value=1))
        fake_ioctl = MagicMock()
        monkeypatch.setattr(tun_manager.fcntl, "ioctl", fake_ioctl)

        tun_manager.create_tun_device("vpn-tun-x")
        _fd, _req, called_struct = fake_ioctl.call_args[0]
        name_bytes, _flags = struct.unpack("16sH", called_struct)
        assert name_bytes.rstrip(b"\x00") == b"vpn-tun-x"


class TestConfigureInterface:
    def test_runs_ip_commands_in_correct_order(self, monkeypatch):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            result = MagicMock()
            result.returncode = 0
            return result

        monkeypatch.setattr(tun_manager.subprocess, "run", fake_run)

        tun_manager.configure_interface("tun0", "10.8.0.2/24", 1400)

        assert calls == [
            ["ip", "addr", "add", "10.8.0.2/24", "dev", "tun0"],
            ["ip", "link", "set", "dev", "tun0", "mtu", "1400"],
            ["ip", "link", "set", "dev", "tun0", "up"],
        ]

    def test_raises_runtime_error_when_a_command_fails(self, monkeypatch):
        def fake_run(command, **kwargs):
            result = MagicMock()
            if command[:3] == ["ip", "addr", "add"]:
                result.returncode = 1
                result.stderr = "RTNETLINK answers: File exists"
            else:
                result.returncode = 0
                result.stderr = ""
            return result

        monkeypatch.setattr(tun_manager.subprocess, "run", fake_run)

        with pytest.raises(RuntimeError, match="File exists"):
            tun_manager.configure_interface("tun0", "10.8.0.2/24", 1400)

    def test_stops_at_first_failing_command(self, monkeypatch):
        """اگه دستور اول شکست بخوره، دستورهای بعدی نباید اصلاً اجرا بشن."""
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            result = MagicMock()
            result.returncode = 1
            result.stderr = "boom"
            return result

        monkeypatch.setattr(tun_manager.subprocess, "run", fake_run)

        with pytest.raises(RuntimeError):
            tun_manager.configure_interface("tun0", "10.8.0.2/24", 1400)
        assert len(calls) == 1


class TestPacketIO:
    def test_read_packet_delegates_to_os_read_with_mtu(self, monkeypatch):
        fake_read = MagicMock(return_value=b"\x45\x00fake-ip-packet")
        monkeypatch.setattr(tun_manager.os, "read", fake_read)

        result = tun_manager.read_packet(tun_fd=5, mtu=1400)

        fake_read.assert_called_once_with(5, 1400)
        assert result == b"\x45\x00fake-ip-packet"

    def test_write_packet_delegates_to_os_write(self, monkeypatch):
        fake_write = MagicMock()
        monkeypatch.setattr(tun_manager.os, "write", fake_write)

        tun_manager.write_packet(tun_fd=5, ip_packet=b"payload")

        fake_write.assert_called_once_with(5, b"payload")

    def test_close_tun_delegates_to_os_close(self, monkeypatch):
        fake_close = MagicMock()
        monkeypatch.setattr(tun_manager.os, "close", fake_close)

        tun_manager.close_tun(tun_fd=9)

        fake_close.assert_called_once_with(9)


class TestCreateConfiguredTun:
    def test_creates_then_configures_in_order(self, monkeypatch):
        order = []
        monkeypatch.setattr(tun_manager, "create_tun_device",
                             lambda name: (order.append(("create", name)), 3)[1])
        monkeypatch.setattr(tun_manager, "configure_interface",
                             lambda name, ip, mtu: order.append(("configure", name, ip, mtu)))

        fd = tun_manager.create_configured_tun("tun0", "10.8.0.1/24", 1400)

        assert fd == 3
        assert order == [("create", "tun0"), ("configure", "tun0", "10.8.0.1/24", 1400)]
