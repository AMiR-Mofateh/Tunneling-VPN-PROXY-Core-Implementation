"""
تست‌های routing.py.

دستکاریِ واقعیِ جدول مسیریابیِ سیستم نیاز به root داره؛ subprocess.run
رو Mock می‌کنیم تا فقط *منطق* (کدوم دستور با کدوم آرگومان‌ها، به چه
ترتیبی) رو تست کنیم.
"""
from unittest.mock import MagicMock

import pytest

import routing


def _ok_result(stdout=""):
    result = MagicMock()
    result.returncode = 0
    result.stdout = stdout
    result.stderr = ""
    return result


class TestGetDefaultRoute:
    def test_parses_gateway_and_interface_from_ip_route_output(self, monkeypatch):
        fake_output = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n"
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: _ok_result(fake_output))

        gateway, interface = routing.get_default_route()
        assert gateway == "192.168.1.1"
        assert interface == "eth0"

    def test_handles_interface_names_with_numbers_and_letters(self, monkeypatch):
        fake_output = "default via 10.0.2.2 dev enp0s3 proto dhcp metric 100\n"
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: _ok_result(fake_output))

        gateway, interface = routing.get_default_route()
        assert gateway == "10.0.2.2"
        assert interface == "enp0s3"

    def test_raises_when_no_default_route_present(self, monkeypatch):
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: _ok_result(""))
        with pytest.raises(RuntimeError, match="default route"):
            routing.get_default_route()


class TestApplyTunnelRoutes:
    def test_replaces_default_route_with_tun_interface(self, monkeypatch):
        monkeypatch.setattr(
            routing, "get_default_route", lambda: ("192.168.1.1", "eth0")
        )
        calls = []

        def fake_run_helper(command):
            calls.append(command)

        monkeypatch.setattr(routing, "_run", fake_run_helper)

        original_gw, original_iface = routing.apply_tunnel_routes("10.0.0.5", "tun0")

        assert original_gw == "192.168.1.1"
        assert original_iface == "eth0"
        assert ["ip", "route", "replace", "default", "dev", "tun0"] in calls

    def test_returns_original_gateway_and_interface_for_later_revert(self, monkeypatch):
        monkeypatch.setattr(routing, "get_default_route", lambda: ("10.0.2.2", "enp0s3"))
        monkeypatch.setattr(routing, "_run", lambda command: None)

        gw, iface = routing.apply_tunnel_routes("10.0.0.5", "tun0")
        assert (gw, iface) == ("10.0.2.2", "enp0s3")


class TestRevertTunnelRoutes:
    def test_restores_original_default_route(self, monkeypatch):
        calls = []
        monkeypatch.setattr(routing, "_run", lambda command: calls.append(command))

        routing.revert_tunnel_routes("10.0.0.5", "192.168.1.1", "eth0")

        assert ["ip", "route", "del", "10.0.0.5/32"] in calls
        assert ["ip", "route", "replace", "default", "via", "192.168.1.1", "dev", "eth0"] in calls

    def test_revert_command_order(self, monkeypatch):
        calls = []
        monkeypatch.setattr(routing, "_run", lambda command: calls.append(command))
        routing.revert_tunnel_routes("10.0.0.5", "192.168.1.1", "eth0")
        # حذف مسیر استثنا باید قبل از بازگردوندنِ مسیر پیش‌فرض باشه
        assert calls[0][:3] == ["ip", "route", "del"]
        assert calls[1][:4] == ["ip", "route", "replace", "default"]


class TestRunHelperDoesNotRaiseOnFailure:
    def test_failed_command_only_warns_does_not_raise(self, monkeypatch, capsys):
        """
        برخلاف tun_manager._run (که خطا رو fatal می‌گیره)، routing._run
        عمداً فقط هشدار می‌ده -- چون خطاهای مسیریابی هنگام پاکسازی
        (مثلاً حذف مسیری که از قبل وجود نداره) نباید کل برنامه رو متوقف
        کنن (فایل ۰۳ راهنما).
        """
        result = MagicMock()
        result.returncode = 1
        result.stderr = "RTNETLINK answers: No such process"
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: result)

        routing._run(["ip", "route", "del", "10.0.0.5/32"])  # نباید استثنا بده

        captured = capsys.readouterr()
        assert "Warning" in captured.out
