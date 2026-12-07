"""
تست‌های routing.py.

دستکاریِ واقعیِ جدول مسیریابیِ سیستم نیاز به root داره؛ subprocess.run
رو Mock می‌کنیم تا فقط *منطق* (کدوم دستور با کدوم آرگومان‌ها، به چه
ترتیبی) رو تست کنیم.
"""
from unittest.mock import MagicMock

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

    def test_returns_none_pair_when_no_default_route_present(self, monkeypatch):
        """
        VM کلاینتِ آزمایشگاه (Host-Only) اصلاً default route نداره؛ نباید
        کرش کنه -- (None, None) برمی‌گرده و revert بعداً default رو حذف می‌کنه.
        """
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: _ok_result(""))
        assert routing.get_default_route() == (None, None)


class TestGetRouteTo:
    def test_parses_gateway_route(self, monkeypatch):
        out = "203.0.113.7 via 10.0.2.2 dev enp0s3 src 10.0.2.15 uid 0\n    cache\n"
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: _ok_result(out))
        assert routing.get_route_to("203.0.113.7") == ("10.0.2.2", "enp0s3")

    def test_parses_on_link_route_without_gateway(self, monkeypatch):
        out = "192.168.56.101 dev enp0s8 src 192.168.56.102 uid 0\n    cache\n"
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: _ok_result(out))
        assert routing.get_route_to("192.168.56.101") == (None, "enp0s8")

    def test_unreachable_destination_returns_none_pair(self, monkeypatch):
        failed = MagicMock(returncode=2, stdout="", stderr="RTNETLINK answers: Network is unreachable")
        monkeypatch.setattr(routing.subprocess, "run", lambda *a, **k: failed)
        assert routing.get_route_to("203.0.113.7") == (None, None)


class TestApplyTunnelRoutes:
    def _patch(self, monkeypatch, default_route, server_route):
        monkeypatch.setattr(routing, "get_default_route", lambda: default_route)
        monkeypatch.setattr(routing, "get_route_to", lambda ip: server_route)
        calls = []
        monkeypatch.setattr(routing, "_run", lambda command: calls.append(command))
        return calls

    def test_replaces_default_route_with_tun_interface(self, monkeypatch):
        calls = self._patch(monkeypatch, ("192.168.1.1", "eth0"), ("192.168.1.1", "eth0"))
        original_gw, original_iface = routing.apply_tunnel_routes("10.0.0.5", "tun0")

        assert (original_gw, original_iface) == ("192.168.1.1", "eth0")
        assert ["ip", "route", "replace", "default", "dev", "tun0"] in calls

    def test_pins_server_route_through_gateway_before_switching_default(self, monkeypatch):
        """
        بدون این /32، اتصالِ خودِ تونل به سرور وارد tun0 می‌شه (حلقهٔ
        مسیریابی) -- مگر سرور روی همون زیرشبکه باشه.
        """
        calls = self._patch(monkeypatch, ("192.168.1.1", "eth0"), ("192.168.1.1", "eth0"))
        routing.apply_tunnel_routes("203.0.113.7", "tun0")

        pin = ["ip", "route", "replace", "203.0.113.7/32", "via", "192.168.1.1", "dev", "eth0"]
        assert calls.index(pin) < calls.index(["ip", "route", "replace", "default", "dev", "tun0"])

    def test_pins_on_link_server_without_gateway(self, monkeypatch):
        calls = self._patch(monkeypatch, (None, None), (None, "enp0s8"))
        routing.apply_tunnel_routes("192.168.56.101", "tun0")
        assert ["ip", "route", "replace", "192.168.56.101/32", "dev", "enp0s8"] in calls

    def test_no_pin_when_server_route_unknown(self, monkeypatch):
        calls = self._patch(monkeypatch, (None, None), (None, None))
        routing.apply_tunnel_routes("192.168.56.101", "tun0")
        assert calls == [["ip", "route", "replace", "default", "dev", "tun0"]]

    def test_returns_original_gateway_and_interface_for_later_revert(self, monkeypatch):
        self._patch(monkeypatch, ("10.0.2.2", "enp0s3"), ("10.0.2.2", "enp0s3"))
        assert routing.apply_tunnel_routes("10.0.0.5", "tun0") == ("10.0.2.2", "enp0s3")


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

    def test_revert_without_original_gateway_deletes_tunnel_default(self, monkeypatch):
        calls = []
        monkeypatch.setattr(routing, "_run", lambda command: calls.append(command))
        routing.revert_tunnel_routes("192.168.56.101", None, None)
        assert calls[-1] == ["ip", "route", "del", "default"]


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
