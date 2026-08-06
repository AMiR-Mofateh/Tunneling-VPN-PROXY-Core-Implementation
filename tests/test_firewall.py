"""
تست‌های firewall.py.

چون firewall.is_blocked مستقیم database.get_applicable_rules رو صدا
می‌زنه، دو رویکرد ممکنه: (۱) از دیتابیس واقعی (fresh_db) استفاده کنیم،
(۲) database.get_applicable_rules رو مستقیم Monkeypatch کنیم تا فقط
منطقِ خالصِ تطبیق (firewall.py) تست بشه، بدون وابستگی به لایهٔ دیتابیس.
از هر دو استفاده می‌کنیم: مورد دوم برای تست دقیق منطقِ اولویت‌بندی
(چون کنترل کامل روی لیست قوانین می‌ده)، مورد اول برای تست یکپارچگی
سرتاسری با دیتابیس واقعی.
"""
import database
import firewall


def _rule(scope, action, dest_ip=None, dest_port=None):
    return {"scope": scope, "action": action, "dest_ip": dest_ip, "dest_port": dest_port}


class TestPureMatchingLogic:
    """با database.get_applicable_rules را Monkeypatch می‌کنیم -- منطق خالص."""

    def test_default_accept_when_no_rules_match(self, monkeypatch):
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: [])
        assert firewall.is_blocked(1, "1.2.3.4", 443) is False

    def test_global_block_rule_applies(self, monkeypatch):
        rules = [_rule("global", "block", dest_ip="1.2.3.4")]
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: rules)
        assert firewall.is_blocked(1, "1.2.3.4", 443) is True
        assert firewall.is_blocked(1, "9.9.9.9", 443) is False

    def test_wildcard_ip_matches_any_destination(self, monkeypatch):
        rules = [_rule("global", "block", dest_ip=None, dest_port=443)]
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: rules)
        assert firewall.is_blocked(1, "1.2.3.4", 443) is True
        assert firewall.is_blocked(1, "9.9.9.9", 443) is True
        assert firewall.is_blocked(1, "9.9.9.9", 80) is False

    def test_wildcard_port_matches_any_port(self, monkeypatch):
        rules = [_rule("global", "block", dest_ip="1.2.3.4", dest_port=None)]
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: rules)
        assert firewall.is_blocked(1, "1.2.3.4", 22) is True
        assert firewall.is_blocked(1, "1.2.3.4", 443) is True

    def test_icmp_packet_with_none_port_matched_only_on_ip(self, monkeypatch):
        """
        بستهٔ ICMP پورت نداره (dest_port=None از _parse_ip_header)؛ یک
        قانون با پورت مشخص نباید False-positive یا کرش بده.
        """
        rules = [_rule("global", "block", dest_ip="1.2.3.4", dest_port=443)]
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: rules)
        # بستهٔ بدون پورت (ICMP) به همون IP -- باید طبق IP بلاک بشه
        assert firewall.is_blocked(1, "1.2.3.4", None) is True

    def test_user_scoped_rule_overrides_global_rule(self, monkeypatch):
        """
        مهم‌ترین قانونِ اولویت: یک استثنای user-scope باید بتونه یک
        محدودیت global رو Override کنه (کامنت بالای firewall.py).
        """
        rules = [
            _rule("global", "block", dest_ip="1.2.3.4"),
            _rule("user", "accept", dest_ip="1.2.3.4"),
        ]
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: rules)
        assert firewall.is_blocked(1, "1.2.3.4", 443) is False

    def test_first_matching_rule_wins_within_same_scope(self, monkeypatch):
        rules = [
            _rule("global", "accept", dest_ip="1.2.3.4"),
            _rule("global", "block", dest_ip="1.2.3.4"),
        ]
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: rules)
        assert firewall.is_blocked(1, "1.2.3.4", 443) is False

    def test_non_matching_rules_do_not_affect_default_accept(self, monkeypatch):
        rules = [_rule("global", "block", dest_ip="9.9.9.9")]
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: rules)
        assert firewall.is_blocked(1, "1.2.3.4", 443) is False


class TestEndToEndWithRealDatabase:
    def test_admin_created_global_rule_blocks_all_users(self, fresh_db):
        user_a = database.create_user("usera2", "pw")
        user_b = database.create_user("userb2", "pw")
        database.add_firewall_rule("global", "block", dest_ip="203.0.113.1")

        assert firewall.is_blocked(user_a, "203.0.113.1", 443) is True
        assert firewall.is_blocked(user_b, "203.0.113.1", 443) is True

    def test_deleting_rule_takes_effect_immediately(self, fresh_db):
        """بخش ۶.۳ فاز ۲: تغییر قانون باید همون لحظه اثر بذاره، بدون کش."""
        user = database.create_user("usercc", "pw")
        rule_id = database.add_firewall_rule("global", "block", dest_ip="198.51.100.1")
        assert firewall.is_blocked(user, "198.51.100.1", 80) is True

        database.delete_firewall_rule(rule_id)
        assert firewall.is_blocked(user, "198.51.100.1", 80) is False
