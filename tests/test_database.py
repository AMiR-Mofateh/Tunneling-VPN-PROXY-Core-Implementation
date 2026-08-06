"""تست‌های database.py: لایهٔ AAA و Accounting."""


import database


def test_init_db_seeds_default_admin_and_user(fresh_db):
    admin = database.get_user_by_username("admin")
    user = database.get_user_by_username("student")
    assert admin is not None and admin["role"] == "admin"
    assert user is not None and user["role"] == "user"
    # طبق قرارداد پروژه: ادمین پیش‌فرض سهمیهٔ نامحدود (0) دارد
    assert admin["quota_total_bytes"] == 0


def test_init_db_is_idempotent(fresh_db):
    """اجرای دوبارهٔ init_db نباید کاربر پیش‌فرض تکراری بسازه یا خطا بده."""
    database.init_db()
    database.init_db()
    all_admins = [u for u in database.list_users() if u["username"] == "admin"]
    assert len(all_admins) == 1


class TestPasswordHashing:
    def test_create_user_does_not_store_plaintext_password(self, fresh_db):
        database.create_user("alice", "s3cret-pw")
        row = database.get_user_by_username("alice")
        assert row["password_hash"] != "s3cret-pw"
        assert "s3cret-pw" not in row["password_hash"]

    def test_same_password_produces_different_hash_for_different_users(self, fresh_db):
        """به‌خاطر Salt تصادفی، دو کاربر با رمز یکسان نباید هش یکسان داشته باشن."""
        database.create_user("bob", "same-password")
        database.create_user("carol", "same-password")
        bob = database.get_user_by_username("bob")
        carol = database.get_user_by_username("carol")
        assert bob["password_salt"] != carol["password_salt"]
        assert bob["password_hash"] != carol["password_hash"]

    def test_verify_credentials_accepts_correct_password(self, fresh_db):
        database.create_user("dave", "correct-horse")
        assert database.verify_credentials("dave", "correct-horse") is not None

    def test_verify_credentials_rejects_wrong_password(self, fresh_db):
        database.create_user("erin", "correct-horse")
        assert database.verify_credentials("erin", "wrong-password") is None

    def test_verify_credentials_rejects_unknown_username(self, fresh_db):
        assert database.verify_credentials("nobody", "whatever") is None

    def test_verify_credentials_does_not_leak_which_field_was_wrong(self, fresh_db):
        """
        هم کاربر ناشناخته و هم رمز غلط باید دقیقاً یک نوع خروجی (None)
        بدن -- جلوگیری از User Enumeration (فایل ۰۸ راهنما).
        """
        database.create_user("frank", "correct-horse")
        result_unknown_user = database.verify_credentials("ghost", "anything")
        result_wrong_password = database.verify_credentials("frank", "wrong")
        assert result_unknown_user is result_wrong_password is None


class TestQuotaAccounting:
    def test_increment_usage_accumulates_bytes(self, fresh_db):
        user_id = database.create_user("quotauser", "pw", quota_total_bytes=1000)
        database.increment_usage(user_id, bytes_up=100, bytes_down=200)
        row = database.get_user_by_id(user_id)
        assert row["quota_used_bytes"] == 300

    def test_status_becomes_exhausted_when_quota_crossed(self, fresh_db):
        user_id = database.create_user("exhaustuser", "pw", quota_total_bytes=1000)
        status_before = database.increment_usage(user_id, bytes_up=900, bytes_down=0)
        assert status_before == "active"
        status_after = database.increment_usage(user_id, bytes_up=200, bytes_down=0)
        assert status_after == "exhausted"
        assert database.get_user_by_id(user_id)["status"] == "exhausted"

    def test_zero_quota_means_unlimited_never_exhausts(self, fresh_db):
        user_id = database.create_user("unlimiteduser", "pw", quota_total_bytes=0)
        status = database.increment_usage(user_id, bytes_up=10 ** 12, bytes_down=0)
        assert status == "active"

    def test_add_quota_reactivates_exhausted_user(self, fresh_db):
        user_id = database.create_user("reactivateuser", "pw", quota_total_bytes=1000)
        database.increment_usage(user_id, bytes_up=1000, bytes_down=0)
        assert database.get_user_by_id(user_id)["status"] == "exhausted"

        database.add_quota(user_id, 5000)
        assert database.get_user_by_id(user_id)["status"] == "active"

    def test_add_quota_does_not_reactivate_a_manually_blocked_user(self, fresh_db):
        """add_quota فقط باید 'exhausted' رو برگردونه، نه 'blocked' رو دور بزنه."""
        user_id = database.create_user("blockeduser", "pw", quota_total_bytes=1000)
        database.set_user_status(user_id, "blocked")
        database.add_quota(user_id, 5000)
        assert database.get_user_by_id(user_id)["status"] == "blocked"


class TestSessionsAndTraffic:
    def test_create_and_close_session(self, fresh_db):
        user_id = database.create_user("sessuser", "pw")
        session_id = database.create_session(user_id, "tun", "1.2.3.4:5000", virtual_ip="10.8.0.5")
        active = database.list_active_sessions()
        assert any(s["id"] == session_id for s in active)

        database.close_session(session_id, status="kicked")
        active_after = database.list_active_sessions()
        assert not any(s["id"] == session_id for s in active_after)

    def test_update_session_bytes_accumulates(self, fresh_db):
        user_id = database.create_user("byteuser", "pw")
        session_id = database.create_session(user_id, "proxy", "1.2.3.4:5000")
        database.update_session_bytes(session_id, bytes_up=10, bytes_down=20)
        database.update_session_bytes(session_id, bytes_up=5, bytes_down=0)
        row = [s for s in database.list_sessions_for_user(user_id) if s["id"] == session_id][0]
        assert row["bytes_up"] == 15
        assert row["bytes_down"] == 20

    def test_log_traffic_and_list_traffic_log(self, fresh_db):
        user_id = database.create_user("trafficuser", "pw")
        session_id = database.create_session(user_id, "tun", "1.2.3.4:5000", virtual_ip="10.8.0.9")
        database.log_traffic(user_id, session_id, "93.184.216.34", 443, "TCP", domain="example.com")
        entries = database.list_traffic_log(user_id=user_id)
        assert len(entries) == 1
        assert entries[0]["dest_ip"] == "93.184.216.34"
        assert entries[0]["domain"] == "example.com"
        assert entries[0]["blocked"] == 0


class TestFirewallRules:
    def test_get_applicable_rules_includes_global_and_own_user_rules(self, fresh_db):
        user_a = database.create_user("usera", "pw")
        user_b = database.create_user("userb", "pw")
        database.add_firewall_rule("global", "block", dest_ip="1.1.1.1")
        database.add_firewall_rule("user", "accept", user_id=user_a, dest_ip="2.2.2.2")
        database.add_firewall_rule("user", "block", user_id=user_b, dest_ip="3.3.3.3")

        rules_for_a = database.get_applicable_rules(user_a)
        dest_ips = {r["dest_ip"] for r in rules_for_a}
        assert "1.1.1.1" in dest_ips     # global rule visible
        assert "2.2.2.2" in dest_ips     # own rule visible
        assert "3.3.3.3" not in dest_ips  # other user's rule NOT visible

    def test_delete_firewall_rule(self, fresh_db):
        rule_id = database.add_firewall_rule("global", "block", dest_ip="8.8.8.8")
        assert any(r["id"] == rule_id for r in database.list_firewall_rules())
        database.delete_firewall_rule(rule_id)
        assert not any(r["id"] == rule_id for r in database.list_firewall_rules())


def test_no_sql_injection_via_username(fresh_db):
    """
    یک تلاش کلاسیک SQL Injection که اگه کوئری‌ها Parameterized نبودن
    می‌تونست جدول users رو Drop کنه یا لاگین رو دور بزنه.
    """
    malicious = "admin' OR '1'='1"
    assert database.verify_credentials(malicious, "anything") is None
    # مطمئن می‌شیم جدول هنوز سالمه و ادمین واقعی هنوز هست
    assert database.get_user_by_username("admin") is not None

    injection_username = "x'; DROP TABLE users; --"
    database.create_user(injection_username, "pw")
    assert database.get_user_by_username(injection_username) is not None
    assert database.get_user_by_username("admin") is not None
