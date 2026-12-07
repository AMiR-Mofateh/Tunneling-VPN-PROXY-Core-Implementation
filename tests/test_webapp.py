"""
تست‌های پنل وب: webapp.py (روت‌ها) + webapp_auth.py (نشستِ JWT).

از Flask test client استفاده می‌کنیم -- درخواست‌های HTTP واقعی به یک
اپ Flask واقعی (با قالب‌های واقعی پروژه) می‌فرستیم، بدون بالا آوردن
سرور واقعی روی یک پورت.
"""
import time

import jwt
import pytest

import config
import database
import webapp
import webapp_auth


@pytest.fixture()
def app(fresh_db):
    application = webapp.create_app(vpn_server=None)
    application.testing = True
    # CSRF is covered by its own tests in test_webapp_v2.py; these v1 tests
    # exercise the routes themselves.
    application.config["CSRF_ENABLED"] = False
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def admin_client(client):
    resp = client.post("/login", data={"username": "admin", "password": config.DEFAULT_ADMIN_PASSWORD})
    assert resp.status_code in (302, 303)
    return client


@pytest.fixture()
def user_client(client, fresh_db):
    database.create_user("plainuser", "plain-pw", role="user", quota_total_bytes=1000)
    resp = client.post("/login", data={"username": "plainuser", "password": "plain-pw"})
    assert resp.status_code in (302, 303)
    return client


class TestLogin:
    def test_get_login_page_renders(self, client):
        resp = client.get("/login")
        assert resp.status_code == 200
        assert b"Log in" in resp.data or b"login" in resp.data.lower()

    def test_correct_credentials_redirect_and_set_cookie(self, client):
        resp = client.post("/login", data={"username": "admin", "password": config.DEFAULT_ADMIN_PASSWORD})
        assert resp.status_code in (302, 303)
        assert config.JWT_COOKIE_NAME in resp.headers.get("Set-Cookie", "")

    def test_admin_redirected_to_admin_overview(self, client):
        # v2: admins land on the live Overview dashboard (v1: /admin/sessions)
        resp = client.post("/login", data={"username": "admin", "password": config.DEFAULT_ADMIN_PASSWORD})
        assert "/admin/overview" in resp.headers["Location"]

    def test_regular_user_redirected_to_portal(self, client, fresh_db):
        database.create_user("regular", "pw")
        resp = client.post("/login", data={"username": "regular", "password": "pw"})
        assert "/portal" in resp.headers["Location"]

    def test_wrong_password_returns_401_and_no_cookie(self, client):
        resp = client.post("/login", data={"username": "admin", "password": "totally-wrong"})
        assert resp.status_code == 401
        assert config.JWT_COOKIE_NAME not in resp.headers.get("Set-Cookie", "")

    def test_cookie_is_httponly_and_samesite_lax(self, client):
        resp = client.post("/login", data={"username": "admin", "password": config.DEFAULT_ADMIN_PASSWORD})
        set_cookie_header = resp.headers.get("Set-Cookie", "")
        assert "HttpOnly" in set_cookie_header
        assert "SameSite=Lax" in set_cookie_header

    def test_remember_me_sets_longer_lived_cookie(self, client, fresh_db):
        database.create_user("longlogin", "pw")
        resp = client.post("/login", data={"username": "longlogin", "password": "pw", "remember_me": "1"})
        cookie_value = None
        for header_name, header_value in resp.headers:
            if header_name == "Set-Cookie" and config.JWT_COOKIE_NAME in header_value:
                cookie_value = header_value.split(f"{config.JWT_COOKIE_NAME}=")[1].split(";")[0]
        assert cookie_value is not None
        payload = jwt.decode(cookie_value, config.JWT_SECRET_KEY, algorithms=[config.JWT_ALGORITHM])
        lifetime_seconds = payload["exp"] - payload["iat"]
        assert lifetime_seconds > config.JWT_NORMAL_SESSION_HOURS * 3600

    def test_logout_clears_cookie(self, admin_client):
        resp = admin_client.get("/logout")
        assert resp.status_code in (302, 303)
        assert "Max-Age=0" in resp.headers.get("Set-Cookie", "") or "expires=" in resp.headers.get("Set-Cookie", "").lower()


class TestAccessControl:
    def test_unauthenticated_redirected_to_login_for_portal(self, client):
        resp = client.get("/portal")
        assert resp.status_code in (302, 303)
        assert "/login" in resp.headers["Location"]

    def test_unauthenticated_redirected_to_login_for_admin_pages(self, client):
        resp = client.get("/admin/users")
        assert resp.status_code in (302, 303)
        assert "/login" in resp.headers["Location"]

    def test_regular_user_cannot_access_admin_pages(self, user_client):
        resp = user_client.get("/admin/users")
        assert resp.status_code in (302, 303)
        assert "/portal" in resp.headers["Location"]

    def test_regular_user_can_access_portal(self, user_client):
        resp = user_client.get("/portal")
        assert resp.status_code == 200

    def test_admin_can_access_admin_pages(self, admin_client):
        resp = admin_client.get("/admin/users")
        assert resp.status_code == 200

    def test_root_redirects_admin_to_admin_overview(self, admin_client):
        resp = admin_client.get("/")
        assert "/admin/overview" in resp.headers["Location"]

    def test_root_redirects_regular_user_to_portal(self, user_client):
        resp = user_client.get("/")
        assert "/portal" in resp.headers["Location"]


class TestStaleTokenRevalidation:
    """
    مهم‌ترین نکتهٔ امنیتیِ این بخش: current_user() باید هر بار وضعیتِ
    تازهٔ کاربر رو از دیتابیس بخونه، نه به مقدار ذخیره‌شده تو JWT اعتماد
    کنه -- وگرنه بلاک‌کردنِ یک کاربر تا انقضای توکن (که تا ۳۰ روز طول
    می‌کشه) اعمال نمی‌شه.
    """

    def test_blocking_a_user_is_visible_to_a_fresh_db_read(self, client, fresh_db):
        """
        پیش‌نیازِ سادهٔ تستِ زیر: مطمئن می‌شیم set_user_status واقعاً
        بلافاصله (بدون کش) تو دیتابیس اثر می‌ذاره. تستِ اصلیِ «توکنِ قدیمی
        + نقش/وضعیتِ تازه» با test_request_context در ادامهٔ همین کلاس
        (test_current_user_reads_fresh_role_not_cached_in_token) میاد.
        """
        user_id = database.create_user("tobeblocked", "pw")
        assert database.get_user_by_id(user_id)["status"] == "active"
        database.set_user_status(user_id, "blocked")
        assert database.get_user_by_id(user_id)["status"] == "blocked"

    def test_current_user_reads_fresh_role_not_cached_in_token(self, app, fresh_db):
        user_id = database.create_user("rolechange", "pw", role="user")
        token = webapp_auth.create_token(database.get_user_by_id(user_id), remember_me=False)

        with app.test_request_context(headers={"Cookie": f"{config.JWT_COOKIE_NAME}={token}"}):
            user = webapp_auth.current_user()
            assert user["role"] == "user"

        # نقش کاربر رو مستقیم تو دیتابیس عوض می‌کنیم (بدون توکن جدید)
        with database._connect() as conn:
            conn.execute("UPDATE users SET role = 'admin' WHERE id = ?", (user_id,))

        with app.test_request_context(headers={"Cookie": f"{config.JWT_COOKIE_NAME}={token}"}):
            user_again = webapp_auth.current_user()
            assert user_again["role"] == "admin"  # همون توکنِ قدیمی، نقشِ تازه


class TestJwtTokenValidity:
    def test_invalid_token_is_rejected(self, app):
        with app.test_request_context(headers={"Cookie": f"{config.JWT_COOKIE_NAME}=garbage.not.a.jwt"}):
            assert webapp_auth.current_user() is None

    def test_no_token_returns_none(self, app):
        with app.test_request_context():
            assert webapp_auth.current_user() is None

    def test_expired_token_is_rejected(self, app, fresh_db):
        user_id = database.create_user("expireduser", "pw")
        now = int(time.time())
        expired_payload = {
            "user_id": user_id, "username": "expireduser",
            "iat": now - 10000, "exp": now - 5000,
        }
        expired_token = jwt.encode(expired_payload, config.JWT_SECRET_KEY, algorithm=config.JWT_ALGORITHM)
        with app.test_request_context(headers={"Cookie": f"{config.JWT_COOKIE_NAME}={expired_token}"}):
            assert webapp_auth.current_user() is None

    def test_token_signed_with_wrong_secret_is_rejected(self, app, fresh_db):
        user_id = database.create_user("forgeduser", "pw")
        now = int(time.time())
        forged_token = jwt.encode(
            {"user_id": user_id, "username": "forgeduser", "iat": now, "exp": now + 3600},
            "wrong-secret-key", algorithm=config.JWT_ALGORITHM,
        )
        with app.test_request_context(headers={"Cookie": f"{config.JWT_COOKIE_NAME}={forged_token}"}):
            assert webapp_auth.current_user() is None


class TestAdminActions:
    def test_create_user_via_form(self, admin_client, fresh_db):
        resp = admin_client.post("/admin/users/create", data={
            "username": "created-via-form", "password": "pw123", "role": "user", "quota_gb": "5",
        })
        assert resp.status_code in (302, 303)
        created = database.get_user_by_username("created-via-form")
        assert created is not None
        assert created["quota_total_bytes"] == 5 * 1024 ** 3

    def test_set_rate_limit_persists_to_db(self, admin_client, fresh_db):
        user_id = database.create_user("ratelimituser", "pw")
        resp = admin_client.post(f"/admin/users/{user_id}/rate-limit", data={"kbps": "100"})
        assert resp.status_code in (302, 303)
        assert database.get_user_by_id(user_id)["rate_limit_bps"] == 100 * 1024

    def test_block_and_unblock_user(self, admin_client, fresh_db):
        user_id = database.create_user("toggleuser", "pw")
        admin_client.post(f"/admin/users/{user_id}/status", data={"status": "blocked"})
        assert database.get_user_by_id(user_id)["status"] == "blocked"
        admin_client.post(f"/admin/users/{user_id}/status", data={"status": "active"})
        assert database.get_user_by_id(user_id)["status"] == "active"

    def test_get_admin_actions_require_post_not_get(self, admin_client, fresh_db):
        user_id = database.create_user("getcheckuser", "pw")
        resp = admin_client.get(f"/admin/users/{user_id}/status")
        # این route فقط POST تعریف شده -- GET باید 405 بده
        assert resp.status_code == 405

    def test_create_and_delete_firewall_rule(self, admin_client, fresh_db):
        resp = admin_client.post("/admin/firewall/create", data={
            "scope": "global", "action": "block", "dest_ip": "1.2.3.4", "dest_port": "",
        })
        assert resp.status_code in (302, 303)
        rules = database.list_firewall_rules()
        assert any(r["dest_ip"] == "1.2.3.4" for r in rules)

        rule_id = [r for r in rules if r["dest_ip"] == "1.2.3.4"][0]["id"]
        admin_client.post(f"/admin/firewall/{rule_id}/delete")
        assert not any(r["id"] == rule_id for r in database.list_firewall_rules())


class TestUserPortal:
    def test_change_password_wrong_current_password_fails(self, user_client, fresh_db):
        resp = user_client.post("/portal/change-password", data={
            "current_password": "wrong", "new_password": "newpass123", "confirm_password": "newpass123",
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert database.verify_credentials("plainuser", "newpass123") is None

    def test_change_password_success(self, user_client, fresh_db):
        user_client.post("/portal/change-password", data={
            "current_password": "plain-pw", "new_password": "newpass123", "confirm_password": "newpass123",
        })
        assert database.verify_credentials("plainuser", "newpass123") is not None

    def test_request_quota_increases_total(self, user_client, fresh_db):
        user = database.get_user_by_username("plainuser")
        before = user["quota_total_bytes"]
        user_client.post("/portal/request-quota", data={"extra_gb": "2"})
        after = database.get_user_by_username("plainuser")["quota_total_bytes"]
        assert after == before + 2 * 1024 ** 3

    def test_user_cannot_kick_sessions_route_forbidden(self, user_client, fresh_db):
        """پورتال کاربر عادی نباید بتونه به route های ادمین‌محور دسترسی داشته باشه."""
        resp = user_client.post("/admin/sessions/1/kick")
        assert resp.status_code in (302, 303)
        assert "/portal" in resp.headers["Location"]
