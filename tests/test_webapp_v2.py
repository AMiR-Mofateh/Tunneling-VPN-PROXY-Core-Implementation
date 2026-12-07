"""
v2 web panel: CSRF protection, security headers, login lockout, every page
rendering with real data, JSON APIs, packet tracer, CSV export, rule
validation, user deletion and the per-installation session secret.
"""
import os
import re

import pytest

import config
import database
import webapp
import webapp_auth


@pytest.fixture()
def app(fresh_db):
    application = webapp.create_app(vpn_server=None)
    application.testing = True
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


def _login(client, username="admin", password=None):
    return client.post("/login", data={"username": username, "password": password or config.DEFAULT_ADMIN_PASSWORD})


def _csrf(client, path="/admin/users"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([0-9a-f]+)"', html).group(1)


class TestCsrf:
    def test_post_without_token_is_rejected_and_changes_nothing(self, client, fresh_db):
        _login(client)
        user_id = database.create_user("victim", "pw")
        resp = client.post(f"/admin/users/{user_id}/status", data={"status": "blocked"})
        assert resp.status_code in (302, 303)
        assert database.get_user_by_id(user_id)["status"] == "active"

    def test_post_with_token_works(self, client, fresh_db):
        _login(client)
        user_id = database.create_user("target", "pw")
        token = _csrf(client)
        client.post(f"/admin/users/{user_id}/status", data={"status": "blocked", "csrf_token": token})
        assert database.get_user_by_id(user_id)["status"] == "blocked"

    def test_token_from_another_session_is_rejected(self, app, fresh_db):
        first, second = app.test_client(), app.test_client()
        _login(first)
        _login(second)
        stolen = _csrf(first)
        user_id = database.create_user("target2", "pw")
        second.post(f"/admin/users/{user_id}/status", data={"status": "blocked", "csrf_token": stolen})
        assert database.get_user_by_id(user_id)["status"] == "active"

    def test_json_api_requires_header(self, client):
        _login(client)
        resp = client.post("/api/sessions/1/kick")
        assert resp.status_code == 400
        assert resp.get_json()["error"].startswith("invalid or missing CSRF")
        resp = client.post("/api/sessions/1/kick", headers={"X-CSRF-Token": _csrf(client)})
        assert resp.status_code == 404  # accepted, but no live server/session

    def test_login_form_itself_needs_no_token(self, client):
        assert _login(client).status_code in (302, 303)


class TestHardening:
    def test_security_headers_on_every_page(self, client):
        resp = client.get("/login")
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
        assert resp.headers["Cache-Control"] == "no-store"

    def test_no_external_assets_are_loaded(self, client):
        _login(client)
        for path in ("/login", "/admin/overview", "/portal"):
            html = client.get(path).get_data(as_text=True)
            assert "fonts.googleapis" not in html and "cdn." not in html

    def test_login_lockout_after_repeated_failures(self, client, monkeypatch):
        for _ in range(config.AUTH_MAX_FAILURES):
            assert client.post("/login", data={"username": "admin", "password": "nope"}).status_code == 401
        resp = _login(client)  # right password, but the address is locked out
        assert resp.status_code == 429
        assert any("locked out of the panel" in e["message"] for e in database.list_events())

    def test_placeholder_secret_is_replaced_and_persisted(self, fresh_db, monkeypatch):
        monkeypatch.setattr(config, "JWT_SECRET_KEY", "change-this-secret-in-real-deployment-8f3c1a9d")
        webapp.create_app()
        secret_file = os.path.join(os.path.dirname(fresh_db), ".jwt_secret")
        assert os.path.exists(secret_file)
        first = config.JWT_SECRET_KEY
        assert len(first) == 64 and first != "change-this-secret-in-real-deployment-8f3c1a9d"
        monkeypatch.setattr(config, "JWT_SECRET_KEY", "change-this-secret-in-real-deployment-8f3c1a9d")
        webapp.create_app()
        assert config.JWT_SECRET_KEY == first  # same secret after a restart -> sessions survive

    def test_csrf_token_is_bound_to_the_session_cookie(self, app, fresh_db):
        user = database.get_user_by_username("admin")
        token_a = webapp_auth.create_token(user, remember_me=False)
        token_b = webapp_auth.create_token(dict(user, username="admin"), remember_me=True)
        with app.test_request_context(headers={"Cookie": f"{config.JWT_COOKIE_NAME}={token_a}"}):
            csrf_a = webapp_auth.csrf_token()
        with app.test_request_context(headers={"Cookie": f"{config.JWT_COOKIE_NAME}={token_b}"}):
            csrf_b = webapp_auth.csrf_token()
        assert csrf_a and csrf_b and csrf_a != csrf_b


class TestPagesRender:
    @pytest.mark.parametrize("path", ["/admin/overview", "/admin/sessions", "/admin/traffic", "/admin/users",
                                      "/admin/firewall", "/admin/activity", "/portal"])
    def test_admin_pages_render_with_data(self, client, fresh_db, path):
        user_id = database.create_user("renderuser", "pw", quota_total_bytes=1000)
        session_id = database.create_session(user_id, "tun", "1.2.3.4:5", virtual_ip="10.8.0.7", cipher="aead")
        database.log_traffic(user_id, session_id, "93.184.216.34", 443, "TCP", domain="example.com")
        database.log_traffic(user_id, session_id, "10.0.0.1", 22, "TCP", blocked=True)
        database.add_firewall_rule("global", "block", dest_domain="doubleclick.net", note="ads")
        database.log_event("system", "hello world")
        _login(client)
        resp = client.get(path)
        assert resp.status_code == 200
        assert b"Aurora" in resp.data

    def test_admin_index_redirects_to_overview(self, client):
        _login(client)
        assert "/admin/overview" in client.get("/admin").headers["Location"]

    def test_404_page_is_styled(self, client):
        resp = client.get("/definitely-not-here")
        assert resp.status_code == 404
        assert b"Lost in the tunnel" in resp.data


class TestApi:
    def test_health_is_public_and_reports_standalone(self, client):
        data = client.get("/api/health").get_json()
        assert data["status"] == "standalone" and data["online_clients"] == 0 and data["capacity"] == 253

    def test_live_requires_admin(self, client, fresh_db):
        assert client.get("/api/live").status_code == 401
        database.create_user("member", "pw")
        _login(client, "member", "pw")
        assert client.get("/api/live").status_code == 403

    def test_live_standalone_payload(self, client):
        _login(client)
        data = client.get("/api/live?events_after=0").get_json()
        assert data["live"] is False and "counts" in data and isinstance(data["sessions"], list)

    def test_traffic_tail_returns_only_newer_rows(self, client, fresh_db):
        user_id = database.create_user("tail", "pw")
        database.log_traffic(user_id, None, "1.1.1.1", 443, "TCP")
        first_id = database.list_traffic_log()[0]["id"]
        database.log_traffic(user_id, None, "8.8.8.8", 53, "UDP")
        _login(client)
        rows = client.get(f"/api/traffic?after_id={first_id}").get_json()["entries"]
        assert [r["dest_ip"] for r in rows] == ["8.8.8.8"]

    def test_firewall_trace_explains_the_decision(self, client, fresh_db):
        bob = database.create_user("bob", "pw")
        database.add_firewall_rule("global", "block", dest_port=22)
        exception = database.add_firewall_rule("user", "accept", user_id=bob, dest_ip="10.0.0.0/8")
        _login(client)
        data = client.get(f"/api/firewall/trace?user_id={bob}&dest=10.1.2.3&port=22").get_json()
        assert data["blocked"] is False and data["rule"]["id"] == exception
        data = client.get(f"/api/firewall/trace?user_id={bob}&dest=192.0.2.1&port=22").get_json()
        assert data["blocked"] is True and len(data["steps"]) == 2

    def test_me_returns_own_usage(self, client, fresh_db):
        database.create_user("me", "pw", quota_total_bytes=1234)
        _login(client, "me", "pw")
        data = client.get("/api/me").get_json()
        assert data["username"] == "me" and data["quota_total_bytes"] == 1234 and data["sessions"] == []


class TestAdminFeatures:
    @pytest.fixture()
    def admin(self, app):
        app.config["CSRF_ENABLED"] = False
        test_client = app.test_client()
        _login(test_client)
        return test_client

    def test_traffic_filters_and_csv_export(self, admin, fresh_db):
        user_id = database.create_user("csvuser", "pw")
        database.log_traffic(user_id, None, "93.184.216.34", 443, "TCP", domain="example.com")
        database.log_traffic(user_id, None, "10.0.0.1", 22, "TCP", blocked=True)
        page = admin.get("/admin/traffic?status=blocked").get_data(as_text=True)
        assert "10.0.0.1" in page and "93.184.216.34" not in page
        csv_body = admin.get("/admin/traffic.csv?q=example").get_data(as_text=True)
        assert csv_body.splitlines()[0].startswith("id,timestamp_utc,user")
        assert "example.com" in csv_body and "10.0.0.1" not in csv_body

    def test_firewall_rule_with_cidr_range_and_domain(self, admin, fresh_db):
        admin.post("/admin/firewall/create", data={"scope": "global", "action": "block", "dest_ip": "10.0.0.0/8",
                                                    "dest_port": "6881-6889", "dest_domain": "*.tracker.io", "note": "p2p"})
        rule = database.list_firewall_rules()[0]
        assert (rule["dest_ip"], rule["dest_port"], rule["dest_port_end"], rule["dest_domain"]) == \
               ("10.0.0.0/8", 6881, 6889, "*.tracker.io")

    @pytest.mark.parametrize("fields", [{"dest_ip": "999.1.1.1"}, {"dest_port": "70000"}, {"dest_port": "90-80"},
                                        {"dest_domain": "bad domain!"}, {}])
    def test_invalid_rules_are_refused(self, admin, fresh_db, fields):
        admin.post("/admin/firewall/create", data=dict({"scope": "global", "action": "block"}, **fields))
        assert database.list_firewall_rules() == []

    def test_delete_user_but_never_yourself(self, admin, fresh_db):
        user_id = database.create_user("goner", "pw")
        admin.post(f"/admin/users/{user_id}/delete")
        assert database.get_user_by_id(user_id) is None
        me = database.get_user_by_username("admin")["id"]
        admin.post(f"/admin/users/{me}/delete")
        assert database.get_user_by_id(me) is not None

    def test_cannot_block_yourself(self, admin, fresh_db):
        me = database.get_user_by_username("admin")["id"]
        admin.post(f"/admin/users/{me}/status", data={"status": "blocked"})
        assert database.get_user_by_id(me)["status"] == "active"

    def test_invalid_usernames_are_refused(self, admin, fresh_db):
        admin.post("/admin/users/create", data={"username": "a b<script>", "password": "secret1"})
        assert database.get_user_by_username("a b<script>") is None

    def test_admin_actions_are_audited(self, admin, fresh_db):
        user_id = database.create_user("audited", "pw")
        admin.post(f"/admin/users/{user_id}/quota", data={"extra_gb": "2"})
        event = database.list_events()[0]
        assert event["category"] == "admin" and event["actor"] == "admin" and "audited" in event["message"]


def test_access_log_hides_dashboard_polling_but_keeps_admin_actions():
    import logging

    log_filter = webapp._AccessLogFilter()

    def record(line):
        return logging.LogRecord("werkzeug", logging.INFO, __file__, 1, "%s", (line,), None)

    assert not log_filter.filter(record('127.0.0.1 - - [x] "GET /api/live?events_after=3 HTTP/1.1" 200 -'))
    assert not log_filter.filter(record('127.0.0.1 - - [x] "GET /static/js/aurora.js HTTP/1.1" 200 -'))
    assert log_filter.filter(record('127.0.0.1 - - [x] "POST /admin/users/2/rate-limit HTTP/1.1" 302 -'))
    assert log_filter.filter(record('127.0.0.1 - - [x] "GET /admin/overview HTTP/1.1" 200 -'))
