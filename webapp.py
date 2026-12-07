"""
Web panel (control plane): admin dashboard + self-service user portal.

v2 adds a live Overview (throughput, tunnel visualisation, topology, events),
JSON APIs that the pages poll, an Activity (audit) log, traffic filters with
CSV export, a firewall packet tracer, CSRF protection, login lockout,
security headers and a per-installation random session secret.
"""
import csv
import hashlib
import io
import ipaddress
import logging
import os
import re
import secrets
import socket

from flask import Flask, Response, flash, g, jsonify, redirect, render_template, request, url_for

import auth_guard
import config
import database
import firewall
import webapp_auth
from version import CODENAME, PROTOCOL_VERSION, __version__

_PLACEHOLDER_SECRET = "change-this-secret-in-real-deployment-8f3c1a9d"
_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_DOMAIN_PATTERN = re.compile(r"^(\*\.)?([A-Za-z0-9*?-]+\.)*[A-Za-z0-9*?-]+\.?$")
_TRAFFIC_PAGE_SIZE = 50


# --- formatting helpers (also used as Jinja filters) --------------------------------------

def _format_bytes(num_bytes) -> str:
    if num_bytes is None:
        return "—"
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def _format_rate(bytes_per_second) -> str:
    if not bytes_per_second:
        return "0 B/s"
    return _format_bytes(bytes_per_second) + "/s"


def _format_duration(seconds) -> str:
    seconds = int(seconds or 0)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


def _iso(timestamp) -> str:
    """SQLite 'YYYY-MM-DD HH:MM:SS' (UTC) -> ISO-8601 for <time datetime>, rendered locally by JS."""
    if not timestamp:
        return ""
    return str(timestamp).replace(" ", "T") + "Z"


def _hue(text) -> int:
    return int(hashlib.md5(str(text).encode("utf-8")).hexdigest()[:6], 16) % 360


def _initials(text) -> str:
    parts = re.split(r"[\s._-]+", str(text or "?").strip())
    letters = "".join(part[0] for part in parts if part)[:2]
    return (letters or str(text)[:2]).upper()


def _ensure_secret() -> None:
    """Replace the placeholder JWT secret with a random one persisted next to the database."""
    if config.JWT_SECRET_KEY != _PLACEHOLDER_SECRET:
        return
    secret_path = os.path.join(os.path.dirname(os.path.abspath(config.DB_PATH)), ".jwt_secret")
    try:
        with open(secret_path, "r", encoding="utf-8") as handle:
            secret = handle.read().strip()
    except OSError:
        secret = ""
    if len(secret) < 32:
        secret = secrets.token_hex(32)
        try:
            with open(secret_path, "w", encoding="utf-8") as handle:
                handle.write(secret)
            os.chmod(secret_path, 0o600)
        except OSError:
            pass  # still random for this run; sessions just won't survive a restart
    config.JWT_SECRET_KEY = secret


def _parse_ports(raw: str) -> tuple:
    """'443' -> (443, None); '8000-9000' -> (8000, 9000); '' -> (None, None)."""
    raw = (raw or "").strip()
    if not raw:
        return None, None
    if "-" in raw:
        low, high = (int(part) for part in raw.split("-", 1))
    else:
        low, high = int(raw), None
    for port in (low, high):
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("ports must be between 1 and 65535")
    if high is not None and high < low:
        raise ValueError("the end of a port range must not be smaller than its start")
    return low, (high if high != low else None)


def _public_rule(rule: dict) -> dict:
    keys = ("id", "scope", "user_id", "username", "dest_ip", "dest_port", "dest_port_end", "dest_domain",
            "action", "note", "created_at")
    return {key: rule.get(key) for key in keys}


class _AccessLogFilter(logging.Filter):
    """
    Keeps the server terminal readable: every open dashboard tab polls
    /api/live once a second, which would otherwise print one access-log line
    per poll. Page loads, form posts (admin actions) and errors still show.
    """

    _NOISY = ('"GET /api/', '"GET /static/', '"GET /favicon')

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        return not any(marker in message for marker in self._NOISY)


def configure_request_logging(mode: str = None) -> None:
    """VPN_WEB_ACCESS_LOG: all = werkzeug default, actions = hide polling (default), off = errors only."""
    mode = (mode or config.WEB_ACCESS_LOG).strip().lower()
    logger = logging.getLogger("werkzeug")
    if mode == "off":
        logger.setLevel(logging.ERROR)
    elif mode != "all" and not any(isinstance(item, _AccessLogFilter) for item in logger.filters):
        logger.addFilter(_AccessLogFilter())
    try:  # the server prints its own banner; drop Flask's " * Serving Flask app" lines
        import flask.cli
        flask.cli.show_server_banner = lambda *args, **kwargs: None
    except (ImportError, AttributeError):
        pass


def create_app(vpn_server=None) -> Flask:
    _ensure_secret()
    app = Flask(__name__)
    app.secret_key = config.JWT_SECRET_KEY
    app.config["CSRF_ENABLED"] = True
    app.config["JSON_SORT_KEYS"] = False
    login_guard = auth_guard.FailureTracker()

    app.jinja_env.filters["filesize"] = _format_bytes
    app.jinja_env.filters["rate"] = _format_rate
    app.jinja_env.filters["duration"] = _format_duration
    app.jinja_env.filters["iso"] = _iso
    app.jinja_env.filters["hue"] = _hue
    app.jinja_env.filters["initials"] = _initials

    @app.context_processor
    def inject_globals():
        user = getattr(g, "user", None)
        return {
            "is_admin": bool(user and user["role"] == "admin"),
            "app_version": __version__,
            "app_codename": CODENAME,
            "protocol_version": PROTOCOL_VERSION,
            "csrf_token": webapp_auth.csrf_token,
            "live_mode": vpn_server is not None,
            "server_endpoint": f"{config.SERVER_IP}:{config.SERVER_PORT}",
            "cipher_suite": config.CIPHER_SUITE,
            "auth_max_failures": config.AUTH_MAX_FAILURES,
        }

    # --- cross-cutting protections ------------------------------------------------------

    @app.before_request
    def csrf_protect():
        if request.method != "POST" or not app.config.get("CSRF_ENABLED", True) or request.endpoint == "login":
            return None
        candidate = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if webapp_auth.csrf_valid(candidate):
            return None
        if webapp_auth.wants_json():
            return jsonify(error="invalid or missing CSRF token"), 400
        flash("That form expired or came from another site - please try again.", "error")
        return redirect(url_for("index"))

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        if not request.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.errorhandler(404)
    def not_found(_error):
        if webapp_auth.wants_json():
            return jsonify(error="not found"), 404
        return render_template("error.html", code=404, title="Lost in the tunnel",
                               message="This page does not exist (or it was routed somewhere else)."), 404

    @app.errorhandler(405)
    def method_not_allowed(_error):
        if webapp_auth.wants_json():
            return jsonify(error="method not allowed"), 405
        return render_template("error.html", code=405, title="Wrong method",
                               message="That action only accepts form submissions."), 405

    # --- authentication ------------------------------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        remember_me = request.form.get("remember_me") == "1"
        client_ip = request.remote_addr or "unknown"

        retry_after = login_guard.retry_after(client_ip)
        if retry_after > 0:
            flash(f"Too many failed attempts - try again in {int(retry_after) + 1} seconds.", "error")
            return render_template("login.html", last_username=username, locked=True), 429

        user = database.verify_credentials(username, password)
        if user is None:
            if login_guard.record_failure(client_ip):
                database.log_event("auth", f"{client_ip} locked out of the panel after repeated failures",
                                   level="alert")
            database.log_event("auth", f"Failed panel login for '{username}' from {client_ip}", level="warn")
            flash("Invalid username or password.", "error")
            return render_template("login.html", last_username=username), 401

        login_guard.record_success(client_ip)
        database.log_event("auth", f"{user['username']} signed in to the panel", user_id=user["id"],
                           actor=user["username"])
        token = webapp_auth.create_token(user, remember_me)
        response = redirect(url_for("admin_overview" if user["role"] == "admin" else "portal"))
        response.set_cookie(
            config.JWT_COOKIE_NAME, token, httponly=True, samesite="Lax",
            max_age=(config.JWT_REMEMBER_ME_DAYS * 86400 if remember_me
                     else config.JWT_NORMAL_SESSION_HOURS * 3600),
        )
        return response

    @app.route("/logout", methods=["GET", "POST"])
    def logout():
        response = redirect(url_for("login"))
        response.delete_cookie(config.JWT_COOKIE_NAME)
        return response

    @app.route("/")
    def index():
        user = webapp_auth.current_user()
        if user is None:
            return redirect(url_for("login"))
        return redirect(url_for("admin_overview" if user["role"] == "admin" else "portal"))

    def _audit(message: str, level: str = "info", user_id: int = None) -> None:
        database.log_event("admin", message, level=level, actor=g.user["username"], user_id=user_id)

    def _live_sessions() -> list:
        if vpn_server is None:
            return []
        return vpn_server.live_snapshot()["sessions"]

    # --- admin: overview ------------------------------------------------------------------------

    @app.route("/admin")
    @webapp_auth.admin_required
    def admin_home():
        return redirect(url_for("admin_overview"))

    @app.route("/admin/overview")
    @webapp_auth.admin_required
    def admin_overview():
        snapshot = vpn_server.live_snapshot() if vpn_server is not None else None
        sessions = snapshot["sessions"] if snapshot else database.list_active_sessions()
        return render_template(
            "admin_overview.html", page_title="Overview", active_nav="overview",
            page_subtitle="Live state of the tunnel, its clients and the control plane",
            counts=database.overview_counts(), summary=database.traffic_summary(hours=24),
            events=database.list_events(limit=14), snapshot=snapshot, sessions=sessions,
        )

    # --- admin: sessions ---------------------------------------------------------------------------

    @app.route("/admin/sessions")
    @webapp_auth.admin_required
    def admin_sessions():
        if vpn_server is not None:
            sessions = _live_sessions()
        else:
            sessions = database.list_active_sessions()
        recent = [s for s in database.list_recent_sessions(limit=16) if s["status"] != "active"][:10]
        return render_template(
            "admin_sessions.html", page_title="Active Sessions", active_nav="sessions",
            page_subtitle=f"{len(sessions)} client(s) currently connected",
            sessions=sessions, recent=recent, live=vpn_server is not None,
        )

    @app.route("/admin/sessions/<int:session_id>/kick", methods=["POST"])
    @webapp_auth.admin_required
    def admin_kick_session(session_id):
        kicked = vpn_server.kick_session(session_id, reason=f"Kicked by admin '{g.user['username']}'") if vpn_server else False
        if kicked:
            _audit(f"Kicked session #{session_id}", level="warn")
        flash("Session disconnected." if kicked else "That session was no longer active.",
              "success" if kicked else "error")
        return redirect(request.form.get("next") or url_for("admin_sessions"))

    # --- admin: traffic ----------------------------------------------------------------------------

    def _traffic_filters() -> dict:
        protocol = request.args.get("protocol") or None
        status = request.args.get("status") if request.args.get("status") in ("allowed", "blocked") else None
        return {
            "user_id": request.args.get("user", type=int),
            "search": (request.args.get("q") or "").strip() or None,
            "protocol": protocol,
            "status": status,
        }

    @app.route("/admin/traffic")
    @webapp_auth.admin_required
    def admin_traffic():
        filters = _traffic_filters()
        page = max(1, request.args.get("page", default=1, type=int))
        total = database.count_traffic_log(**filters)
        entries = database.list_traffic_log(limit=_TRAFFIC_PAGE_SIZE, offset=(page - 1) * _TRAFFIC_PAGE_SIZE, **filters)
        pages = max(1, (total + _TRAFFIC_PAGE_SIZE - 1) // _TRAFFIC_PAGE_SIZE)
        return render_template(
            "admin_traffic.html", page_title="Traffic Log", active_nav="traffic",
            page_subtitle=f"{total} flow(s) recorded, including destinations blocked by the firewall",
            entries=entries, total=total, page=page, pages=pages, filters=filters,
            users=database.list_users(), summary=database.traffic_summary(hours=24),
        )

    @app.route("/admin/traffic.csv")
    @webapp_auth.admin_required
    def admin_traffic_csv():
        entries = database.list_traffic_log(limit=5000, **_traffic_filters())
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "timestamp_utc", "user", "destination_ip", "domain", "port", "protocol", "verdict"])
        for entry in entries:
            writer.writerow([entry["id"], entry["timestamp"], entry["username"], entry["dest_ip"], entry["domain"] or "",
                             entry["dest_port"] or "", entry["protocol"] or "", "blocked" if entry["blocked"] else "allowed"])
        return Response(buffer.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=traffic-log.csv"})

    # --- admin: users --------------------------------------------------------------------------------

    @app.route("/admin/users")
    @webapp_auth.admin_required
    def admin_users():
        users = database.list_users()
        live_by_user = {}
        for session in _live_sessions():
            live_by_user.setdefault(session["user_id"], []).append(session)
        return render_template(
            "admin_users.html", page_title="Users", active_nav="users",
            page_subtitle=f"{len(users)} account(s) registered",
            users=users, live_by_user=live_by_user, default_rate_kbps=config.DEFAULT_RATE_LIMIT_BPS // 1024,
        )

    @app.route("/admin/users/create", methods=["POST"])
    @webapp_auth.admin_required
    def admin_create_user():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "user")
        quota_gb = request.form.get("quota_gb", type=float)
        quota_bytes = int(quota_gb * 1024 ** 3) if quota_gb else config.DEFAULT_QUOTA_BYTES
        if role == "admin" and not request.form.get("quota_gb"):
            quota_bytes = 0
        rate_kbps = request.form.get("rate_kbps", type=float)
        rate_bps = config.DEFAULT_RATE_LIMIT_BPS if rate_kbps is None else (int(rate_kbps * 1024) if rate_kbps > 0 else None)

        if not username or not password:
            flash("Username and password are required.", "error")
        elif not _USERNAME_PATTERN.match(username):
            flash("Usernames are 3-32 characters: letters, digits, '.', '_' or '-'.", "error")
        elif role not in ("user", "admin"):
            flash("Unknown role.", "error")
        else:
            try:
                user_id = database.create_user(username, password, role=role, quota_total_bytes=quota_bytes,
                                               rate_limit_bps=rate_bps)
                _audit(f"Created {role} '{username}'", level="success", user_id=user_id)
                flash(f"User '{username}' created.", "success")
            except Exception:
                flash(f"Couldn't create the user — '{username}' probably already exists.", "error")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/status", methods=["POST"])
    @webapp_auth.admin_required
    def admin_set_user_status(user_id):
        status = request.form.get("status")
        target = database.get_user_by_id(user_id)
        if target is None:
            flash("User not found.", "error")
        elif status in ("active", "blocked"):
            if status == "blocked" and target["id"] == g.user["id"]:
                flash("You cannot block your own account.", "error")
                return redirect(url_for("admin_users"))
            database.set_user_status(user_id, status)
            dropped = 0
            if status == "blocked" and vpn_server is not None:
                dropped = vpn_server.kick_user_sessions(user_id, "Account blocked by administrator", close_reason="blocked")
            _audit(f"{'Blocked' if status == 'blocked' else 'Unblocked'} '{target['username']}'",
                   level="warn" if status == "blocked" else "info", user_id=user_id)
            suffix = f" {dropped} live session(s) were disconnected." if dropped else ""
            flash(f"User status updated.{suffix}", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/quota", methods=["POST"])
    @webapp_auth.admin_required
    def admin_add_quota(user_id):
        extra_gb = request.form.get("extra_gb", type=float) or 0
        target = database.get_user_by_id(user_id)
        if target is not None and extra_gb > 0:
            database.add_quota(user_id, int(extra_gb * 1024 ** 3))
            _audit(f"Added {extra_gb:g} GB to '{target['username']}'", level="success", user_id=user_id)
            flash(f"Added {extra_gb:g} GB to the quota.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/rate-limit", methods=["POST"])
    @webapp_auth.admin_required
    def admin_set_rate_limit(user_id):
        kbps = request.form.get("kbps", type=float)
        rate_bps = int(kbps * 1024) if kbps and kbps > 0 else None
        target = database.get_user_by_id(user_id)
        database.set_rate_limit(user_id, rate_bps)
        updated = vpn_server.update_rate_limit_for_user(user_id, rate_bps) if vpn_server else 0
        if target is not None:
            _audit(f"Rate limit of '{target['username']}' set to "
                   f"{_format_rate(rate_bps) if rate_bps else 'unlimited'}", user_id=user_id)
        suffix = f" ({updated} active session(s) updated immediately)" if updated else ""
        flash("Rate limit saved" + suffix + ".", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/password", methods=["POST"])
    @webapp_auth.admin_required
    def admin_reset_password(user_id):
        new_password = request.form.get("new_password", "")
        target = database.get_user_by_id(user_id)
        if target is None:
            flash("User not found.", "error")
        elif len(new_password) < 6:
            flash("Password must be at least 6 characters.", "error")
        else:
            database.set_password(user_id, new_password)
            _audit(f"Reset the password of '{target['username']}'", level="warn", user_id=user_id)
            flash(f"Password reset for '{target['username']}'.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @webapp_auth.admin_required
    def admin_delete_user(user_id):
        target = database.get_user_by_id(user_id)
        if target is None:
            flash("User not found.", "error")
        elif target["id"] == g.user["id"]:
            flash("You cannot delete the account you are signed in with.", "error")
        else:
            if vpn_server is not None:
                vpn_server.kick_user_sessions(user_id, "Account deleted by administrator", close_reason="blocked")
            database.delete_user(user_id)
            _audit(f"Deleted user '{target['username']}'", level="alert")
            flash(f"User '{target['username']}' deleted.", "success")
        return redirect(url_for("admin_users"))

    # --- admin: firewall --------------------------------------------------------------------------------

    @app.route("/admin/firewall")
    @webapp_auth.admin_required
    def admin_firewall():
        rules = database.list_firewall_rules()
        return render_template(
            "admin_firewall.html", page_title="Firewall", active_nav="firewall",
            page_subtitle="Per-user rules are evaluated before global ones · first match wins · default accept",
            rules=rules, users=database.list_users(),
            global_rules=sorted([r for r in rules if r["scope"] == "global"], key=lambda r: r["id"]),
            user_rules=sorted([r for r in rules if r["scope"] == "user"], key=lambda r: r["id"]),
        )

    @app.route("/admin/firewall/create", methods=["POST"])
    @webapp_auth.admin_required
    def admin_create_firewall_rule():
        scope = request.form.get("scope", "global")
        action = request.form.get("action", "block")
        dest_ip = request.form.get("dest_ip", "").strip() or None
        dest_domain = request.form.get("dest_domain", "").strip().lower() or None
        note = request.form.get("note", "").strip()[:120] or None
        user_id = request.form.get("user_id", type=int) if scope == "user" else None
        try:
            port_field = request.form.get("dest_port", "")
            dest_port, dest_port_end = _parse_ports(str(port_field))
            if dest_ip:
                ipaddress.ip_network(dest_ip, strict=False)
            if dest_domain and not _DOMAIN_PATTERN.match(dest_domain):
                raise ValueError("that does not look like a domain name")
        except ValueError as exc:
            flash(f"Invalid rule: {exc}.", "error")
            return redirect(url_for("admin_firewall"))

        if scope not in ("global", "user") or action not in ("block", "accept"):
            flash("Invalid scope or action.", "error")
        elif not dest_ip and dest_port is None and not dest_domain:
            flash("Specify at least a destination IP / network, a port or a domain.", "error")
        elif scope == "user" and not user_id:
            flash("Pick a user for a user-scoped rule.", "error")
        else:
            rule_id = database.add_firewall_rule(scope, action, user_id=user_id, dest_ip=dest_ip,
                                                 dest_port=dest_port, dest_domain=dest_domain,
                                                 dest_port_end=dest_port_end, note=note)
            target = " ".join(filter(None, [dest_domain, dest_ip,
                                            f"port {dest_port}" + (f"-{dest_port_end}" if dest_port_end else "")
                                            if dest_port else None]))
            _audit(f"Firewall rule #{rule_id}: {action.upper()} {target} ({scope})",
                   level="warn" if action == "block" else "info")
            flash("Firewall rule added — active immediately.", "success")
        return redirect(url_for("admin_firewall"))

    @app.route("/admin/firewall/<int:rule_id>/delete", methods=["POST"])
    @webapp_auth.admin_required
    def admin_delete_firewall_rule(rule_id):
        database.delete_firewall_rule(rule_id)
        _audit(f"Deleted firewall rule #{rule_id}")
        flash("Rule deleted.", "success")
        return redirect(url_for("admin_firewall"))

    # --- admin: activity -------------------------------------------------------------------------------------

    @app.route("/admin/activity")
    @webapp_auth.admin_required
    def admin_events():
        return render_template(
            "admin_events.html", page_title="Activity", active_nav="activity",
            page_subtitle="Audit trail of connections, security events and admin actions",
            events=database.list_events(limit=250),
        )

    # --- user portal -------------------------------------------------------------------------------------------

    @app.route("/portal")
    @webapp_auth.login_required
    def portal():
        user = g.user
        sessions = database.list_sessions_for_user(user["id"], limit=15)
        history = database.list_quota_requests(user["id"])
        live = [s for s in _live_sessions() if s["user_id"] == user["id"]]
        return render_template(
            "portal.html", page_title="My Account", page_subtitle=f"Welcome back, {user['username']}",
            active_nav="portal", user=user, sessions=sessions, history=history, live_sessions=live,
        )

    @app.route("/portal/request-quota", methods=["POST"])
    @webapp_auth.login_required
    def portal_request_quota():
        extra_gb = request.form.get("extra_gb", type=float) or 0
        if extra_gb <= 0 or extra_gb > 1000:
            flash("Invalid amount.", "error")
        else:
            database.create_quota_request(g.user["id"], int(extra_gb * 1024 ** 3))
            database.log_event("quota", f"{g.user['username']} added a {extra_gb:g} GB data pack",
                               level="success", actor=g.user["username"], user_id=g.user["id"])
            flash(f"Requested {extra_gb:g} GB — approved immediately.", "success")
        return redirect(url_for("portal"))

    @app.route("/portal/change-password", methods=["POST"])
    @webapp_auth.login_required
    def portal_change_password():
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if database.verify_credentials(g.user["username"], current_password) is None:
            flash("Current password is incorrect.", "error")
        elif len(new_password) < 6:
            flash("New password must be at least 6 characters.", "error")
        elif new_password != confirm_password:
            flash("New passwords don't match.", "error")
        else:
            database.set_password(g.user["id"], new_password)
            database.log_event("auth", f"{g.user['username']} changed their password",
                               actor=g.user["username"], user_id=g.user["id"])
            flash("Password changed.", "success")
        return redirect(url_for("portal"))

    # --- JSON API ----------------------------------------------------------------------------------------------------

    @app.route("/api/health")
    def api_health():
        sessions = vpn_server.active_sessions() if vpn_server is not None else []
        capacity = config.CLIENT_IP_POOL_END - config.CLIENT_IP_POOL_START + 1
        return jsonify(status="ok" if vpn_server is not None else "standalone", version=__version__,
                       online_clients=len(sessions), capacity=capacity,
                       tun=bool(vpn_server and vpn_server.tun_enabled))

    @app.route("/api/live")
    @webapp_auth.admin_required
    def api_live():
        payload = {"live": vpn_server is not None, "counts": database.overview_counts()}
        if vpn_server is not None:
            payload.update(vpn_server.live_snapshot())
        else:
            payload["sessions"] = database.list_active_sessions()
        after_id = request.args.get("events_after", type=int)
        payload["events"] = database.list_events(limit=20, after_id=after_id) if after_id is not None else []
        return jsonify(payload)

    @app.route("/api/overview")
    @webapp_auth.admin_required
    def api_overview():
        return jsonify(counts=database.overview_counts(), summary=database.traffic_summary(hours=24))

    @app.route("/api/traffic")
    @webapp_auth.admin_required
    def api_traffic():
        after_id = request.args.get("after_id", type=int)
        entries = database.list_traffic_log(limit=100, after_id=after_id, **_traffic_filters())
        return jsonify(entries=entries)

    @app.route("/api/events")
    @webapp_auth.admin_required
    def api_events():
        return jsonify(events=database.list_events(limit=50, after_id=request.args.get("after_id", type=int)))

    @app.route("/api/sessions/<int:session_id>/kick", methods=["POST"])
    @webapp_auth.admin_required
    def api_kick(session_id):
        kicked = vpn_server.kick_session(session_id, reason=f"Kicked by admin '{g.user['username']}'") if vpn_server else False
        if kicked:
            _audit(f"Kicked session #{session_id}", level="warn")
        return jsonify(kicked=kicked), (200 if kicked else 404)

    @app.route("/api/firewall/trace")
    @webapp_auth.admin_required
    def api_firewall_trace():
        user_id = request.args.get("user_id", type=int)
        destination = (request.args.get("dest") or "").strip()
        port = request.args.get("port", type=int)
        if not user_id or not destination:
            return jsonify(error="user_id and dest are required"), 400
        domain = None
        try:
            ipaddress.ip_address(destination)
            dest_ip = destination
        except ValueError:
            domain = destination.lower().rstrip(".")
            try:
                dest_ip = socket.gethostbyname(domain)
            except OSError:
                dest_ip = None
        rules = database.get_applicable_rules(user_id)
        verdict = firewall.evaluate(rules, dest_ip, port, domain)
        steps = []
        for rule in firewall.ordered(rules):
            matched = firewall._rule_matches(rule, dest_ip, port, domain)
            steps.append({"rule": _public_rule(rule), "matched": matched})
            if matched:
                break
        return jsonify(
            destination=destination, resolved_ip=dest_ip, domain=domain, port=port,
            blocked=verdict["blocked"], action=verdict["action"],
            rule=_public_rule(verdict["rule"]) if verdict["rule"] else None,
            steps=steps, chain_length=verdict["chain_length"], applicable_ids=[rule["id"] for rule in rules],
        )

    @app.route("/api/me")
    @webapp_auth.login_required
    def api_me():
        user = database.get_user_by_id(g.user["id"])
        live = [s for s in _live_sessions() if s["user_id"] == user["id"]]
        return jsonify(
            username=user["username"], status=user["status"], quota_total_bytes=user["quota_total_bytes"],
            quota_used_bytes=user["quota_used_bytes"], rate_limit_bps=user["rate_limit_bps"], sessions=live,
        )

    return app


if __name__ == "__main__":
    database.init_db()
    create_app(vpn_server=None).run(host=config.WEB_HOST, port=config.WEB_PORT, debug=False, threaded=True)
