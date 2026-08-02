from flask import Flask, g, redirect, render_template, request, url_for, flash

import config
import database
import webapp_auth


def _format_bytes(num_bytes) -> str:
    if num_bytes is None:
        return "—"
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def create_app(vpn_server=None) -> Flask:
    app = Flask(__name__)
    app.secret_key = config.JWT_SECRET_KEY  # برای امضای کوکی session که flash() ازش استفاده می‌کنه
    app.jinja_env.filters["filesize"] = _format_bytes

    # -----------------------
    # احراز هویت -  ۵.۱ و ۵.۲
    # -----------------------

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        remember_me = request.form.get("remember_me") == "1"

        user = database.verify_credentials(username, password)
        if user is None:
            flash("Invalid username or password.", "error")
            return render_template("login.html", last_username=username), 401

        token = webapp_auth.create_token(user, remember_me)
        response = redirect(url_for("admin_sessions" if user["role"] == "admin" else "portal"))
        response.set_cookie(
            config.JWT_COOKIE_NAME, token, httponly=True, samesite="Lax",
            max_age=(config.JWT_REMEMBER_ME_DAYS * 86400 if remember_me
                     else config.JWT_NORMAL_SESSION_HOURS * 3600),
        )
        return response

    @app.route("/logout")
    def logout():
        response = redirect(url_for("login"))
        response.delete_cookie(config.JWT_COOKIE_NAME)
        return response

    @app.route("/")
    def index():
        user = webapp_auth.current_user()
        if user is None:
            return redirect(url_for("login"))
        return redirect(url_for("admin_sessions" if user["role"] == "admin" else "portal"))

    # --------------
    # پنل ادمین -  ۴
    # --------------

    @app.route("/admin/sessions")
    @webapp_auth.admin_required
    def admin_sessions():
        sessions = database.list_active_sessions()
        return render_template(
            "admin_sessions.html", page_title="Active Sessions",
            page_subtitle=f"{len(sessions)} client(s) currently connected", active_nav="sessions",
            sessions=sessions, live=vpn_server is not None,
        )

    @app.route("/admin/sessions/<int:session_id>/kick", methods=["POST"])
    @webapp_auth.admin_required
    def admin_kick_session(session_id):
        kicked = vpn_server.kick_session(session_id, reason=f"Kicked by admin '{g.user['username']}'") if vpn_server else False
        flash("Session disconnected." if kicked else "That session was no longer active.", "success" if kicked else "error")
        return redirect(url_for("admin_sessions"))

    @app.route("/admin/traffic")
    @webapp_auth.admin_required
    def admin_traffic():
        entries = database.list_traffic_log(limit=300)
        return render_template(
            "admin_traffic.html", page_title="Traffic Log",
            page_subtitle="Most recent 300 records, including destinations blocked by the firewall",
            active_nav="traffic", entries=entries,
        )

    @app.route("/admin/users")
    @webapp_auth.admin_required
    def admin_users():
        users = database.list_users()
        return render_template(
            "admin_users.html", page_title="Users", page_subtitle=f"{len(users)} account(s) registered",
            active_nav="users", users=users,
        )

    @app.route("/admin/users/create", methods=["POST"])
    @webapp_auth.admin_required
    def admin_create_user():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "user")
        quota_gb = request.form.get("quota_gb", type=float)
        quota_bytes = int(quota_gb * 1024 ** 3) if quota_gb else config.DEFAULT_QUOTA_BYTES

        if not username or not password:
            flash("Username and password are required.", "error")
        else:
            try:
                database.create_user(username, password, role=role, quota_total_bytes=quota_bytes,
                                      rate_limit_bps=config.DEFAULT_RATE_LIMIT_BPS)
                flash(f"User '{username}' created.", "success")
            except Exception:
                flash(f"Couldn't create the user — '{username}' probably already exists.", "error")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/status", methods=["POST"])
    @webapp_auth.admin_required
    def admin_set_user_status(user_id):
        status = request.form.get("status")
        if status in ("active", "blocked"):
            database.set_user_status(user_id, status)
            flash("User status updated.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/quota", methods=["POST"])
    @webapp_auth.admin_required
    def admin_add_quota(user_id):
        extra_gb = request.form.get("extra_gb", type=float) or 0
        if extra_gb > 0:
            database.add_quota(user_id, int(extra_gb * 1024 ** 3))
            flash(f"Added {extra_gb:g} GB to the quota.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/rate-limit", methods=["POST"])
    @webapp_auth.admin_required
    def admin_set_rate_limit(user_id):
        kbps = request.form.get("kbps", type=float)
        rate_bps = int(kbps * 1024) if kbps and kbps > 0 else None
        database.set_rate_limit(user_id, rate_bps)
        updated = vpn_server.update_rate_limit_for_user(user_id, rate_bps) if vpn_server else 0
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
            flash(f"Password reset for '{target['username']}'.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/firewall")
    @webapp_auth.admin_required
    def admin_firewall():
        rules = database.list_firewall_rules()
        users = database.list_users()
        return render_template(
            "admin_firewall.html", page_title="Firewall",
            page_subtitle="Rules match on destination IP/port — global or scoped to one user",
            active_nav="firewall", rules=rules, users=users,
        )

    @app.route("/admin/firewall/create", methods=["POST"])
    @webapp_auth.admin_required
    def admin_create_firewall_rule():
        scope = request.form.get("scope", "global")
        action = request.form.get("action", "block")
        dest_ip = request.form.get("dest_ip", "").strip() or None
        dest_port = request.form.get("dest_port", type=int)
        user_id = request.form.get("user_id", type=int) if scope == "user" else None

        if not dest_ip and not dest_port:
            flash("Specify at least a destination IP or port.", "error")
        elif scope == "user" and not user_id:
            flash("Pick a user for a user-scoped rule.", "error")
        else:
            database.add_firewall_rule(scope, action, user_id=user_id, dest_ip=dest_ip, dest_port=dest_port)
            flash("Firewall rule added — active immediately.", "success")
        return redirect(url_for("admin_firewall"))

    @app.route("/admin/firewall/<int:rule_id>/delete", methods=["POST"])
    @webapp_auth.admin_required
    def admin_delete_firewall_rule(rule_id):
        database.delete_firewall_rule(rule_id)
        flash("Rule deleted.", "success")
        return redirect(url_for("admin_firewall"))

    # -----------------
    # پورتال کاربر -  ۵
    # -----------------

    @app.route("/portal")
    @webapp_auth.login_required
    def portal():
        user = g.user
        sessions = database.list_sessions_for_user(user["id"], limit=15)
        history = database.list_quota_requests(user["id"])
        return render_template(
            "portal.html", page_title="My Account", page_subtitle=f"Welcome back, {user['username']}",
            active_nav="portal", user=user, sessions=sessions, history=history,
        )

    @app.route("/portal/request-quota", methods=["POST"])
    @webapp_auth.login_required
    def portal_request_quota():
        extra_gb = request.form.get("extra_gb", type=float) or 0
        if extra_gb <= 0:
            flash("Invalid amount.", "error")
        else:
            database.create_quota_request(g.user["id"], int(extra_gb * 1024 ** 3))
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
            flash("Password changed.", "success")
        return redirect(url_for("portal"))

    return app


if __name__ == "__main__":
    database.init_db()
    create_app(vpn_server=None).run(host=config.WEB_HOST, port=config.WEB_PORT, debug=True)