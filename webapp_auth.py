"""
لایه احراز هویت پنل وب

این ماژول کاملاً از سرور TCP/TUN اصلی (server.py) جداست؛ کاربر پنل وب با
همون نام‌کاربری/رمزعبورِ جدول users لاگین می‌کنه، ولی نشستش یک JWT توی
کوکی HttpOnly هست، نه یک Socket بازِ تونل VPN.

دو حالت انقضا
  - عادی: حداکثر ۲۴ ساعت
  - مرا به خاطر بسپار: حداکثر ۳۰ روز

v2: CSRF protection. The token is an HMAC of the session cookie under the
server secret, so it is bound to this login, needs no server-side storage,
and cannot be guessed by another site (which can make the browser *send*
the cookie, but can never *read* it).
"""

import functools
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from flask import g, jsonify, redirect, request, url_for

import config
import database


def create_token(user: dict, remember_me: bool) -> str:
    """ساخت JWT برای کاربر تازه لاگین‌کرده"""
    now = datetime.now(timezone.utc)
    lifetime = (timedelta(days=config.JWT_REMEMBER_ME_DAYS) if remember_me
                else timedelta(hours=config.JWT_NORMAL_SESSION_HOURS))
    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "iat": now,
        "exp": now + lifetime,
        "jti": secrets.token_hex(12),  # unique per login -> unique session cookie and CSRF token
    }
    return jwt.encode(payload, config.JWT_SECRET_KEY, algorithm=config.JWT_ALGORITHM)


def _decode_token(token: str):
    try:
        return jwt.decode(token, config.JWT_SECRET_KEY, algorithms=[config.JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None


def current_user():
    """
    توکن رو از کوکی می‌خونه و امضا/انقضاش رو چک می‌کنه، اما به‌جای اعتماد
    به username/role ذخیره‌شده توی توکن، وضعیتِ همین‌الانِ کاربر رو تازه از
    دیتابیس می‌خونه -- اگه ادمین وسط کار کاربری رو بلاک کنه یا نقشش عوض
    بشه، باید همون درخواست بعدی اثر بگیره.
    """
    token = request.cookies.get(config.JWT_COOKIE_NAME)
    if not token:
        return None
    payload = _decode_token(token)
    if payload is None:
        return None
    return database.get_user_by_id(payload["user_id"])


def csrf_token() -> str:
    token = request.cookies.get(config.JWT_COOKIE_NAME)
    if not token:
        return ""
    digest = hmac.new(config.JWT_SECRET_KEY.encode("utf-8"), b"csrf\x00" + token.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()[:40]


def csrf_valid(candidate) -> bool:
    expected = csrf_token()
    return bool(expected) and isinstance(candidate, str) and hmac.compare_digest(expected, candidate)


def wants_json() -> bool:
    return request.path.startswith("/api/")


def _unauthenticated():
    if wants_json():
        return jsonify(error="authentication required"), 401
    return redirect(url_for("login"))


def login_required(view):
    """هر کاربر معتبر (هر نقشی) اجازه‌ی عبور داره - برای صفحات پورتال کاربر"""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return _unauthenticated()
        g.user = user
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """فقط role == 'admin' اجازه‌ی عبور داره - برای صفحات پنل مدیریت"""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return _unauthenticated()
        if user["role"] != "admin":
            if wants_json():
                return jsonify(error="administrator role required"), 403
            return redirect(url_for("portal"))
        g.user = user
        return view(*args, **kwargs)
    return wrapped
