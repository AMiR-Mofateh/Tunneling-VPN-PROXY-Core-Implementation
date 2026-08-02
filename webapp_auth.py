"""
لایه احراز هویت پنل وب 

این ماژول کاملاً از سرور TCP/TUN اصلی (server.py) جداست؛ کاربر پنل وب با
همون نام‌کاربری/رمزعبورِ جدول users لاگین می‌کنه (بخش ۵.۱: "اطلاعات ورود
باید با همان دیتابیس کاربران... اعتبارسنجی شود")، ولی نشستش یک JWT توی
کوکی HttpOnly هست، نه یک Socket بازِ تونل VPN.

دو حالت انقضا 
  - عادی: حداکثر ۲۴ ساعت
  - مرا به خاطر بسپار: حداکثر ۳۰ روز
"""

import functools
from datetime import datetime, timedelta, timezone

import jwt
from flask import g, redirect, request, url_for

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
    }
    return jwt.encode(payload, config.JWT_SECRET_KEY, algorithm=config.JWT_ALGORITHM)

def _decode_token(token: str):
    try:
        return jwt.decode(token, config.JWT_SECRET_KEY, algorithms=[config.JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None

def current_user():
    """
    توکن رو از کوکی می‌خونه و امضا/انقضاش رو چک می‌کنه (بدون دیتابیس)،
    اما به‌جای اینکه به 
    username/role
    ذخیره‌شده توی خودِ توکن اعتماد کنه،
    وضعیتِ همین‌الانِ کاربر رو تازه از دیتابیس می‌خونه
    دلیلش: اگه ادمین
    وسط کار کاربری رو بلاک/آنبلاک کنه یا نقشش عوض بشه، باید همون درخواست
    بعدی اثر بگیره - نه اینکه تا انقضای توکن (که می‌تونه تا ۳۰ روز باشه)
    صبر کنیم
    """
    token = request.cookies.get(config.JWT_COOKIE_NAME)
    if not token:
        return None
    payload = _decode_token(token)
    if payload is None:
        return None
    return database.get_user_by_id(payload["user_id"])


def login_required(view):
    """هر کاربر معتبر (هر نقشی) اجازه‌ی عبور داره - برای صفحات پورتال کاربر"""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return redirect(url_for("login"))
        g.user = user
        return view(*args, **kwargs)
    return wrapped

def admin_required(view):
    """فقط role == 'admin' اجازه‌ی عبور داره - برای صفحات پنل مدیریت"""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return redirect(url_for("login"))
        if user["role"] != "admin":
            return redirect(url_for("portal"))
        g.user = user
        return view(*args, **kwargs)
    return wrapped