"""
لایه دسترسی به داده (Data Access Layer)

نکته درباره Concurrency:
سرور 
VPN
(چند ترد، یکی به‌ازای هر کلاینت) و پنل وب 
Flask
(که خودش هم چندتردی کار می‌کنه) هم‌زمان به همین فایل دیتابیس دسترسی دارن. چون یک
Connection
از 
sqlite3
پیش‌فرض بین تردهای مختلف قابل اشتراک‌گذاری نیست
اینجا برای هر عملیات یک 
Connection
کوتاه‌عمر جدید باز و بسته می‌شه
(تابع _connect) و با فعال‌سازی 
WAL
خواندن‌های هم‌زمان نوشتن رو بلاک
نمی‌کنن

قرارداد سهمیه: quota_total_bytes == 0 یعنی «بدون محدودیت» (برای ادمین).
"""

import contextlib
import hashlib
import hmac
import os
import sqlite3

import config


# ==============================
# اتصال به دیتابیس و ساخت اسکیما
# ==============================

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin')),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'blocked', 'exhausted')),
    quota_total_bytes INTEGER NOT NULL DEFAULT 0,
    quota_used_bytes INTEGER NOT NULL DEFAULT 0,
    rate_limit_bps INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mode TEXT NOT NULL DEFAULT 'tun' CHECK(mode IN ('tun', 'proxy')),
    client_addr TEXT,
    virtual_ip TEXT,
    start_time TEXT NOT NULL DEFAULT (datetime('now')),
    end_time TEXT,
    bytes_up INTEGER NOT NULL DEFAULT 0,
    bytes_down INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'closed', 'kicked'))
);

CREATE TABLE IF NOT EXISTS traffic_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    dest_ip TEXT NOT NULL,
    dest_port INTEGER,
    protocol TEXT,
    domain TEXT,
    blocked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS firewall_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL CHECK(scope IN ('global', 'user')),
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    dest_ip TEXT,
    dest_port INTEGER,
    action TEXT NOT NULL CHECK(action IN ('block', 'accept')),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS quota_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_bytes INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'approved',
    timestamp TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_traffic_user ON traffic_log(user_id);
CREATE INDEX IF NOT EXISTS idx_traffic_session ON traffic_log(session_id);
CREATE INDEX IF NOT EXISTS idx_firewall_user ON firewall_rules(user_id);
"""


@contextlib.contextmanager
def _connect():
    """
    باز کردن یک اتصال کوتاه‌عمر به دیتابیس. هر بار صدا زده بشه یک
    Connection تازه می‌سازه و در پایان (چه موفق چه با خطا) می‌بندش.
    موفقیت‌آمیز بودن یعنی commit، خطا یعنی close بدون commit (که خودش
    باعث rollback ضمنی می‌شه) - همون رفتار اتمیکی که برای یک ردیف
    عملیات دیتابیسی می‌خوایم.
    """
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # WAL
    # باعث می‌شه خواندن‌های هم‌زمان، نوشتن رو بلاک نکنن (تداخل کمتر
    # بین ترد سرور 
    # VPN
    # و ترد پنل وب روی یک فایل دیتابیس مشترک)
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    """ساخت جداول (در صورت نبود) و تزریق کاربرهای پیش‌فرض"""
    with _connect() as conn:
        conn.executescript(_SCHEMA)

    _seed_default_users()


def _seed_default_users() -> None:
    """اگر دیتابیس تازه ساخته شده، یک کاربر ادمین و یک کاربر عادی پیش‌فرض می‌سازه"""
    if get_user_by_username(config.DEFAULT_ADMIN_USERNAME) is None:
        create_user(
            config.DEFAULT_ADMIN_USERNAME,
            config.DEFAULT_ADMIN_PASSWORD,
            role="admin",
            quota_total_bytes=0,  #  یعنی بدون محدودیت حجمی
            rate_limit_bps=None,
        )
        print(f"[DB] Default admin user created: '{config.DEFAULT_ADMIN_USERNAME}' "
              f"(change this password after your first login)")

    if get_user_by_username(config.CLIENT_USERNAME) is None:
        create_user(
            config.CLIENT_USERNAME,
            config.CLIENT_PASSWORD,
            role="user",
            quota_total_bytes=config.DEFAULT_QUOTA_BYTES,
            rate_limit_bps=config.DEFAULT_RATE_LIMIT_BPS,
        )
        print(f"[DB] Default user account created: '{config.CLIENT_USERNAME}'")


# =========================
# هش کردن و بررسی رمز عبور
# =========================

_PBKDF2_ITERATIONS = 200_000


def _hash_password(password: str, salt_hex: str = None) -> tuple:
    """
    هش PBKDF2-HMAC-SHA256 با salt تصادفی (یا salt داده‌شده، برای بررسی رمز).
    خروجی: (hash_hex, salt_hex)
    """
    salt_hex = salt_hex or os.urandom(16).hex()
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), _PBKDF2_ITERATIONS
    )
    return derived.hex(), salt_hex


def _verify_password(password: str, password_hash: str, password_salt: str) -> bool:
    candidate_hash, _ = _hash_password(password, password_salt)
    # hmac.compare_digest به‌جای == : جلوی Timing Attack روی مقایسه هش رو می‌گیره
    return hmac.compare_digest(candidate_hash, password_hash)


# ============
# کاربران (Users)
# ============

def create_user(username: str, password: str, role: str = "user",
                 quota_total_bytes: int = None, rate_limit_bps: int = None) -> int:
    """ساخت کاربر جدید، در صورت تکراری بودن نام کاربری، 
    sqlite3.IntegrityError raise
    می‌شه"""
    password_hash, password_salt = _hash_password(password)
    if quota_total_bytes is None:
        quota_total_bytes = config.DEFAULT_QUOTA_BYTES

    with _connect() as conn:
        cursor = conn.execute(
            """INSERT INTO users (username, password_hash, password_salt, role,
                                   quota_total_bytes, rate_limit_bps)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (username, password_hash, password_salt, role, quota_total_bytes, rate_limit_bps),
        )
        return cursor.lastrowid


def get_user_by_username(username: str):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def list_users():
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY username").fetchall()
        return [dict(row) for row in rows]


def verify_credentials(username: str, password: str):
    """
    بررسی نام‌کاربری/رمزعبور 
    (Authentication خالص)
    در صورت معتبر بودن
    رکورد کاربر برمی‌گرده، وگرنه 
    None
    
    بررسی سطح‌دسترسی 
    (Authorization - بلاک/اتمام سهمیه)
    اینجا
    انجام نمی‌شه؛ چون پیام خطای متفاوتی برای هرکدوم لازمه، اون تصمیم به
    عهده server.py هست
    """
    user = get_user_by_username(username)
    if user is None:
        return None
    if not _verify_password(password, user["password_hash"], user["password_salt"]):
        return None
    return user


def set_user_status(user_id: int, status: str) -> None:
    with _connect() as conn:
        conn.execute("UPDATE users SET status = ? WHERE id = ?", (status, user_id))


def set_password(user_id: int, new_password: str) -> None:
    """تغییر رمز عبور یک کاربر - مثلاً برای عوض کردن رمز پیش‌فرض ادمین بعد از اولین ورود"""
    password_hash, password_salt = _hash_password(new_password)
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?",
            (password_hash, password_salt, user_id),
        )


def set_rate_limit(user_id: int, rate_limit_bps) -> None:
    """rate_limit_bps می‌تونه None باشه (یعنی نامحدود)"""
    with _connect() as conn:
        conn.execute("UPDATE users SET rate_limit_bps = ? WHERE id = ?", (rate_limit_bps, user_id))


def add_quota(user_id: int, extra_bytes: int) -> None:
    """
    افزایش سهمیه کل کاربر ( ۵.۴: شبیه‌سازی خرید). اگه کاربر قبلاً به
    خاطر اتمام حجم exhausted شده بود و این افزایش کافیه، دوباره active می‌شه
    تا بدون نیاز به تغییر تنظیمات کلاینت بتونه وصل بشه.
    """
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET quota_total_bytes = quota_total_bytes + ? WHERE id = ?",
            (extra_bytes, user_id),
        )
        conn.execute(
            """UPDATE users SET status = 'active'
               WHERE id = ? AND status = 'exhausted' AND quota_used_bytes < quota_total_bytes""",
            (user_id,),
        )


def increment_usage(user_id: int, bytes_up: int, bytes_down: int) -> str:
    """
    اضافه کردن حجم مصرفی به شمارنده‌ی کاربر (مجموع آپلود+دانلود ).
    اگه با این افزایش از سهمیه رد بشه، وضعیت کاربر 
    exhausted
    می‌شه
    خروجی وضعیت به‌روز کاربر رو برمی‌گردونه تا server.py بلافاصله تصمیم
    بگیره که اتصال رو قطع  کنه یا نه.
    """
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET quota_used_bytes = quota_used_bytes + ? WHERE id = ?",
            (bytes_up + bytes_down, user_id),
        )
        row = conn.execute(
            "SELECT status, quota_used_bytes, quota_total_bytes FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

        if (row["quota_total_bytes"] > 0
                and row["quota_used_bytes"] >= row["quota_total_bytes"]
                and row["status"] == "active"):
            conn.execute("UPDATE users SET status = 'exhausted' WHERE id = ?", (user_id,))
            return "exhausted"
        return row["status"]


# ============
# نشست‌ها (Sessions)
# ============

def create_session(user_id: int, mode: str, client_addr: str, virtual_ip: str = None) -> int:
    with _connect() as conn:
        cursor = conn.execute(
            """INSERT INTO sessions (user_id, mode, client_addr, virtual_ip)
               VALUES (?, ?, ?, ?)""",
            (user_id, mode, client_addr, virtual_ip),
        )
        return cursor.lastrowid


def close_session(session_id: int, status: str = "closed") -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE sessions SET status = ?, end_time = datetime('now') WHERE id = ?",
            (status, session_id),
        )


def update_session_bytes(session_id: int, bytes_up: int, bytes_down: int) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE sessions SET bytes_up = bytes_up + ?, bytes_down = bytes_down + ? WHERE id = ?",
            (bytes_up, bytes_down, session_id),
        )


def list_active_sessions():
    """برای صفحه‌ی «نشست‌های فعال» پنل ادمین ( ۴.۳)"""
    with _connect() as conn:
        rows = conn.execute(
            """SELECT sessions.*, users.username FROM sessions
               JOIN users ON users.id = sessions.user_id
               WHERE sessions.status = 'active'
               ORDER BY sessions.start_time DESC"""
        ).fetchall()
        return [dict(row) for row in rows]


def list_sessions_for_user(user_id: int, limit: int = 50):
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM sessions WHERE user_id = ? ORDER BY start_time DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
        return [dict(row) for row in rows]


# ============
# تاریخچه ترافیک (Traffic Log) -  ۴.۱
# ============

def log_traffic(user_id: int, session_id, dest_ip: str, dest_port, protocol: str,
                 domain: str = None, blocked: bool = False) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO traffic_log (session_id, user_id, dest_ip, dest_port,
                                          protocol, domain, blocked)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, user_id, dest_ip, dest_port, protocol, domain, int(blocked)),
        )


def list_traffic_log(user_id: int = None, limit: int = 200):
    query = ("SELECT traffic_log.*, users.username FROM traffic_log "
             "JOIN users ON users.id = traffic_log.user_id")
    params = ()
    if user_id is not None:
        query += " WHERE traffic_log.user_id = ?"
        params = (user_id,)
    query += " ORDER BY traffic_log.timestamp DESC LIMIT ?"
    params += (limit,)

    with _connect() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


# ============
# قوانین فایروال (Firewall Rules) -  ۶
# ============

def add_firewall_rule(scope: str, action: str, user_id: int = None,
                       dest_ip: str = None, dest_port: int = None) -> int:
    with _connect() as conn:
        cursor = conn.execute(
            """INSERT INTO firewall_rules (scope, user_id, dest_ip, dest_port, action)
               VALUES (?, ?, ?, ?, ?)""",
            (scope, user_id, dest_ip, dest_port, action),
        )
        return cursor.lastrowid


def delete_firewall_rule(rule_id: int) -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM firewall_rules WHERE id = ?", (rule_id,))


def list_firewall_rules():
    """همه‌ی قوانین، برای جدول پنل ادمین"""
    with _connect() as conn:
        rows = conn.execute(
            """SELECT firewall_rules.*, users.username FROM firewall_rules
               LEFT JOIN users ON users.id = firewall_rules.user_id
               ORDER BY firewall_rules.id DESC"""
        ).fetchall()
        return [dict(row) for row in rows]


def get_applicable_rules(user_id: int):
    """قوانین قابل‌اعمال روی یک کلاینت خاص: قوانین 
    global
    + قوانین اختصاصی همون کاربر"""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM firewall_rules WHERE scope = 'global' OR user_id = ? ORDER BY id",
            (user_id,),
        ).fetchall()
        return [dict(row) for row in rows]


# ============
# درخواست افزایش سهمیه (Quota Requests) -  ۵.۴
# ============

def create_quota_request(user_id: int, requested_bytes: int) -> int:
    """  خرید فقط یک شبیه‌سازیه: درخواست بلافاصله 
    approve
    و به سهمیه اضافه می‌شه"""
    with _connect() as conn:
        cursor = conn.execute(
            "INSERT INTO quota_requests (user_id, requested_bytes, status) VALUES (?, ?, 'approved')",
            (user_id, requested_bytes),
        )
        request_id = cursor.lastrowid

    add_quota(user_id, requested_bytes)
    return request_id


def list_quota_requests(user_id: int):
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM quota_requests WHERE user_id = ? ORDER BY timestamp DESC",
            (user_id,),
        ).fetchall()
        return [dict(row) for row in rows]


if __name__ == "__main__":
    # اجرای مستقیم این فایل 
    # (python3 database.py)
    # فقط دیتابیس رو  می‌سازه 
    # بدون بالا آوردن سرور - برای تست دستی دیتابیس 
    init_db()
    print(f"[DB] Database ready at '{config.DB_PATH}'")
    print(f"[DB] Users: {[u['username'] + ':' + u['role'] for u in list_users()]}")
