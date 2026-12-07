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

v2: schema migrations (PRAGMA user_version), an events/audit table for the
dashboard feed, batched usage writes (apply_usage_batch) used by the
in-memory accountant, firewall rules with CIDR / port ranges / domains, and
cleanup of sessions left "active" by a crash.
"""

import contextlib
import hashlib
import hmac
import os
import sqlite3
import threading

import config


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


SCHEMA_VERSION = 2

_EVENTS_TABLE = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    level TEXT NOT NULL DEFAULT 'info',
    category TEXT NOT NULL DEFAULT 'system',
    message TEXT NOT NULL,
    actor TEXT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
)
"""

_V2_COLUMNS = (
    ("sessions", "close_reason", "TEXT"),
    ("sessions", "cipher", "TEXT"),
    ("users", "last_seen_at", "TEXT"),
    ("firewall_rules", "dest_domain", "TEXT"),
    ("firewall_rules", "dest_port_end", "INTEGER"),
    ("firewall_rules", "note", "TEXT"),
)

_V2_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_traffic_time ON traffic_log(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status)",
    "CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp)",
)

_rules_version = 0
_rules_version_lock = threading.Lock()


@contextlib.contextmanager
def _connect():
    """
    باز کردن یک اتصال کوتاه‌عمر به دیتابیس. هر بار صدا زده بشه یک
    Connection تازه می‌سازه و در پایان (چه موفق چه با خطا) می‌بندش.
    موفقیت‌آمیز بودن یعنی commit، خطا یعنی close بدون commit (rollback ضمنی).
    WAL یک‌بار در init_db فعال می‌شه (روی خودِ فایل ماندگاره)، نه در هر اتصال.
    """
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _existing_columns(conn, table: str) -> set:
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}


def _migrate(conn) -> None:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version >= SCHEMA_VERSION:
        return
    for table, column, declaration in _V2_COLUMNS:
        if column not in _existing_columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
    conn.execute(_EVENTS_TABLE)
    for statement in _V2_INDEXES:
        conn.execute(statement)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


def init_db() -> None:
    """ساخت جداول (در صورت نبود)، اجرای Migration های v2 و تزریق کاربرهای پیش‌فرض"""
    with _connect() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(_SCHEMA)
        _migrate(conn)

    _seed_default_users()


def _seed_default_users() -> None:
    """اگر دیتابیس تازه ساخته شده، یک کاربر ادمین و یک کاربر عادی پیش‌فرض می‌سازه"""
    if get_user_by_username(config.DEFAULT_ADMIN_USERNAME) is None:
        create_user(
            config.DEFAULT_ADMIN_USERNAME,
            config.DEFAULT_ADMIN_PASSWORD,
            role="admin",
            quota_total_bytes=0,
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


# --- Users / AAA ------------------------------------------------------------------

_PBKDF2_ITERATIONS = 200_000

# Verifying against a dummy hash when the username does not exist keeps the
# response time identical, so timing cannot reveal which usernames exist.
_DUMMY_SALT = "00" * 16
_dummy_hash_cache = []


def _dummy_hash() -> str:
    if not _dummy_hash_cache:
        _dummy_hash_cache.append(_hash_password("dummy-password", _DUMMY_SALT)[0])
    return _dummy_hash_cache[0]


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
    return hmac.compare_digest(candidate_hash, password_hash)


def create_user(username: str, password: str, role: str = "user",
                quota_total_bytes: int = None, rate_limit_bps: int = None) -> int:
    """ساخت کاربر جدید، در صورت تکراری بودن نام کاربری sqlite3.IntegrityError raise می‌شه"""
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
        rows = conn.execute(
            """SELECT users.*,
                      (SELECT COUNT(*) FROM sessions s WHERE s.user_id = users.id AND s.status = 'active')
                          AS active_sessions,
                      (SELECT COUNT(*) FROM sessions s WHERE s.user_id = users.id) AS total_sessions
               FROM users ORDER BY username"""
        ).fetchall()
        return [dict(row) for row in rows]


def verify_credentials(username: str, password: str):
    """
    بررسی نام‌کاربری/رمزعبور (Authentication خالص). در صورت معتبر بودن رکورد
    کاربر برمی‌گرده، وگرنه None. بررسی سطح‌دسترسی (بلاک/اتمام سهمیه) به عهده
    صدازننده‌ست، چون پیام خطای متفاوتی برای هرکدوم لازمه.
    """
    user = get_user_by_username(username) if isinstance(username, str) else None
    if user is None:
        _verify_password(password or "", _dummy_hash(), _DUMMY_SALT)
        return None
    if not _verify_password(password or "", user["password_hash"], user["password_salt"]):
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


def touch_user(user_id: int) -> None:
    with _connect() as conn:
        conn.execute("UPDATE users SET last_seen_at = datetime('now') WHERE id = ?", (user_id,))


def delete_user(user_id: int) -> None:
    """حذف کاربر (نشست‌ها، لاگ ترافیک و قوانین اختصاصیش هم Cascade حذف می‌شن)"""
    with _connect() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    _bump_rules_version()


def add_quota(user_id: int, extra_bytes: int) -> None:
    """
    افزایش سهمیه کل کاربر (شبیه‌سازی خرید). اگه کاربر قبلاً به خاطر اتمام حجم
    exhausted شده بود و این افزایش کافیه، دوباره active می‌شه.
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
    اضافه کردن حجم مصرفی به شمارنده‌ی کاربر (مجموع آپلود+دانلود). اگه از
    سهمیه رد بشه، وضعیت کاربر exhausted می‌شه. وضعیت به‌روز رو برمی‌گردونه.
    (مسیر داغ سرور در v2 از apply_usage_batch استفاده می‌کنه.)
    """
    states = apply_usage_batch({user_id: bytes_up + bytes_down}, {})
    return states[user_id]["status"] if user_id in states else "active"


def apply_usage_batch(user_deltas: dict, session_deltas: dict, refresh_user_ids=()) -> dict:
    """
    One transaction for a whole accounting flush: add the per-user byte deltas,
    mark users that crossed their quota as exhausted, add per-session byte
    deltas, and return the fresh quota state of every touched/refreshed user:
    {user_id: {"status", "quota_used_bytes", "quota_total_bytes", "rate_limit_bps"}}.
    """
    user_ids = set(user_deltas) | set(refresh_user_ids)
    with _connect() as conn:
        if user_deltas:
            conn.executemany(
                "UPDATE users SET quota_used_bytes = quota_used_bytes + ? WHERE id = ?",
                [(delta, user_id) for user_id, delta in user_deltas.items()],
            )
            conn.executemany(
                """UPDATE users SET status = 'exhausted'
                   WHERE id = ? AND status = 'active' AND quota_total_bytes > 0
                         AND quota_used_bytes >= quota_total_bytes""",
                [(user_id,) for user_id in user_deltas],
            )
        if session_deltas:
            conn.executemany(
                "UPDATE sessions SET bytes_up = bytes_up + ?, bytes_down = bytes_down + ? WHERE id = ?",
                [(up, down, session_id) for session_id, (up, down) in session_deltas.items()],
            )
        if not user_ids:
            return {}
        placeholders = ",".join("?" for _ in user_ids)
        rows = conn.execute(
            f"""SELECT id, status, quota_used_bytes, quota_total_bytes, rate_limit_bps
                FROM users WHERE id IN ({placeholders})""",
            tuple(user_ids),
        ).fetchall()
        return {row["id"]: dict(row) for row in rows}


# --- Sessions -------------------------------------------------------------------------

def create_session(user_id: int, mode: str, client_addr: str, virtual_ip: str = None,
                   cipher: str = None) -> int:
    with _connect() as conn:
        cursor = conn.execute(
            """INSERT INTO sessions (user_id, mode, client_addr, virtual_ip, cipher)
               VALUES (?, ?, ?, ?, ?)""",
            (user_id, mode, client_addr, virtual_ip, cipher),
        )
        return cursor.lastrowid


def close_session(session_id: int, status: str = "closed", reason: str = None) -> None:
    with _connect() as conn:
        conn.execute(
            """UPDATE sessions SET status = ?, end_time = datetime('now'), close_reason = ?
               WHERE id = ?""",
            (status, reason, session_id),
        )


def close_stale_sessions() -> int:
    """
    نشست‌هایی که به‌خاطر کرش/ری‌استارت سرور هنوز 'active' موندن رو می‌بنده
    (در v1 این‌ها برای همیشه در صفحهٔ Active Sessions می‌موندن).
    """
    with _connect() as conn:
        cursor = conn.execute(
            """UPDATE sessions SET status = 'closed', end_time = datetime('now'),
                                   close_reason = 'server_restart'
               WHERE status = 'active'"""
        )
        return cursor.rowcount


def update_session_bytes(session_id: int, bytes_up: int, bytes_down: int) -> None:
    apply_usage_batch({}, {session_id: (bytes_up, bytes_down)})


def list_active_sessions():
    """برای صفحه‌ی «نشست‌های فعال» پنل ادمین"""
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
            "SELECT * FROM sessions WHERE user_id = ? ORDER BY start_time DESC, id DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
        return [dict(row) for row in rows]


def list_recent_sessions(limit: int = 30):
    with _connect() as conn:
        rows = conn.execute(
            """SELECT sessions.*, users.username FROM sessions
               JOIN users ON users.id = sessions.user_id
               ORDER BY sessions.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


# --- Traffic log ------------------------------------------------------------------------

def log_traffic(user_id: int, session_id, dest_ip: str, dest_port, protocol: str,
                domain: str = None, blocked: bool = False) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO traffic_log (session_id, user_id, dest_ip, dest_port,
                                          protocol, domain, blocked)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, user_id, dest_ip, dest_port, protocol, domain, int(blocked)),
        )


def log_traffic_batch(rows: list) -> None:
    """rows: (session_id, user_id, dest_ip, dest_port, protocol, domain, blocked) tuples, one transaction."""
    with _connect() as conn:
        conn.executemany(
            """INSERT INTO traffic_log (session_id, user_id, dest_ip, dest_port, protocol, domain, blocked)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            rows,
        )


def _traffic_filters(user_id=None, search=None, protocol=None, status=None, after_id=None) -> tuple:
    clauses, params = [], []
    if user_id is not None:
        clauses.append("traffic_log.user_id = ?")
        params.append(user_id)
    if search:
        like = f"%{search.strip()}%"
        clauses.append("(traffic_log.dest_ip LIKE ? OR traffic_log.domain LIKE ? OR users.username LIKE ?"
                       " OR CAST(traffic_log.dest_port AS TEXT) = ?)")
        params.extend([like, like, like, search.strip()])
    if protocol:
        clauses.append("traffic_log.protocol = ?")
        params.append(protocol)
    if status == "blocked":
        clauses.append("traffic_log.blocked = 1")
    elif status == "allowed":
        clauses.append("traffic_log.blocked = 0")
    if after_id:
        clauses.append("traffic_log.id > ?")
        params.append(after_id)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def list_traffic_log(user_id: int = None, limit: int = 200, offset: int = 0, search: str = None,
                     protocol: str = None, status: str = None, after_id: int = None):
    where, params = _traffic_filters(user_id, search, protocol, status, after_id)
    query = ("SELECT traffic_log.*, users.username FROM traffic_log "
             "JOIN users ON users.id = traffic_log.user_id" + where +
             " ORDER BY traffic_log.id DESC LIMIT ? OFFSET ?")
    with _connect() as conn:
        rows = conn.execute(query, (*params, limit, offset)).fetchall()
        return [dict(row) for row in rows]


def count_traffic_log(user_id: int = None, search: str = None, protocol: str = None, status: str = None) -> int:
    where, params = _traffic_filters(user_id, search, protocol, status)
    query = ("SELECT COUNT(*) FROM traffic_log JOIN users ON users.id = traffic_log.user_id" + where)
    with _connect() as conn:
        return conn.execute(query, params).fetchone()[0]


def traffic_summary(hours: int = 24, top: int = 8) -> dict:
    """Aggregates for the dashboard: top destinations, protocol mix, flows per hour."""
    since = f"-{int(hours)} hours"
    with _connect() as conn:
        totals = conn.execute(
            """SELECT COUNT(*) AS flows, COALESCE(SUM(blocked), 0) AS blocked
               FROM traffic_log WHERE timestamp >= datetime('now', ?)""",
            (since,),
        ).fetchone()
        destinations = conn.execute(
            """SELECT COALESCE(domain, dest_ip) AS destination, COUNT(*) AS flows,
                      SUM(blocked) AS blocked, MAX(timestamp) AS last_seen
               FROM traffic_log WHERE timestamp >= datetime('now', ?)
               GROUP BY destination ORDER BY flows DESC LIMIT ?""",
            (since, top),
        ).fetchall()
        protocols = conn.execute(
            """SELECT COALESCE(protocol, '?') AS protocol, COUNT(*) AS flows
               FROM traffic_log WHERE timestamp >= datetime('now', ?)
               GROUP BY protocol ORDER BY flows DESC""",
            (since,),
        ).fetchall()
        per_hour = conn.execute(
            """SELECT strftime('%Y-%m-%dT%H:00:00Z', timestamp) AS hour, COUNT(*) AS flows,
                      SUM(blocked) AS blocked
               FROM traffic_log WHERE timestamp >= datetime('now', ?)
               GROUP BY hour ORDER BY hour""",
            (since,),
        ).fetchall()
    return {
        "flows": totals["flows"],
        "blocked": totals["blocked"],
        "top_destinations": [dict(row) for row in destinations],
        "protocols": [dict(row) for row in protocols],
        "per_hour": [dict(row) for row in per_hour],
    }


def overview_counts() -> dict:
    with _connect() as conn:
        users = conn.execute(
            """SELECT COUNT(*) AS total,
                      SUM(status = 'active') AS active,
                      SUM(status = 'blocked') AS blocked,
                      SUM(status = 'exhausted') AS exhausted,
                      COALESCE(SUM(quota_used_bytes), 0) AS used_bytes
               FROM users"""
        ).fetchone()
        sessions = conn.execute(
            """SELECT COUNT(*) AS today,
                      COALESCE(SUM(bytes_up), 0) AS up_today,
                      COALESCE(SUM(bytes_down), 0) AS down_today
               FROM sessions WHERE start_time >= datetime('now', 'start of day')"""
        ).fetchone()
        rules = conn.execute("SELECT COUNT(*) FROM firewall_rules").fetchone()[0]
    return {
        "users": users["total"] or 0,
        "users_active": users["active"] or 0,
        "users_blocked": users["blocked"] or 0,
        "users_exhausted": users["exhausted"] or 0,
        "used_bytes_total": users["used_bytes"] or 0,
        "sessions_today": sessions["today"] or 0,
        "bytes_up_today": sessions["up_today"] or 0,
        "bytes_down_today": sessions["down_today"] or 0,
        "firewall_rules": rules,
    }


# --- Events (audit log / live feed) ---------------------------------------------------------

def log_event(category: str, message: str, level: str = "info", actor: str = None, user_id: int = None) -> None:
    """Best-effort: an audit entry must never break the action it describes."""
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO events (category, message, level, actor, user_id) VALUES (?, ?, ?, ?, ?)",
                (category, message, level, actor, user_id),
            )
    except sqlite3.Error:
        pass


def list_events(limit: int = 50, after_id: int = None):
    with _connect() as conn:
        if after_id:
            rows = conn.execute(
                "SELECT * FROM events WHERE id > ? ORDER BY id DESC LIMIT ?", (after_id, limit)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]


# --- Firewall rules -------------------------------------------------------------------------

def _bump_rules_version() -> None:
    global _rules_version
    with _rules_version_lock:
        _rules_version += 1


def rules_version() -> int:
    """Changes whenever this process edits the rule set (hot-path cache invalidation)."""
    return _rules_version


def add_firewall_rule(scope: str, action: str, user_id: int = None, dest_ip: str = None,
                      dest_port: int = None, dest_domain: str = None, dest_port_end: int = None,
                      note: str = None) -> int:
    with _connect() as conn:
        cursor = conn.execute(
            """INSERT INTO firewall_rules (scope, user_id, dest_ip, dest_port, action,
                                             dest_domain, dest_port_end, note)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (scope, user_id, dest_ip, dest_port, action, dest_domain, dest_port_end, note),
        )
        rule_id = cursor.lastrowid
    _bump_rules_version()
    return rule_id


def delete_firewall_rule(rule_id: int) -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM firewall_rules WHERE id = ?", (rule_id,))
    _bump_rules_version()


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
    """قوانین قابل‌اعمال روی یک کلاینت خاص: قوانین global + قوانین اختصاصی همون کاربر"""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM firewall_rules WHERE scope = 'global' OR user_id = ? ORDER BY id",
            (user_id,),
        ).fetchall()
        return [dict(row) for row in rows]


# --- Quota requests ----------------------------------------------------------------------------

def create_quota_request(user_id: int, requested_bytes: int) -> int:
    """خرید فقط یک شبیه‌سازیه: درخواست بلافاصله approve و به سهمیه اضافه می‌شه"""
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
            "SELECT * FROM quota_requests WHERE user_id = ? ORDER BY timestamp DESC, id DESC",
            (user_id,),
        ).fetchall()
        return [dict(row) for row in rows]


if __name__ == "__main__":
    init_db()
    print(f"[DB] Database ready at '{config.DB_PATH}' (schema v{SCHEMA_VERSION})")
    print(f"[DB] Users: {[u['username'] + ':' + u['role'] for u in list_users()]}")
