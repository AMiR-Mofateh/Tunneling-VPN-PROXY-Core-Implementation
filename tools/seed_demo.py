"""
Fill a database with demo accounts, firewall rules and 24 h of synthetic
history so the panel can be explored (and screenshotted) without a lab.

    VPN_DB_PATH=demo.db python3 tools/seed_demo.py
    VPN_DB_PATH=demo.db python3 server.py        # then run real clients for live data

Everything written here is clearly fake demo history; live sessions, rates
and new traffic entries still come from real clients going through the tunnel.
Never point this at a production database.
"""
import os
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
import database  # noqa: E402

GB = 1024 ** 3
MB = 1024 ** 2

USERS = [
    # username, password, quota GB (0 = unlimited), used GB, rate KB/s (None = unlimited), status
    ("alice", "alice-pass", 10, 3.4, 2048, "active"),
    ("bob", "bob-pass", 5, 4.6, 1024, "active"),
    ("carol", "carol-pass", 2, 2.0, 512, "exhausted"),
    ("dave", "dave-pass", 20, 1.1, None, "active"),
    ("erfan", "erfan-pass", 8, 0.7, 4096, "active"),
    ("mallory", "mallory-pass", 5, 0.2, 256, "blocked"),
]

DESTINATIONS = [
    ("github.com", "140.82.121.4", 443, "TCP"), ("www.wikipedia.org", "185.15.59.224", 443, "TCP"),
    ("api.telegram.org", "149.154.167.220", 443, "TCP"), ("www.digikala.com", "185.188.104.10", 443, "TCP"),
    ("www.aparat.com", "79.175.169.40", 443, "TCP"), ("speed.cloudflare.com", "162.159.140.220", 443, "TCP"),
    ("pypi.org", "151.101.0.223", 443, "TCP"), ("stackoverflow.com", "104.18.32.7", 443, "TCP"),
    ("www.google.com", "142.250.185.68", 443, "TCP"), ("dns.google", "8.8.8.8", 53, "UDP"),
    ("time.cloudflare.com", "162.159.200.1", 123, "UDP"), (None, "1.1.1.1", None, "ICMP"),
    ("ads.doubleclick.net", "142.250.74.98", 443, "TCP"), (None, "203.0.113.25", 25, "TCP"),
]


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def main() -> None:
    database.init_db()
    random.seed(7)
    now = datetime.now(timezone.utc)
    user_ids = {}
    for username, password, quota_gb, used_gb, rate_kbps, status in USERS:
        existing = database.get_user_by_username(username)
        user_id = existing["id"] if existing else database.create_user(
            username, password, quota_total_bytes=int(quota_gb * GB),
            rate_limit_bps=None if rate_kbps is None else rate_kbps * 1024)
        user_ids[username] = user_id
        with database._connect() as conn:
            conn.execute("UPDATE users SET quota_used_bytes = ?, status = ?, created_at = ? WHERE id = ?",
                         (int(used_gb * GB), status, _stamp(now - timedelta(days=random.randint(3, 40))), user_id))
    student = database.get_user_by_username(config.CLIENT_USERNAME)
    user_ids[student["username"]] = student["id"]
    with database._connect() as conn:
        conn.execute("UPDATE users SET rate_limit_bps = NULL, quota_total_bytes = ? WHERE id = ?", (25 * GB, student["id"]))

    if not database.list_firewall_rules():
        database.add_firewall_rule("global", "block", dest_domain="doubleclick.net", note="ad network")
        database.add_firewall_rule("global", "block", dest_port=25, note="no outbound SMTP (spam)")
        database.add_firewall_rule("global", "block", dest_port=6881, dest_port_end=6889, note="BitTorrent")
        database.add_firewall_rule("user", "block", user_id=user_ids["bob"], dest_ip="10.0.0.0/8", note="no lab-network access")
        database.add_firewall_rule("user", "accept", user_id=user_ids["dave"], dest_port=25, note="mail relay exception")

    with database._connect() as conn:
        for _ in range(46):
            username = random.choice(["alice", "bob", "dave", "erfan", "student", "carol"])
            start = now - timedelta(hours=random.uniform(0.5, 23.5))
            end = start + timedelta(minutes=random.uniform(2, 70))
            mode = random.choice(["tun", "tun", "proxy"])
            reason = random.choice(["client_exit"] * 6 + ["timeout", "kicked", "quota"])
            cursor = conn.execute(
                """INSERT INTO sessions (user_id, mode, client_addr, virtual_ip, start_time, end_time, bytes_up, bytes_down,
                                         status, close_reason, cipher) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'aead')""",
                (user_ids[username], mode, f"192.168.56.{random.randint(102, 140)}:{random.randint(40000, 60000)}",
                 f"10.8.0.{random.randint(2, 40)}" if mode == "tun" else None, _stamp(start), _stamp(end),
                 random.randint(2, 90) * MB, random.randint(20, 900) * MB,
                 "kicked" if reason == "kicked" else "closed", reason))
            session_id = cursor.lastrowid
            for _ in range(random.randint(3, 9)):
                domain, ip, port, protocol = random.choice(DESTINATIONS)
                blocked = int(domain == "ads.doubleclick.net" or port == 25)
                moment = start + timedelta(minutes=random.uniform(0, 60))
                conn.execute(
                    """INSERT INTO traffic_log (session_id, user_id, timestamp, dest_ip, dest_port, protocol, domain, blocked)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (session_id, user_ids[username], _stamp(min(moment, now)), ip, port, protocol, domain, blocked))

        demo_events = [
            (23.5, "system", "info", "Server started · v2.0.0 \"Aurora\"", None),
            (20.2, "admin", "success", "Created member 'erfan'", "admin"),
            (18.0, "admin", "warn", "Firewall rule #1: BLOCK doubleclick.net (global)", "admin"),
            (12.4, "auth", "warn", "Failed tunnel login for 'mallory' from 192.168.56.131", None),
            (12.3, "auth", "alert", "192.168.56.131 locked out for 60s after 5 failed logins", None),
            (12.1, "admin", "warn", "Blocked 'mallory'", "admin"),
            (6.5, "quota", "success", "alice added a 5 GB data pack", "alice"),
            (3.2, "security", "alert", "Handshake from 192.168.56.150 rejected: Client could not prove knowledge of the tunnel PSK", None),
            (1.4, "session", "warn", "carol disconnected · quota", None),
        ]
        for hours_ago, category, level, message, actor in demo_events:
            conn.execute("INSERT INTO events (timestamp, category, level, message, actor) VALUES (?, ?, ?, ?, ?)",
                         (_stamp(now - timedelta(hours=hours_ago)), category, level, message, actor))
    print(f"[demo] seeded {config.DB_PATH}: {len(USERS)} demo users, 5 firewall rules, history for the last 24 h")


if __name__ == "__main__":
    try:
        main()
    except sqlite3.Error as exc:
        sys.exit(f"[demo] failed: {exc}")
