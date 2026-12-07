"""v2 database features: migration of a v1 file, events, batch accounting, cleanup, traffic queries."""
import sqlite3

import config
import database

_V1_SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, password_salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
    status TEXT NOT NULL DEFAULT 'active', quota_total_bytes INTEGER NOT NULL DEFAULT 0,
    quota_used_bytes INTEGER NOT NULL DEFAULT 0, rate_limit_bps INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, mode TEXT NOT NULL DEFAULT 'tun',
    client_addr TEXT, virtual_ip TEXT, start_time TEXT NOT NULL DEFAULT (datetime('now')), end_time TEXT,
    bytes_up INTEGER NOT NULL DEFAULT 0, bytes_down INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active');
CREATE TABLE traffic_log (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER, user_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')), dest_ip TEXT NOT NULL, dest_port INTEGER, protocol TEXT,
    domain TEXT, blocked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE firewall_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, user_id INTEGER,
    dest_ip TEXT, dest_port INTEGER, action TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE quota_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
    requested_bytes INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'approved',
    timestamp TEXT NOT NULL DEFAULT (datetime('now')));
"""


def test_v1_database_file_is_migrated_in_place(tmp_path, monkeypatch):
    db_file = tmp_path / "v1.db"
    with sqlite3.connect(db_file) as conn:
        conn.executescript(_V1_SCHEMA)
        conn.execute("INSERT INTO users (username, password_hash, password_salt) VALUES ('legacy', 'h', 's')")
        conn.execute("INSERT INTO firewall_rules (scope, dest_ip, action) VALUES ('global', '1.1.1.1', 'block')")
    monkeypatch.setattr(config, "DB_PATH", str(db_file))

    database.init_db()

    with sqlite3.connect(db_file) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == database.SCHEMA_VERSION
        session_columns = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
        rule_columns = {row[1] for row in conn.execute("PRAGMA table_info(firewall_rules)")}
    assert {"close_reason", "cipher"} <= session_columns
    assert {"dest_domain", "dest_port_end", "note"} <= rule_columns
    assert database.get_user_by_username("legacy") is not None       # data kept
    assert database.list_firewall_rules()[0]["dest_ip"] == "1.1.1.1"
    database.init_db()  # idempotent


def test_close_stale_sessions_after_a_crash(fresh_db):
    user_id = database.create_user("crashuser", "pw")
    session_id = database.create_session(user_id, "tun", "x", virtual_ip="10.8.0.9")
    assert database.close_stale_sessions() == 1
    row = database.list_sessions_for_user(user_id)[0]
    assert (row["id"], row["status"], row["close_reason"]) == (session_id, "closed", "server_restart")
    assert database.list_active_sessions() == []


def test_events_feed_newest_first_and_incremental(fresh_db):
    database.log_event("system", "first")
    database.log_event("admin", "second", level="warn", actor="admin")
    events = database.list_events()
    assert [e["message"] for e in events[:2]] == ["second", "first"]
    newer = database.list_events(after_id=events[1]["id"])
    assert [e["message"] for e in newer] == ["second"]


def test_apply_usage_batch_updates_users_and_sessions_atomically(fresh_db):
    user_id = database.create_user("batchuser", "pw", quota_total_bytes=1000)
    session_id = database.create_session(user_id, "proxy", "x")
    states = database.apply_usage_batch({user_id: 1200}, {session_id: (700, 500)})
    assert states[user_id]["status"] == "exhausted"
    row = database.list_sessions_for_user(user_id)[0]
    assert (row["bytes_up"], row["bytes_down"]) == (700, 500)


def test_traffic_filters_search_and_count(fresh_db):
    alice = database.create_user("alice", "pw")
    bob = database.create_user("bob", "pw")
    database.log_traffic(alice, None, "93.184.216.34", 443, "TCP", domain="example.com")
    database.log_traffic(alice, None, "8.8.8.8", 53, "UDP")
    database.log_traffic(bob, None, "10.0.0.1", 22, "TCP", blocked=True)

    assert database.count_traffic_log() == 3
    assert [e["domain"] for e in database.list_traffic_log(search="example")] == ["example.com"]
    assert database.count_traffic_log(protocol="UDP") == 1
    assert [e["username"] for e in database.list_traffic_log(status="blocked")] == ["bob"]
    assert database.count_traffic_log(search="alice") == 2
    assert database.list_traffic_log(limit=1, offset=1)[0]["dest_ip"] == "8.8.8.8"


def test_traffic_summary_and_overview(fresh_db):
    user_id = database.create_user("sumuser", "pw")
    for _ in range(3):
        database.log_traffic(user_id, None, "1.1.1.1", 443, "TCP", domain="one.one")
    database.log_traffic(user_id, None, "9.9.9.9", 53, "UDP", blocked=True)
    summary = database.traffic_summary(hours=24)
    assert summary["flows"] == 4 and summary["blocked"] == 1
    assert summary["top_destinations"][0] == {**summary["top_destinations"][0], "destination": "one.one", "flows": 3}
    assert {p["protocol"] for p in summary["protocols"]} == {"TCP", "UDP"}
    counts = database.overview_counts()
    assert counts["users"] >= 3 and counts["firewall_rules"] == 0


def test_delete_user_cascades(fresh_db):
    user_id = database.create_user("doomed", "pw")
    session_id = database.create_session(user_id, "proxy", "x")
    database.log_traffic(user_id, session_id, "1.2.3.4", 80, "TCP")
    database.add_firewall_rule("user", "block", user_id=user_id, dest_ip="1.2.3.4")
    database.delete_user(user_id)
    assert database.get_user_by_id(user_id) is None
    assert database.list_traffic_log(user_id=user_id) == []
    assert database.list_firewall_rules() == []


def test_rules_version_changes_on_every_edit(fresh_db):
    before = database.rules_version()
    rule_id = database.add_firewall_rule("global", "block", dest_ip="1.1.1.1")
    middle = database.rules_version()
    database.delete_firewall_rule(rule_id)
    assert before < middle < database.rules_version()
