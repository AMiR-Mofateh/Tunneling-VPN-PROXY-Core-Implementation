"""
UsageAccountant (accounting.py): in-memory counters on the hot path, one SQLite
transaction per flush, instant quota exhaustion, and revocation callbacks.
"""
import database
from accounting import UsageAccountant


def _make_user(name, quota=10_000):
    user_id = database.create_user(name, "pw", quota_total_bytes=quota)
    return database.get_user_by_id(user_id)


def test_traffic_is_not_written_until_flush(fresh_db):
    user = _make_user("acc1")
    session_id = database.create_session(user["id"], "proxy", "1.2.3.4:1")
    accountant = UsageAccountant(flush_interval=0)
    accountant.track_user(user)

    assert accountant.record(user["id"], session_id, 100, 200) == "active"
    assert database.get_user_by_id(user["id"])["quota_used_bytes"] == 0

    accountant.flush()
    assert database.get_user_by_id(user["id"])["quota_used_bytes"] == 300
    row = database.list_sessions_for_user(user["id"])[0]
    assert (row["bytes_up"], row["bytes_down"]) == (100, 200)


def test_quota_crossing_is_detected_on_the_exact_packet_and_persisted(fresh_db):
    user = _make_user("acc2", quota=1000)
    session_id = database.create_session(user["id"], "tun", "1.2.3.4:1")
    accountant = UsageAccountant(flush_interval=0)
    accountant.track_user(user)

    assert accountant.record(user["id"], session_id, 600, 0) == "active"
    assert accountant.record(user["id"], session_id, 0, 500) == "exhausted"
    # flushed immediately, not at the next tick
    assert database.get_user_by_id(user["id"])["status"] == "exhausted"


def test_flush_picks_up_quota_added_from_the_panel(fresh_db):
    user = _make_user("acc3", quota=1000)
    session_id = database.create_session(user["id"], "tun", "1.2.3.4:1")
    accountant = UsageAccountant(flush_interval=0)
    accountant.track_user(user)
    accountant.record(user["id"], session_id, 900, 0)
    database.add_quota(user["id"], 5000)

    accountant.flush()
    assert accountant.quota_state(user["id"])["total"] == 6000
    assert accountant.record(user["id"], session_id, 500, 0) == "active"


def test_block_from_another_process_triggers_revocation(fresh_db):
    user = _make_user("acc4")
    revoked = []
    accountant = UsageAccountant(flush_interval=0, on_revoked=lambda uid, status: revoked.append((uid, status)))
    accountant.track_user(user)
    database.set_user_status(user["id"], "blocked")

    accountant.flush()
    assert revoked == [(user["id"], "blocked")]
    accountant.flush()
    assert revoked == [(user["id"], "blocked")]  # reported once, not every second


def test_untracked_users_are_dropped_after_their_last_flush(fresh_db):
    user = _make_user("acc5")
    session_id = database.create_session(user["id"], "proxy", "x")
    accountant = UsageAccountant(flush_interval=0)
    accountant.track_user(user)
    accountant.record(user["id"], session_id, 10, 10)
    accountant.untrack_user(user["id"])
    accountant.flush()
    assert accountant.quota_state(user["id"]) is None
    assert database.get_user_by_id(user["id"])["quota_used_bytes"] == 20


def test_failed_flush_keeps_the_counts(fresh_db, monkeypatch):
    user = _make_user("acc6")
    session_id = database.create_session(user["id"], "proxy", "x")
    accountant = UsageAccountant(flush_interval=0)
    accountant.track_user(user)
    accountant.record(user["id"], session_id, 50, 0)

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")

    original = database.apply_usage_batch
    monkeypatch.setattr(database, "apply_usage_batch", broken)
    try:
        accountant.flush()
    except RuntimeError:
        pass
    monkeypatch.setattr(database, "apply_usage_batch", original)
    accountant.flush()
    assert database.get_user_by_id(user["id"])["quota_used_bytes"] == 50


def test_flow_log_writer_batches_rows(fresh_db):
    from accounting import FlowLogWriter
    user_id = database.create_user("flowuser", "pw")
    writer = FlowLogWriter(flush_interval=0)
    writer.add(user_id, None, "1.1.1.1", 443, "TCP", "one.one")
    writer.add(user_id, None, "9.9.9.9", 53, "UDP", blocked=True)
    assert database.list_traffic_log() == []  # nothing on the hot path
    writer.flush()
    rows = database.list_traffic_log()
    assert {(r["dest_ip"], r["blocked"]) for r in rows} == {("1.1.1.1", 0), ("9.9.9.9", 1)}
