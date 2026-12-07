"""
Hot-path usage accounting (v2).

v1 opened two or three SQLite connections -- each with its own commit -- for
*every* tunneled packet (session bytes + user usage + quota check). That
capped throughput at a few hundred packets per second on a VM disk.

The accountant keeps counters in memory and lets a background thread write
them to SQLite in one transaction per ACCOUNTING_FLUSH_INTERVAL:

* record() is O(1) and lock-protected; it also performs the quota check
  against the last known quota state, so exhaustion is detected on the very
  packet that crosses the limit (and flushed immediately).
* every flush re-reads the quota state of tracked users, so quota added or a
  block applied from the panel (even from another process) is seen within a
  second; a status that changes away from "active" triggers on_revoked so the
  server can disconnect that user's live sessions.
"""
import threading


class UsageAccountant:
    def __init__(self, flush_interval: float = None, on_revoked=None, database_module=None):
        import config
        import database
        self._db = database_module or database
        self._flush_interval = config.ACCOUNTING_FLUSH_INTERVAL if flush_interval is None else flush_interval
        self._on_revoked = on_revoked
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._users = {}
        self._session_pending = {}
        self._stop = threading.Event()
        self._thread = None

    # -- lifecycle -------------------------------------------------------------

    def start(self) -> None:
        if self._flush_interval and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="accounting-flush", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self.flush()

    def _run(self) -> None:
        while not self._stop.wait(self._flush_interval):
            try:
                self.flush()
            except Exception as exc:  # never let accounting kill the server
                print(f"[Accounting][!] Flush failed: {exc}")

    # -- tracking -----------------------------------------------------------------

    def track_user(self, user: dict) -> None:
        with self._lock:
            state = self._users.get(user["id"])
            if state is None:
                state = self._users[user["id"]] = {
                    "used": user["quota_used_bytes"], "total": user["quota_total_bytes"],
                    "status": user["status"], "pending": 0, "refs": 0,
                }
            state["refs"] += 1

    def untrack_user(self, user_id: int) -> None:
        with self._lock:
            state = self._users.get(user_id)
            if state is not None:
                state["refs"] -= 1

    def quota_state(self, user_id: int):
        with self._lock:
            state = self._users.get(user_id)
            if state is None:
                return None
            return {"used": state["used"] + state["pending"], "total": state["total"], "status": state["status"]}

    # -- hot path -------------------------------------------------------------------

    def record(self, user_id: int, session_id: int, bytes_up: int, bytes_down: int) -> str:
        """Count traffic; returns the user's status after it ('active', 'exhausted', ...)."""
        crossed = False
        with self._lock:
            pending = self._session_pending.get(session_id)
            if pending is None:
                pending = self._session_pending[session_id] = [0, 0]
            pending[0] += bytes_up
            pending[1] += bytes_down

            state = self._users.get(user_id)
            if state is None:
                return "active"
            state["pending"] += bytes_up + bytes_down
            if (state["status"] == "active" and state["total"] > 0
                    and state["used"] + state["pending"] >= state["total"]):
                state["status"] = "exhausted"
                crossed = True
            status = state["status"]
        if crossed:
            self.flush()
        return status

    # -- persistence -------------------------------------------------------------------

    def flush(self) -> None:
        with self._flush_lock:
            with self._lock:
                user_deltas = {uid: s["pending"] for uid, s in self._users.items() if s["pending"]}
                for uid in user_deltas:
                    self._users[uid]["pending"] = 0
                session_deltas, self._session_pending = self._session_pending, {}
                tracked = [uid for uid, s in self._users.items() if s["refs"] > 0]

            try:
                fresh = self._db.apply_usage_batch(user_deltas, session_deltas, refresh_user_ids=tracked)
            except Exception:
                with self._lock:  # put the counts back so nothing is lost
                    for uid, delta in user_deltas.items():
                        if uid in self._users:
                            self._users[uid]["pending"] += delta
                    for sid, (up, down) in session_deltas.items():
                        pending = self._session_pending.setdefault(sid, [0, 0])
                        pending[0] += up
                        pending[1] += down
                raise

            revoked = []
            with self._lock:
                for uid, row in fresh.items():
                    state = self._users.get(uid)
                    if state is None:
                        continue
                    previous = state["status"]
                    state["used"] = row["quota_used_bytes"]
                    state["total"] = row["quota_total_bytes"]
                    state["status"] = row["status"]
                    if row["status"] != previous and row["status"] != "active":
                        revoked.append((uid, row["status"]))
                for uid in [uid for uid, s in self._users.items() if s["refs"] <= 0 and not s["pending"]]:
                    del self._users[uid]

        if self._on_revoked is not None:
            for uid, status in revoked:
                self._on_revoked(uid, status)


class FlowLogWriter:
    """
    Traffic-log rows (one per new destination flow) written in batches by a
    background thread, so opening a proxied connection never waits for an
    SQLite commit (that commit used to sit between SOCKS CONNECT and its reply).
    """

    def __init__(self, flush_interval: float = 0.5, database_module=None):
        import database
        self._db = database_module or database
        self._flush_interval = flush_interval
        self._lock = threading.Lock()
        self._rows = []
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None

    def start(self) -> None:
        if self._flush_interval and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="flow-log-writer", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self.flush()

    def add(self, user_id: int, session_id, dest_ip: str, dest_port, protocol: str,
            domain: str = None, blocked: bool = False) -> None:
        with self._lock:
            self._rows.append((session_id, user_id, dest_ip, dest_port, protocol, domain, int(bool(blocked))))
            backlog = len(self._rows)
        if backlog >= 200:
            self._wake.set()

    def flush(self) -> None:
        with self._lock:
            rows, self._rows = self._rows, []
        if rows:
            self._db.log_traffic_batch(rows)

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(self._flush_interval)
            self._wake.clear()
            try:
                self.flush()
            except Exception as exc:  # never let logging kill the server
                print(f"[FlowLog][!] Flush failed: {exc}")
