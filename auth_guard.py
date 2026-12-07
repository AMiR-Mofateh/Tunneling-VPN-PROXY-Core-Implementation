"""
Brute-force protection (v2) shared by the tunnel authentication and the web
login: after AUTH_MAX_FAILURES failures within AUTH_FAILURE_WINDOW seconds a
key (client IP, or IP + username) is locked out for AUTH_LOCKOUT_SECONDS.
"""
import collections
import threading
import time


class FailureTracker:
    def __init__(self, max_failures: int = None, window: float = None, lockout: float = None, clock=time.monotonic):
        import config
        self.max_failures = config.AUTH_MAX_FAILURES if max_failures is None else max_failures
        self.window = config.AUTH_FAILURE_WINDOW if window is None else window
        self.lockout = config.AUTH_LOCKOUT_SECONDS if lockout is None else lockout
        self._clock = clock
        self._lock = threading.Lock()
        self._failures = collections.defaultdict(collections.deque)
        self._locked_until = {}

    def retry_after(self, key) -> float:
        """Seconds until this key may try again (0 = allowed now)."""
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return 0.0
            remaining = until - self._clock()
            if remaining <= 0:
                del self._locked_until[key]
                return 0.0
            return remaining

    def record_failure(self, key) -> bool:
        """Returns True when this failure triggered a lockout."""
        now = self._clock()
        with self._lock:
            attempts = self._failures[key]
            attempts.append(now)
            while attempts and now - attempts[0] > self.window:
                attempts.popleft()
            if len(attempts) >= self.max_failures:
                self._locked_until[key] = now + self.lockout
                attempts.clear()
                return True
            return False

    def record_success(self, key) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def locked_keys(self) -> int:
        now = self._clock()
        with self._lock:
            return sum(1 for until in self._locked_until.values() if until > now)
