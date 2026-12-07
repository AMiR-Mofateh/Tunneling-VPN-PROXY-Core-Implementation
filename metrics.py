"""
Live metrics for the dashboard (v2): per-session byte counters, a once-per-
second sampler that turns them into rates, a rolling history of the
server-wide throughput, and named counters (blocked packets, handshakes, ...).
Everything is in memory; nothing here touches the database.
"""
import collections
import threading
import time


class TrafficMeter:
    """Counters for one session. add_up/add_down are called on the packet hot path."""

    def __init__(self, history: int = 60):
        self._lock = threading.Lock()
        self.bytes_up = 0
        self.bytes_down = 0
        self.packets_up = 0
        self.packets_down = 0
        self.rate_up = 0.0
        self.rate_down = 0.0
        self.peak_down = 0.0
        self._sampled_up = 0
        self._sampled_down = 0
        self.history = collections.deque(maxlen=history)

    def add_up(self, amount: int) -> None:
        with self._lock:
            self.bytes_up += amount
            self.packets_up += 1

    def add_down(self, amount: int) -> None:
        with self._lock:
            self.bytes_down += amount
            self.packets_down += 1

    def sample(self, elapsed: float) -> tuple:
        with self._lock:
            delta_up = self.bytes_up - self._sampled_up
            delta_down = self.bytes_down - self._sampled_down
            self._sampled_up, self._sampled_down = self.bytes_up, self.bytes_down
        self.rate_up = delta_up / elapsed if elapsed > 0 else 0.0
        self.rate_down = delta_down / elapsed if elapsed > 0 else 0.0
        self.peak_down = max(self.peak_down, self.rate_down)
        self.history.append((round(self.rate_up), round(self.rate_down)))
        return delta_up, delta_down

    def as_dict(self) -> dict:
        return {
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "packets_up": self.packets_up,
            "packets_down": self.packets_down,
            "rate_up": round(self.rate_up),
            "rate_down": round(self.rate_down),
            "peak_down": round(self.peak_down),
            "spark": list(self.history),
        }


class MetricsHub:
    def __init__(self, history_seconds: int = 300, interval: float = 1.0):
        self._lock = threading.Lock()
        self._meters = {}
        self._interval = interval
        self._last_sample = time.monotonic()
        self.started_at = time.time()
        self.history = collections.deque(maxlen=history_seconds)
        self.counters = collections.Counter()
        self.total_up = 0
        self.total_down = 0
        self.peak_rate = 0.0
        self._stop = threading.Event()
        self._thread = None

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="metrics-sampler", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self.sample()

    def register(self, session_id: int) -> TrafficMeter:
        meter = TrafficMeter()
        with self._lock:
            self._meters[session_id] = meter
        return meter

    def unregister(self, session_id: int) -> None:
        with self._lock:
            meter = self._meters.pop(session_id, None)
        if meter is not None:
            delta_up, delta_down = meter.sample(max(time.monotonic() - self._last_sample, 1e-3))
            with self._lock:
                self.total_up += delta_up
                self.total_down += delta_down

    def meter(self, session_id: int):
        with self._lock:
            return self._meters.get(session_id)

    def incr(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self.counters[name] += amount

    def sample(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_sample
        self._last_sample = now
        with self._lock:
            meters = list(self._meters.values())
        rate_up = rate_down = 0.0
        sum_up = sum_down = 0
        for meter in meters:
            delta_up, delta_down = meter.sample(elapsed)
            sum_up += delta_up
            sum_down += delta_down
            rate_up += meter.rate_up
            rate_down += meter.rate_down
        with self._lock:
            self.total_up += sum_up
            self.total_down += sum_down
            self.peak_rate = max(self.peak_rate, rate_up + rate_down)
            self.history.append({"t": round(time.time(), 1), "up": round(rate_up), "down": round(rate_down),
                                 "sessions": len(meters)})

    def snapshot(self, points: int = 120) -> dict:
        with self._lock:
            history = list(self.history)[-points:]
            counters = dict(self.counters)
            meters = {sid: meter.as_dict() for sid, meter in self._meters.items()}
            totals = {"bytes_up": self.total_up, "bytes_down": self.total_down}
        latest = history[-1] if history else {"up": 0, "down": 0}
        return {
            "uptime_seconds": round(time.time() - self.started_at),
            "rate_up": latest["up"],
            "rate_down": latest["down"],
            "peak_rate": round(self.peak_rate),
            "history": history,
            "counters": counters,
            "totals": totals,
            "sessions": meters,
        }
