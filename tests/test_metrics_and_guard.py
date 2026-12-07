"""metrics.py (live rates for the dashboard) and auth_guard.py (brute-force lockout)."""
import auth_guard
import metrics


class TestMetrics:
    def test_meter_turns_bytes_into_rates(self):
        meter = metrics.TrafficMeter()
        meter.add_down(5000)
        meter.add_up(1000)
        meter.sample(0.5)
        assert meter.rate_down == 10_000
        assert meter.rate_up == 2000
        assert list(meter.history) == [(2000, 10_000)]

    def test_hub_aggregates_sessions_and_keeps_history(self):
        hub = metrics.MetricsHub(history_seconds=10)
        first, second = hub.register(1), hub.register(2)
        first.add_down(100)
        second.add_down(300)
        hub.sample()
        snapshot = hub.snapshot()
        assert snapshot["history"][-1]["sessions"] == 2
        assert snapshot["totals"]["bytes_down"] == 400
        assert set(snapshot["sessions"]) == {1, 2}

    def test_unregister_keeps_bytes_in_totals(self):
        hub = metrics.MetricsHub()
        meter = hub.register(7)
        meter.add_up(1234)
        hub.unregister(7)
        assert hub.snapshot()["totals"]["bytes_up"] == 1234
        assert hub.meter(7) is None

    def test_named_counters(self):
        hub = metrics.MetricsHub()
        hub.incr("blocked_flows")
        hub.incr("blocked_flows", 2)
        assert hub.snapshot()["counters"]["blocked_flows"] == 3


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestFailureTracker:
    def test_locks_after_max_failures_within_window(self):
        clock = FakeClock()
        guard = auth_guard.FailureTracker(max_failures=3, window=60, lockout=30, clock=clock)
        assert guard.record_failure("1.2.3.4") is False
        assert guard.record_failure("1.2.3.4") is False
        assert guard.record_failure("1.2.3.4") is True
        assert 29 < guard.retry_after("1.2.3.4") <= 30
        assert guard.retry_after("5.6.7.8") == 0

    def test_lockout_expires(self):
        clock = FakeClock()
        guard = auth_guard.FailureTracker(max_failures=1, window=60, lockout=30, clock=clock)
        guard.record_failure("ip")
        clock.now += 31
        assert guard.retry_after("ip") == 0

    def test_old_failures_fall_out_of_the_window(self):
        clock = FakeClock()
        guard = auth_guard.FailureTracker(max_failures=3, window=10, lockout=30, clock=clock)
        guard.record_failure("ip")
        guard.record_failure("ip")
        clock.now += 11
        assert guard.record_failure("ip") is False

    def test_success_clears_history(self):
        clock = FakeClock()
        guard = auth_guard.FailureTracker(max_failures=2, window=60, lockout=30, clock=clock)
        guard.record_failure("ip")
        guard.record_success("ip")
        assert guard.record_failure("ip") is False
