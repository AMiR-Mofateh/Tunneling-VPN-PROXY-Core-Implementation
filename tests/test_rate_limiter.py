"""
تست‌های rate_limiter.py.

برای این‌که تست‌ها deterministic باشن (به زمان واقعیِ سیستم و
time.sleep واقعی وابسته نباشن)، یک ساعتِ قابل‌کنترل جایگزین
time.monotonic می‌کنیم.
"""
import pytest

import rate_limiter


class FakeClock:
    def __init__(self, start=0.0):
        self.now = start

    def advance(self, seconds):
        self.now += seconds

    def __call__(self):
        return self.now


@pytest.fixture()
def fake_clock(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(rate_limiter.time, "monotonic", clock)
    return clock


def test_initial_bucket_starts_full(fake_clock):
    bucket = rate_limiter.TokenBucket(rate_bps=1000)
    # ظرفیت پیش‌فرض = rate_bps، پس باید بتونه فوراً ۱۰۰۰ بایت مصرف کنه
    assert bucket.consume_or_drop(1000) is True


def test_consume_or_drop_fails_when_insufficient_tokens(fake_clock):
    bucket = rate_limiter.TokenBucket(rate_bps=1000)
    assert bucket.consume_or_drop(1000) is True
    # سطل الان خالیه و زمان جلو نرفته -> باید رد بشه، نه صبر کنه
    assert bucket.consume_or_drop(1) is False


def test_tokens_refill_over_time(fake_clock):
    bucket = rate_limiter.TokenBucket(rate_bps=1000)
    assert bucket.consume_or_drop(1000) is True
    assert bucket.consume_or_drop(500) is False

    fake_clock.advance(0.5)  # نیم‌ثانیه با نرخ ۱۰۰۰ بایت/ثانیه => ۵۰۰ توکن جدید
    assert bucket.consume_or_drop(500) is True
    assert bucket.consume_or_drop(1) is False


def test_refill_never_exceeds_capacity(fake_clock):
    bucket = rate_limiter.TokenBucket(rate_bps=1000, burst_bytes=1000)
    fake_clock.advance(100)  # خیلی بیشتر از کافی برای پر شدن کامل
    # نباید بشه بیشتر از ظرفیت (1000) مصرف کرد
    assert bucket.consume_or_drop(1000) is True
    assert bucket.consume_or_drop(1) is False


def test_custom_burst_capacity_independent_of_rate(fake_clock):
    bucket = rate_limiter.TokenBucket(rate_bps=100, burst_bytes=5000)
    assert bucket.consume_or_drop(5000) is True
    assert bucket.consume_or_drop(1) is False


def test_consume_blocks_until_enough_tokens(monkeypatch):
    """
    consume() نباید داده گم کنه؛ باید صبر کنه. به‌جای صبر واقعی، sleep
    رو مستقیم به advance کردنِ ساعت جعلی وصل می‌کنیم تا تست سریع اجرا
    بشه ولی رفتار واقعی (صبر تا رسیدن توکن کافی) رو تایید کنه.
    """
    clock = FakeClock()
    monkeypatch.setattr(rate_limiter.time, "monotonic", clock)

    sleep_calls = []

    def fake_sleep(seconds):
        sleep_calls.append(seconds)
        clock.advance(seconds)

    monkeypatch.setattr(rate_limiter.time, "sleep", fake_sleep)

    bucket = rate_limiter.TokenBucket(rate_bps=1000)
    bucket.consume(1000)  # کل ظرفیت اولیه رو خالی می‌کنه، بدون صبر

    bucket.consume(500)  # این باید صبر کنه تا توکن کافی جمع بشه
    assert len(sleep_calls) > 0
    assert sum(sleep_calls) >= 0.5 - 1e-6


def test_update_rate_changes_future_capacity(fake_clock):
    bucket = rate_limiter.TokenBucket(rate_bps=1000)
    bucket.consume_or_drop(1000)  # خالی کن

    bucket.update_rate(2000)
    fake_clock.advance(1.0)
    # با نرخ جدید، بعد از ۱ ثانیه باید ۲۰۰۰ توکن جمع شده باشه
    assert bucket.consume_or_drop(2000) is True


def test_unlimited_bucket_never_blocks_or_drops(fake_clock):
    unlimited = rate_limiter.create_limiter(None)
    assert isinstance(unlimited, rate_limiter._UnlimitedBucket)
    assert unlimited.consume_or_drop(10 ** 9) is True
    unlimited.consume(10 ** 9)  # نباید اصلاً صبر کنه یا خطا بده


@pytest.mark.parametrize("rate", [0, -1, None])
def test_create_limiter_returns_unlimited_for_falsy_rates(rate):
    limiter = rate_limiter.create_limiter(rate)
    assert isinstance(limiter, rate_limiter._UnlimitedBucket)


def test_create_limiter_returns_token_bucket_for_positive_rate():
    limiter = rate_limiter.create_limiter(1000)
    assert isinstance(limiter, rate_limiter.TokenBucket)


class TestV2LiveRateSwitching:
    """v2: سطل باید بتونه وسط نشست بین «محدود» و «نامحدود» جابه‌جا بشه."""

    def test_switching_limited_bucket_to_unlimited_does_not_crash(self, fake_clock):
        bucket = rate_limiter.TokenBucket(rate_bps=1000)
        bucket.consume_or_drop(1000)
        bucket.update_rate(None)  # v1: TypeError: float(None)
        assert bucket.unlimited is True
        assert bucket.consume_or_drop(10 ** 9) is True

    def test_zero_also_means_unlimited(self, fake_clock):
        bucket = rate_limiter.TokenBucket(rate_bps=1000)
        bucket.update_rate(0)
        assert bucket.rate_bps is None

    def test_unlimited_bucket_can_become_limited_live(self, fake_clock):
        bucket = rate_limiter.create_limiter(None)
        bucket.update_rate(1000)  # v1: silently ignored
        assert bucket.rate_bps == 1000
        assert bucket.consume_or_drop(1000) is True
        assert bucket.consume_or_drop(1) is False

    def test_request_larger_than_capacity_is_admitted_with_debt(self, fake_clock):
        """v1: consume() با amount > capacity برای همیشه منتظر می‌موند."""
        bucket = rate_limiter.TokenBucket(rate_bps=1000)
        assert bucket.consume_or_drop(5000) is True   # full bucket -> admitted, 4000 B of debt
        assert bucket.consume_or_drop(1) is False
        fake_clock.advance(4.5)                         # debt not yet repaid
        assert bucket.consume_or_drop(1000) is False
        fake_clock.advance(0.5)                         # 5 s * 1000 B/s = 5000 B -> back to full
        assert bucket.consume_or_drop(1000) is True

    def test_blocking_consume_of_oversized_chunk_terminates(self, monkeypatch):
        clock = FakeClock()
        monkeypatch.setattr(rate_limiter.time, "monotonic", clock)
        monkeypatch.setattr(rate_limiter.time, "sleep", clock.advance)
        bucket = rate_limiter.TokenBucket(rate_bps=1000)
        bucket.consume(1000)
        bucket.consume(16384)  # bigger than the whole bucket
        assert clock.now >= 1.0 - 1e-6
