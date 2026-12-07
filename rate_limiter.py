"""
الگوریتم  Token Bucket :
یک سطل با ظرفیت مشخص داریم که با نرخ
rate_bps
در ثانیه (هر توکن = ۱ بایت) پر می‌شه. هر بار قبل از رد و بدل کردن
N
بایت، باید
N
توکن از سطل برداشته بشه؛ اگه کافی نبود، صدازننده باید یا
صبر کنه یا از ارسال اون بخش صرف‌نظر کنه

چرا دو تا متد مصرف داریم:

  consume()          Blocking (Traffic Shaping)
                      اگه توکن کافی نباشه
                      sleep
                      می‌کنه تا جمع بشه - هیچ داده‌ای گم نمی‌شه، فقط کند می‌شه.
                      برای
                      Proxy mode
                      استفاده می‌شه چون اونجا داریم یک جریان بایت پیوسته‌ی
                      TCP
                      رو رله می‌کنیم و دور انداختن وسط جریان، پروتکل بالادستی
                      (HTTP و...)
                      رو خراب می‌کنه. خوشبختانه هر اتصال
                      Proxy
                      از قبل ترد اختصاصی خودش رو داره، پس بلاک شدنش روی کلاینت‌های دیگه اثری نداره

  consume_or_drop()  Blocking(Traffic Policing) (بلاکینگ غیر واقعی)
                      دقیقاً مثل روترهای  هیچ‌وقت
                      sleep
                      نمی‌کنه؛ اگه توکن کافی نبود فقط
                      False
                      برمی‌گردونه تا صدازننده اون بسته رو دور بندازه. برای
                      TUN mode
                      استفاده می‌شه: اونجا داریم بسته‌های
                      IP
                      مجزا رو جابه‌جا می‌کنیم
                      (دور انداختن یک بسته برای پروتکل IP کاملاً طبیعیه)
                      و مهم‌تر این‌که مسیر دانلود همه‌ی کلاینت‌ها از یک ترد مشترک
                      (_tun_reader_loop تو server.py)
                      عبور می‌کنه - اگه اونجا
                      sleep
                      می‌کردیم، کند بودن یک کلاینت، دانلود
                      بقیه‌ی کلاینت‌های آنلاین رو هم قفل می‌کرد.

v2 changes
  * A bucket can switch between limited and unlimited *live*: update_rate(None/0)
    used to crash with float(None) (HTTP 500 when an admin set a connected
    user to "0 = unlimited"), and an unlimited bucket silently ignored a new
    limit, so the panel reported "updated" while nothing changed.
  * Requests larger than the bucket capacity no longer stall forever: once the
    bucket is full they are admitted and the bucket goes into debt, which keeps
    the long-term average at exactly rate_bps.
"""
import threading
import time


class TokenBucket:
    def __init__(self, rate_bps, burst_bytes: int = None):
        """
        rate_bps: نرخ مجاز بر حسب بایت بر ثانیه (None/0 یعنی بدون محدودیت)
        burst_bytes: حداکثر مقداری که می‌تونه یک‌جا (بدون تاخیر/افت) رد و
                     بدل بشه؛ پیش‌فرض برابر rate_bps (یعنی حدود ۱ ثانیه burst)
        """
        self._lock = threading.Lock()
        self._burst_override = burst_bytes
        self._rate = None
        self._capacity = 0.0
        self._tokens = 0.0
        self._last_refill = time.monotonic()
        self._apply_rate(rate_bps, refill_first=False)

    @property
    def rate_bps(self):
        return None if self._rate is None else int(self._rate)

    @property
    def unlimited(self) -> bool:
        return self._rate is None

    def _apply_rate(self, rate_bps, refill_first: bool) -> None:
        if not rate_bps or rate_bps <= 0:
            self._rate = None
            return
        was_unlimited = self._rate is None
        if refill_first and not was_unlimited:
            self._refill()
        self._rate = float(rate_bps)
        self._capacity = float(self._burst_override if self._burst_override is not None else rate_bps)
        if was_unlimited:
            self._tokens = self._capacity
            self._last_refill = time.monotonic()
        else:
            self._tokens = min(self._tokens, self._capacity)

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        if elapsed > 0:
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last_refill = now

    def _try_take(self, amount: int) -> bool:
        # Admit once enough tokens exist for min(amount, capacity); anything
        # beyond the capacity is borrowed (tokens go negative = debt).
        if self._tokens >= min(amount, self._capacity):
            self._tokens -= amount
            return True
        return False

    def consume(self, amount: int) -> None:
        """نسخه‌ی Blocking: تا آماده شدن amount بایت توکن صبر می‌کنه، بعد مصرفشون می‌کنه"""
        while True:
            with self._lock:
                if self._rate is None:
                    return
                self._refill()
                if self._try_take(amount):
                    return
                missing = min(amount, self._capacity) - self._tokens
                wait_time = min(missing / self._rate, 0.5)
            time.sleep(max(wait_time, 0.001))

    def consume_or_drop(self, amount: int) -> bool:
        """نسخه‌ی غیر-Blocking: توکن کافی بود مصرف می‌کنه و True، وگرنه دست‌نخورده می‌ذاره و False"""
        with self._lock:
            if self._rate is None:
                return True
            self._refill()
            return self._try_take(amount)

    def update_rate(self, rate_bps) -> None:
        """تغییر نرخ در حین اجرا (وقتی ادمین از پنل وب محدودیت یک کاربر فعال رو عوض می‌کنه)"""
        with self._lock:
            self._apply_rate(rate_bps, refill_first=True)


class _UnlimitedBucket(TokenBucket):
    """
    سطلی که در حالت «بدون محدودیت» شروع می‌شه. از v2 به بعد یک TokenBucket
    واقعی‌ست، پس اگه ادمین وسط نشست براش محدودیت بذاره، همون لحظه اعمال می‌شه.
    """

    def __init__(self):
        super().__init__(None)


def create_limiter(rate_bps):
    """rate_bps می‌تونه None یا 0 باشه (بدون محدودیت) یا یک عدد صحیح مثبت"""
    if not rate_bps or rate_bps <= 0:
        return _UnlimitedBucket()
    return TokenBucket(rate_bps)
