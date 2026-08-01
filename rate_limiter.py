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
"""
import threading
import time


class TokenBucket:
    def __init__(self, rate_bps: int, burst_bytes: int = None):
        """
        rate_bps: نرخ مجاز بر حسب بایت بر ثانیه
        burst_bytes: حداکثر مقداری که می‌تونه یک‌جا (بدون تاخیر/افت) رد و
                     بدل بشه؛ پیش‌فرض برابر 
                     rate_bps
                     (یعنی حدود ۱ ثانیه burst)
        """
        self._rate = float(rate_bps)
        self._capacity = float(burst_bytes if burst_bytes is not None else rate_bps)
        self._tokens = self._capacity
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        if elapsed > 0:
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last_refill = now

    def consume(self, amount: int) -> None:
        """نسخه‌ی Blocking:
        تا آماده شدن 
        amount
        بایت توکن صبر می‌کنه، بعد مصرفشون می‌کنه"""
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= amount:
                    self._tokens -= amount
                    return
                missing = amount - self._tokens
                wait_time = min(missing / self._rate, 0.5)
            time.sleep(wait_time)

    def consume_or_drop(self, amount: int) -> bool:
        """نسخه‌ی
        غیر-Blocking:
        توکن کافی بود مصرف می‌کنه و 
        True،
        وگرنه دست‌نخورده می‌ذاره و 
        False"""
        with self._lock:
            self._refill()
            if self._tokens >= amount:
                self._tokens -= amount
                return True
            return False

    def update_rate(self, rate_bps: int) -> None:
        """تغییر نرخ در حین اجرا (وقتی ادمین از پنل وب محدودیت یک کاربر فعال رو عوض می‌کنه)"""
        with self._lock:
            self._refill()
            self._rate = float(rate_bps)
            self._capacity = float(rate_bps)
            self._tokens = min(self._tokens, self._capacity)


class _UnlimitedBucket:
    """
    پیاده‌سازی بدون محدودیت
    وقتی 
    rate_limit_bps
    کاربر 
    None/0
    باشه همینو  برمی‌گردونیم، تا کد صدازننده 
    (server.py / proxy_server.py)
    مجبور نباشه
    هرجا چک 
    `if limiter is not None`
    بذاره؛ همیشه یک شیء با همون رابط داره.
    """

    def consume(self, amount: int) -> None:
        return

    def consume_or_drop(self, amount: int) -> bool:
        return True

    def update_rate(self, rate_bps) -> None:
        return


def create_limiter(rate_bps):
    """
    rate_bps
    می‌تونه 
    None
    یا 
    0
    باشه (بدون محدودیت)
    یا
    یک عدد صحیح مثبت"""
    if not rate_bps or rate_bps <= 0:
        return _UnlimitedBucket()
    return TokenBucket(rate_bps)
