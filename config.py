# Server address / port
SERVER_IP = "192.168.56.101"      #خود سیستم 

# سرور روی این آدرس گوش می‌دهد؛ 0.0.0.0 یعنی روی تمام اینترفیس‌های سرور
BIND_IP = "0.0.0.0"
SERVER_PORT = 4444
LISTEN_BACKLOG = 10

# TUN interface settings
TUN_NAME = "tun0"

# کمی کمتر از ۱۵۰۰ تا سربار رمزنگاری به فنا نده
# و بستهٔ نهایی روی سیم دچار Fragmentation غیرمنتظره نشه
MTU = 1400

# Virtual VPN subnet
# سرور همیشه اولین آدرس رنج را می‌گیره (10.8.0.1) و بقیه به‌صورت پویا
# به کلاینت‌ها اختصاص داده می‌شه
VPN_SUBNET_PREFIX = "10.8.0."
VPN_CIDR = 24
SERVER_TUN_IP = "10.8.0.1"

CLIENT_IP_POOL_START = 2      # اولین آی‌پی قابل‌تخصیص: 10.8.0.2
CLIENT_IP_POOL_END = 254      # آخرین آی‌پی قابل‌تخصیص: 10.8.0.254

# Proxy mode settings
PROXY_LISTEN_HOST = "127.0.0.1"
PROXY_LISTEN_PORT = 1080

#رمز سزار
CIPHER_SHIFT_KEY = 47

# User authentication
# توجه (فاز ۲): این دیکشنری داره با دیتابیس SQLite (database.py) جایگزین
# می‌شه. فعلاً دست‌نخورده نگه داشته شده تا وقتی سراغ خود server.py بریم و
# منبع احراز هویت رو رسماً عوض کنیم چیزی از کار نیفته - همون‌جا این خط حذف می‌شه.
VALID_USERS = {
    "student": "changeme123",
}

# اگه آرگومان از کلاینت نیمد از نام و رمز پیشفرض استفاده میکنه 
CLIENT_USERNAME = "student"
CLIENT_PASSWORD = "changeme123"

# مهلت زمانی (ثانیه) برای تکمیل مرحله احراز هویت، پیش از قطع خودکار اتصال
AUTH_TIMEOUT = 10


# ==========================================
# فاز ۲ - Control Plane & Service Management
# ==========================================

# --------------
# دیتابیس (AAA)
# --------------
# مسیر فایل دیتابیس SQLite؛ کنار همین اسکریپت‌ها ساخته می‌شه
DB_PATH = "vpn_service.db"

# کاربر ادمین پیش‌فرضی که فقط یه بار، تو اولین اجرای database.py/سرور
# ساخته می‌شه. حتماً بعد از اولین ورود به پنل وب عوضش کنید.
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "ChangeMeAdmin123"

# -------------------------
# سهمیه و محدودیت پهنای‌باند
# -------------------------
# سهمیه پیش‌فرض هر کاربر تازه: ۲ گیگابایت 
DEFAULT_QUOTA_BYTES = 2 * 1024 * 1024 * 1024

# محدودیت سرعت پیش‌فرض هر کاربر: ۵۱۲ کیلوبایت بر ثانیه 
DEFAULT_RATE_LIMIT_BPS = 512 * 1024

# -----------------------------
# توکن نشست پورتال کاربر/ادمین 
# -----------------------------
# یه Environment Variable همینجا با یه
# مقدار ثابت نگه داشته می‌شه
JWT_SECRET_KEY = "change-this-secret-in-real-deployment-8f3c1a9d"
JWT_ALGORITHM = "HS256"
JWT_NORMAL_SESSION_HOURS = 24   # حالت عادی (بخش ۵.۲): حداکثر ۲۴ ساعت
JWT_REMEMBER_ME_DAYS = 30       # حالت «مرا به خاطر بسپار»: حداکثر ۳۰ روز
JWT_COOKIE_NAME = "vpn_session"

# --------------------------------
# داشبورد وب مدیریتی + پورتال کاربر 
# --------------------------------
WEB_HOST = "0.0.0.0"
WEB_PORT = 8080
