# Server address / port
SERVER_IP = "192.168.1.5" #خود سیستم 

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
VALID_USERS = {
    "student": "changeme123",
}

# اگه آرگومان از کلاینت نیمد از نام و رمز پیشفرض استفاده میکنه 
CLIENT_USERNAME = "student"
CLIENT_PASSWORD = "changeme123"

# مهلت زمانی (ثانیه) برای تکمیل مرحله احراز هویت، پیش از قطع خودکار اتصال
AUTH_TIMEOUT = 10
