import config

_SHIFT = config.CIPHER_SHIFT_KEY % 256

# جدول‌های ترجمهٔ از پیش محاسبه‌شده، برای رمزگذاری/رمزگشایی سریع با
# bytes.translate() به‌جای یک حلقهٔ پایتونی روی تک‌تک بایت‌ها
_ENCRYPT_TABLE = bytes((byte_value + _SHIFT) % 256 for byte_value in range(256))
_DECRYPT_TABLE = bytes((byte_value - _SHIFT) % 256 for byte_value in range(256))


def encrypt(data: bytes) -> bytes:
    """رمزگذاری با رمز سزار تعمیم‌یافته: هر بایت به‌اندازهٔ شیفت جابه‌جا می‌شه"""
    return data.translate(_ENCRYPT_TABLE)


def decrypt(data: bytes) -> bytes:
    """رمزگشایی: جابه‌جایی معکوس هر بایت"""
    return data.translate(_DECRYPT_TABLE)