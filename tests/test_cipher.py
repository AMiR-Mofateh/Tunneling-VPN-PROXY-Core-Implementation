"""تست‌های cipher.py: رمز سزار تعمیم‌یافته روی بایت."""
import cipher
import config


def test_roundtrip_arbitrary_bytes():
    original = b"the quick brown fox \x00\x01\xff jumps over 123 !@#"
    encrypted = cipher.encrypt(original)
    assert encrypted != original
    assert cipher.decrypt(encrypted) == original


def test_roundtrip_empty_bytes():
    assert cipher.decrypt(cipher.encrypt(b"")) == b""


def test_roundtrip_all_256_byte_values():
    """هر ۲۵۶ مقدار ممکن یک بایت باید بی‌نقص رفت‌وبرگشت کنه."""
    all_bytes = bytes(range(256))
    assert cipher.decrypt(cipher.encrypt(all_bytes)) == all_bytes


def test_shift_matches_config():
    """هر بایت دقیقاً باید با CIPHER_SHIFT_KEY جابه‌جا بشه (mod 256)."""
    shift = config.CIPHER_SHIFT_KEY % 256
    sample = bytes([0, 1, 200, 255])
    encrypted = cipher.encrypt(sample)
    expected = bytes((b + shift) % 256 for b in sample)
    assert encrypted == expected


def test_encrypted_output_same_length():
    data = os_urandom_stub(37)
    assert len(cipher.encrypt(data)) == len(data)


def os_urandom_stub(n):
    import os
    return os.urandom(n)
