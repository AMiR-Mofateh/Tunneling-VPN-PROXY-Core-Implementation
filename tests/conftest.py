"""
فیکسچرهای مشترک کل تست‌سوییت.

نکتهٔ مهم دربارهٔ ساختار پروژه: چون فایل‌های اصلی (server.py, protocol.py,
database.py, ...) ماژول‌های مسطح در ریشهٔ ریپو هستن (نه یک پکیج نصب‌شده)،
باید ریشهٔ پروژه رو به sys.path اضافه کنیم تا import هایی مثل
`import cipher` یا `import database` از داخل tests/ کار کنن. این کار رو
اینجا، یک‌بار و مرکزی، انجام می‌دیم.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

import config
import database


@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    """
    یک فایل SQLite کاملاً تازه و ایزوله برای هر تست.

    چون database.py هیچ Connection ای رو کش نمی‌کنه (هر تابع، هر بار،
    مستقیم config.DB_PATH رو می‌خونه - فایل ۰۸ راهنما)، کافیه همین یک
    مقدار رو monkeypatch کنیم تا کل لایهٔ دیتابیس روی یک فایل موقت و
    جداگانه کار کنه؛ هیچ تغییری روی vpn_service.db واقعی اعمال نمی‌شه و
    تست‌ها هیچ‌وقت با هم تداخل نمی‌کنن.
    """
    db_file = tmp_path / "test_vpn.db"
    monkeypatch.setattr(config, "DB_PATH", str(db_file))
    database.init_db()
    return str(db_file)


@pytest.fixture()
def socket_pair():
    """
    یک جفت سوکت TCP متصل به هم، کاملاً در حافظه و بدون نیاز به شبکهٔ
    واقعی یا هیچ پورتی. برای تست protocol.py / proxy_server.py که مستقیم
    با شیء socket کار می‌کنن، این دقیقاً همون رابطیه که یک اتصال TCP
    واقعی client<->server می‌داد، منتها بدون هیچ IO واقعی روی شبکه.
    """
    import socket

    left, right = socket.socketpair()
    yield left, right
    for s in (left, right):
        try:
            s.close()
        except OSError:
            pass
