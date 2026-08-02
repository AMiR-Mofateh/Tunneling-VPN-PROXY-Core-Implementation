"""
موتور تطبیق قوانین فایروال -  ۶  فاز ۲

قانون‌ها تو دیتابیس 
(جدول firewall_rules)
نگه داشته می‌شن؛ این ماژول فقط منطق تطبیق یک مقصد مشخص با لیست قوانین یک کاربر رو پیاده می‌کنه
عمداً چیزی رو کش نمی‌کنه - هر بار مستقیم از دیتابیس می‌خونه - چون طبق
معیار ارزیابی بخش ۶.۳، تغییر یک قانون از پنل وب باید همون لحظه روی
بستهٔ بعدی اثر بذاره، نه بعد از یک تاخیر یا ری‌استارت سرور

منطق اولویت: قانون‌های اختصاصی همون کاربر 
(user-scope)
قبل از قانون‌های سراسری 
(global)
چک می‌شن، چون یک استثنای مشخص برای یک کاربر باید بتونه
یک محدودیت کلی رو 
override
کنه. اولین قانونی که تطبیق پیدا کنه (برآیپی /پورت مقصد) تصمیم نهایی رو می‌گیره؛ اگه هیچ قانونی تطبیق نکرد، پیش‌فرض
باز 
(Accept)
است
"""

import database


def is_blocked(user_id: int, dest_ip: str, dest_port) -> bool:
    """خروجی 
    True
    یعنی این مقصد باید 
    Drop
    بشه"""
    rules = database.get_applicable_rules(user_id)
    user_rules = [r for r in rules if r["scope"] == "user"]
    global_rules = [r for r in rules if r["scope"] == "global"]

    for rule in user_rules + global_rules:
        if _rule_matches(rule, dest_ip, dest_port):
            return rule["action"] == "block"

    return False


def _rule_matches(rule: dict, dest_ip: str, dest_port) -> bool:
    """
    dest_ip/dest_port
    برابر 
    None
    در یک قانون یعنی 
    Wildcard (هر مقدار)"""
    if rule["dest_ip"] is not None and rule["dest_ip"] != dest_ip:
        return False
    if rule["dest_port"] is not None and dest_port is not None and rule["dest_port"] != dest_port:
        return False
    return True