"""
موتور تطبیق قوانین فایروال

قانون‌ها تو دیتابیس (جدول firewall_rules) نگه داشته می‌شن؛ این ماژول منطق
تطبیق یک مقصد مشخص با لیست قوانین یک کاربر رو پیاده می‌کنه.

منطق اولویت: قانون‌های اختصاصی همون کاربر (user-scope) قبل از قانون‌های
سراسری (global) چک می‌شن، چون یک استثنای مشخص برای یک کاربر باید بتونه یک
محدودیت کلی رو override کنه. اولین قانونی که تطبیق پیدا کنه تصمیم نهایی رو
می‌گیره؛ اگه هیچ قانونی تطبیق نکرد، پیش‌فرض باز (Accept) است.

v2:
  * dest_ip can be a single address or a CIDR block (10.0.0.0/8, 2001:db8::/32)
  * dest_port .. dest_port_end describes a port range
  * dest_domain matches a domain and all of its subdomains ("example.com",
    "*.example.com"); the domain comes from the SOCKS5 CONNECT request in proxy
    mode and from passive DNS sniffing in TUN mode
  * RuleCache keeps the per-packet path off SQLite. Rule edits made by this
    process invalidate it instantly (database.rules_version); edits made by a
    separate panel process are picked up within FIREWALL_CACHE_TTL seconds.
  * explain() returns *which* rule decided, for the panel's packet tracer.
"""
import fnmatch
import ipaddress
import threading
import time

import config
import database


def is_blocked(user_id: int, dest_ip: str, dest_port, domain: str = None) -> bool:
    """خروجی True یعنی این مقصد باید Drop بشه (همیشه مستقیم از دیتابیس می‌خونه)"""
    rules = database.get_applicable_rules(user_id)
    return evaluate(rules, dest_ip, dest_port, domain)["blocked"]


def explain(user_id: int, dest_ip: str, dest_port, domain: str = None) -> dict:
    """Like is_blocked, but also reports the deciding rule and the evaluation order."""
    rules = database.get_applicable_rules(user_id)
    return evaluate(rules, dest_ip, dest_port, domain)


def ordered(rules: list) -> list:
    user_rules = [rule for rule in rules if rule["scope"] == "user"]
    global_rules = [rule for rule in rules if rule["scope"] == "global"]
    return user_rules + global_rules


def evaluate(rules: list, dest_ip: str, dest_port, domain: str = None) -> dict:
    chain = ordered(rules)
    for position, rule in enumerate(chain, start=1):
        if _rule_matches(rule, dest_ip, dest_port, domain):
            return {
                "blocked": rule["action"] == "block",
                "action": rule["action"],
                "rule": rule,
                "position": position,
                "evaluated": position,
                "chain_length": len(chain),
            }
    return {
        "blocked": False,
        "action": "accept",
        "rule": None,
        "position": None,
        "evaluated": len(chain),
        "chain_length": len(chain),
    }


def domain_matches(pattern: str, domain: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    domain = domain.strip().lower().rstrip(".")
    if pattern.startswith("*."):
        pattern = pattern[2:]
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatch(domain, pattern)
    return domain == pattern or domain.endswith("." + pattern)


def _network(rule: dict):
    cached = rule.get("_network")
    if cached is None:
        try:
            cached = ipaddress.ip_network(rule["dest_ip"], strict=False)
        except ValueError:
            cached = False
        rule["_network"] = cached
    return cached


def _ip_matches(rule: dict, dest_ip: str) -> bool:
    pattern = rule.get("dest_ip")
    if not pattern:
        return True
    if "/" not in pattern:
        return pattern == dest_ip
    network = _network(rule)
    if not network or not dest_ip:
        return False
    try:
        return ipaddress.ip_address(dest_ip) in network
    except ValueError:
        return False


def _rule_matches(rule: dict, dest_ip: str, dest_port, domain: str = None) -> bool:
    """
    dest_ip / dest_port / dest_domain برابر None در یک قانون یعنی Wildcard.
    بستهٔ بدون پورت (ICMP) فقط بر اساس IP تطبیق داده می‌شه.
    """
    if not _ip_matches(rule, dest_ip):
        return False

    low = rule.get("dest_port")
    if low is not None and dest_port is not None:
        high = rule.get("dest_port_end")
        high = low if high is None else high
        if not (low <= dest_port <= high):
            return False

    domain_pattern = rule.get("dest_domain")
    if domain_pattern:
        if not domain or not domain_matches(domain_pattern, domain):
            return False
    return True


class RuleCache:
    """Per-user rule lists for the packet hot path (see module docstring)."""

    def __init__(self, ttl: float = None):
        self._ttl = config.FIREWALL_CACHE_TTL if ttl is None else ttl
        self._lock = threading.Lock()
        self._rules_by_user = {}
        self._version = None
        self._loaded_at = 0.0

    def invalidate(self) -> None:
        with self._lock:
            self._rules_by_user.clear()
            self._version = None

    def rules_for(self, user_id: int) -> list:
        now = time.monotonic()
        version = database.rules_version()
        with self._lock:
            if version != self._version or now - self._loaded_at > self._ttl:
                self._rules_by_user.clear()
                self._version = version
                self._loaded_at = now
            rules = self._rules_by_user.get(user_id)
        if rules is None:
            rules = database.get_applicable_rules(user_id)
            with self._lock:
                self._rules_by_user[user_id] = rules
        return rules

    def is_blocked(self, user_id: int, dest_ip: str, dest_port, domain: str = None) -> bool:
        return evaluate(self.rules_for(user_id), dest_ip, dest_port, domain)["blocked"]
