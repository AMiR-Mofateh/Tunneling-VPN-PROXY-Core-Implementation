"""v2 firewall features: CIDR blocks, port ranges, domain rules, explain() and the hot-path cache."""
import database
import firewall


def _rule(scope="global", action="block", **fields):
    rule = {"scope": scope, "action": action, "dest_ip": None, "dest_port": None}
    rule.update(fields)
    return rule


class TestMatching:
    def test_cidr_block(self):
        rules = [_rule(dest_ip="10.0.0.0/8")]
        assert firewall.evaluate(rules, "10.20.30.40", 443)["blocked"] is True
        assert firewall.evaluate(rules, "11.0.0.1", 443)["blocked"] is False

    def test_invalid_cidr_never_matches(self):
        assert firewall.evaluate([_rule(dest_ip="999.0.0.0/8")], "10.0.0.1", 80)["blocked"] is False

    def test_port_range(self):
        rules = [_rule(dest_port=6000, dest_port_end=6010)]
        assert firewall.evaluate(rules, "1.1.1.1", 6005)["blocked"] is True
        assert firewall.evaluate(rules, "1.1.1.1", 6011)["blocked"] is False

    def test_domain_rule_covers_subdomains(self):
        rules = [_rule(dest_domain="example.com")]
        assert firewall.evaluate(rules, "1.1.1.1", 443, domain="example.com")["blocked"] is True
        assert firewall.evaluate(rules, "1.1.1.1", 443, domain="cdn.example.com")["blocked"] is True
        assert firewall.evaluate(rules, "1.1.1.1", 443, domain="badexample.com")["blocked"] is False
        assert firewall.evaluate(rules, "1.1.1.1", 443, domain=None)["blocked"] is False

    def test_wildcard_domain_patterns(self):
        assert firewall.domain_matches("*.ads.net", "x.ads.net")
        assert firewall.domain_matches("tracker*.io", "tracker42.io")
        assert not firewall.domain_matches("tracker*.io", "mytracker.io")

    def test_explain_reports_deciding_rule_and_position(self):
        rules = [_rule(dest_ip="9.9.9.9", id=1), _rule(scope="user", action="accept", dest_ip="9.9.9.9", id=2)]
        verdict = firewall.evaluate(rules, "9.9.9.9", 53)
        assert verdict["blocked"] is False
        assert verdict["rule"]["id"] == 2
        assert verdict["position"] == 1  # user rules are evaluated first
        assert verdict["chain_length"] == 2


class TestRuleCache:
    def test_cache_avoids_database_until_rules_change(self, fresh_db, monkeypatch):
        user = database.create_user("cacheuser", "pw")
        database.add_firewall_rule("global", "block", dest_ip="203.0.113.9")
        cache = firewall.RuleCache(ttl=60)
        assert cache.is_blocked(user, "203.0.113.9", 80) is True

        calls = []
        original = database.get_applicable_rules
        monkeypatch.setattr(database, "get_applicable_rules", lambda uid: calls.append(uid) or original(uid))
        for _ in range(100):
            cache.is_blocked(user, "203.0.113.9", 80)
        assert calls == []  # served from memory

        rule_id = database.list_firewall_rules()[0]["id"]
        database.delete_firewall_rule(rule_id)  # bumps the rules version
        assert cache.is_blocked(user, "203.0.113.9", 80) is False
        assert calls == [user]

    def test_ttl_expiry_reloads_rules_edited_elsewhere(self, fresh_db, monkeypatch):
        user = database.create_user("ttluser", "pw")
        cache = firewall.RuleCache(ttl=0)
        assert cache.is_blocked(user, "198.51.100.7", 80) is False
        # simulate another process inserting a rule without bumping our version counter
        with database._connect() as conn:
            conn.execute("INSERT INTO firewall_rules (scope, dest_ip, action) VALUES ('global', '198.51.100.7', 'block')")
        assert cache.is_blocked(user, "198.51.100.7", 80) is True
