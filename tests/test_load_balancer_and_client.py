"""load_balancer.py (least-load selection) and client_core.py (endpoint resolution, auth errors)."""
import json
import socket
import threading

import pytest

import client_core
import load_balancer


def _balancer(health):
    backends = load_balancer.parse_backends("10.0.0.1:4444:8080,10.0.0.2:4444:8080,10.0.0.3:4444:8080")
    return load_balancer.LoadBalancer(backends, fetch=lambda backend: health[backend.host])


def test_parse_backends_validates_format():
    assert [b.name for b in load_balancer.parse_backends("a:1:2, b:3:4")] == ["a:1", "b:3"]
    with pytest.raises(ValueError):
        load_balancer.parse_backends("just-a-host")


def test_picks_least_loaded_healthy_backend():
    lb = _balancer({
        "10.0.0.1": {"status": "ok", "online_clients": 9, "capacity": 10},
        "10.0.0.2": {"status": "ok", "online_clients": 1, "capacity": 10},
        "10.0.0.3": {"status": "down"},
    })
    lb.check_all()
    assert lb.answer({"op": "pick"})["server"] == "10.0.0.2"


def test_round_robin_between_equally_loaded_backends():
    lb = _balancer({host: {"status": "ok", "online_clients": 0, "capacity": 1000}
                    for host in ("10.0.0.1", "10.0.0.2", "10.0.0.3")})
    lb.check_all()
    picks = [lb.answer({"op": "pick"})["server"] for _ in range(3)]
    assert sorted(picks) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_unreachable_backends_are_skipped_and_reported():
    def fetch(backend):
        raise OSError("connection refused")

    lb = load_balancer.LoadBalancer(load_balancer.parse_backends("10.0.0.9:4444:8080"), fetch=fetch)
    lb.check_all()
    assert lb.answer({"op": "pick"}) == {"error": "no healthy VPN server available"}
    assert lb.answer({"op": "status"})["backends"][0]["error"] == "connection refused"


def test_client_asks_a_live_balancer_over_tcp():
    lb = _balancer({"10.0.0.1": {"status": "ok", "online_clients": 0, "capacity": 10},
                    "10.0.0.2": {"status": "down"}, "10.0.0.3": {"status": "down"}})
    lb.check_all()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve_once():
        conn, address = listener.accept()
        lb._serve_client(conn, address)

    thread = threading.Thread(target=serve_once)
    thread.start()
    endpoint = client_core.ask_load_balancer(f"127.0.0.1:{listener.getsockname()[1]}")
    thread.join(timeout=5)
    listener.close()
    assert (endpoint.host, endpoint.port) == ("10.0.0.1", 4444)
    assert endpoint.via_balancer.startswith("127.0.0.1:")


def test_resolve_endpoint_defaults_and_overrides():
    endpoint = client_core.resolve_endpoint("203.0.113.5", 9999)
    assert (endpoint.host, endpoint.port) == ("203.0.113.5", 9999)


def test_auth_errors_are_explained():
    text = client_core.explain_auth_error("Authentication failed: quota_exhausted")
    assert "quota" in text and "portal" in text


def test_backoff_grows_and_is_capped():
    delays = client_core.backoff_delays(maximum=8)
    values = [next(delays) for _ in range(6)]
    assert values[0] < 1.3 and values[-1] <= 8 * 1.2
    assert values[3] > values[0]


def test_parse_host_port():
    assert client_core.parse_host_port("lb.example:5000", 4443) == ("lb.example", 5000)
    assert client_core.parse_host_port("lb.example", 4443) == ("lb.example", 4443)
