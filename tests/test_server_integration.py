"""
Full server path, in-process and over real sockets: v2 handshake -> AAA ->
multiplexed proxy stream -> a real local TCP upstream -> accounting, traffic
log, firewall, kick, brute-force lockout and the live snapshot used by the panel.
"""
import socket
import threading
import time

import pytest

import config
import database
import mux
import protocol
import server as server_module


@pytest.fixture()
def upstream():
    """A local TCP service that answers every line with its upper-case version."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=_echo_upper, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()
    listener.close()


def _echo_upper(conn):
    with conn:
        while True:
            data = conn.recv(65536)
            if not data:
                return
            conn.sendall(data.upper())


@pytest.fixture()
def vpn(fresh_db, monkeypatch):
    monkeypatch.setattr(config, "ACCOUNTING_FLUSH_INTERVAL", 0)
    instance = server_module.VPNServer()
    yield instance
    instance.running = False


def _connect(vpn, username="student", password=None, mode="proxy", mux_requested=True):
    client_sock, server_sock = socket.socketpair()
    handler = threading.Thread(target=vpn._handle_client, args=(server_sock, ("127.0.0.1", 50000)), daemon=True)
    handler.start()
    channel = protocol.client_handshake(client_sock)
    protocol.send_json(client_sock, {"type": "auth", "username": username,
                                     "password": password or config.CLIENT_PASSWORD,
                                     "mode": mode, "mux": mux_requested})
    response = protocol.recv_json(client_sock)
    return client_sock, channel, response, handler


def _closed_row(user_id, timeout=15.0):
    """Wait until the server has persisted the end of the user's latest session (robust under CPU load)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        row = database.list_sessions_for_user(user_id)[0]
        if row["status"] != "active":
            return row
        time.sleep(0.05)
    raise AssertionError("the server never closed the session")


def test_mux_proxy_session_end_to_end(vpn, upstream):
    client_sock, channel, response, handler = _connect(vpn)
    assert response["type"] == "auth_ok" and response["mux"] is True
    client_mux = mux.Multiplexer(channel, role="client")
    threading.Thread(target=client_mux.run, daemon=True).start()

    stream = client_mux.open_stream(*upstream)
    assert stream.status == 0
    stream.write(b"hello through the tunnel\n")
    assert stream.read() == b"HELLO THROUGH THE TUNNEL\n"

    snapshot = vpn.live_snapshot()
    assert len(snapshot["sessions"]) == 1
    live = snapshot["sessions"][0]
    assert live["mux"] is True and live["channel"]["secure"] is True
    assert live["streams"]["active"] == 1

    stream.close_write()
    client_mux.close("done")
    client_sock.close()
    handler.join(timeout=5)

    session_row = _closed_row(database.get_user_by_username("student")["id"])
    assert session_row["status"] == "closed"
    assert session_row["cipher"] == "aead"
    assert session_row["bytes_up"] == 25 and session_row["bytes_down"] == 25
    assert database.list_traffic_log()[0]["dest_port"] == upstream[1]


def test_firewall_blocks_stream_with_not_allowed(vpn, upstream):
    database.add_firewall_rule("global", "block", dest_ip="127.0.0.1", dest_port=upstream[1])
    client_sock, channel, response, handler = _connect(vpn)
    client_mux = mux.Multiplexer(channel, role="client")
    threading.Thread(target=client_mux.run, daemon=True).start()
    try:
        stream = client_mux.open_stream(*upstream)
        assert stream.status == 0x02
        vpn.flow_log.flush()  # flow rows are written asynchronously (off the CONNECT path)
        assert database.list_traffic_log()[0]["blocked"] == 1
    finally:
        client_mux.close()
        client_sock.close()
        handler.join(timeout=5)


def test_kick_closes_tunnel_and_records_reason(vpn):
    client_sock, channel, response, handler = _connect(vpn)
    client_mux = mux.Multiplexer(channel, role="client", on_control=lambda message: received.append(message))
    received = []
    threading.Thread(target=client_mux.run, daemon=True).start()
    assert vpn.kick_session(response["session_id"], reason="maintenance") is True
    handler.join(timeout=5)
    deadline = time.time() + 5
    while not client_mux.closed and time.time() < deadline:
        time.sleep(0.05)
    assert received and received[0]["type"] == "kick"
    row = _closed_row(database.get_user_by_username("student")["id"])
    assert (row["status"], row["close_reason"]) == ("kicked", "kicked")
    client_sock.close()


def test_repeated_wrong_passwords_lock_the_address_out(vpn, monkeypatch):
    monkeypatch.setattr(vpn.auth_guard, "max_failures", 3)
    for _ in range(3):
        client_sock, _, response, handler = _connect(vpn, password="wrong")
        assert response["reason"] == "invalid_credentials"
        client_sock.close()
        handler.join(timeout=5)
    client_sock, _, response, handler = _connect(vpn)  # correct password, but locked out
    assert response["reason"] == "too_many_attempts"
    assert response["retry_after"] > 0
    client_sock.close()
    handler.join(timeout=5)
    assert any("locked out" in e["message"] for e in database.list_events())


def test_v1_client_is_refused_by_default(vpn):
    client_sock, server_sock = socket.socketpair()
    handler = threading.Thread(target=vpn._handle_client, args=(server_sock, ("127.0.0.1", 50001)), daemon=True)
    handler.start()
    protocol.send_json(client_sock, {"type": "auth", "username": "student", "password": "x", "mode": "proxy"})
    assert protocol.recv_json(client_sock)["reason"] == "legacy_cipher_disabled"
    handler.join(timeout=5)
    client_sock.close()


def test_update_rate_limit_to_unlimited_on_live_session_does_not_crash(vpn):
    client_sock, channel, response, handler = _connect(vpn)
    try:
        user_id = database.get_user_by_username("student")["id"]
        assert vpn.update_rate_limit_for_user(user_id, None) == 1  # v1: TypeError -> HTTP 500
        session = vpn.active_sessions()[0]
        assert session.upload_limiter.unlimited
        assert vpn.update_rate_limit_for_user(user_id, 2048) == 1
        assert session.download_limiter.rate_bps == 2048
    finally:
        client_sock.close()
        handler.join(timeout=5)


def test_blocking_a_user_disconnects_live_sessions(vpn):
    client_sock, channel, response, handler = _connect(vpn)
    user_id = database.get_user_by_username("student")["id"]
    assert vpn.kick_user_sessions(user_id, "Account blocked", close_reason="blocked") == 1
    row = _closed_row(user_id)
    assert row["close_reason"] == "blocked"
    client_sock.close()


def test_kick_wakes_a_handler_already_blocked_in_recv(vpn):
    """The client ignores the kick message: the server alone must end the session (Windows regression)."""
    client_sock, channel, response, handler = _connect(vpn)
    time.sleep(0.5)  # the server thread is now parked inside recv()
    user_id = database.get_user_by_username("student")["id"]
    assert vpn.kick_user_sessions(user_id, "Account blocked", close_reason="blocked") == 1
    handler.join(timeout=5)
    assert not handler.is_alive()
    assert _closed_row(user_id, timeout=5)["close_reason"] == "blocked"
    client_sock.close()


def test_start_up_warns_while_the_public_defaults_are_in_use(fresh_db, monkeypatch, capsys):
    monkeypatch.setattr(config, "CIPHER_SUITE", "aead")
    monkeypatch.setattr(config, "TUNNEL_PSK", config.DEFAULT_TUNNEL_PSK)
    server_module.VPNServer._warn_about_default_secrets()
    output = capsys.readouterr().out
    assert "VPN_TUNNEL_PSK" in output
    assert "default password" in output


def test_start_up_is_quiet_once_the_defaults_are_changed(fresh_db, monkeypatch, capsys):
    monkeypatch.setattr(config, "TUNNEL_PSK", "a-private-lab-secret")
    admin = database.get_user_by_username(config.DEFAULT_ADMIN_USERNAME)
    database.set_password(admin["id"], "a-much-better-password")
    server_module.VPNServer._warn_about_default_secrets()
    assert capsys.readouterr().out == ""
