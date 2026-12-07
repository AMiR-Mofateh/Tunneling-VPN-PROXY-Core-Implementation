"""
Stream multiplexing (mux.py) over a real v2 secure channel: many streams on one
tunnel, flow control with a tiny window, resets, refusals and tunnel teardown.
"""
import os
import socket
import threading
import time

import pytest

import mux
import protocol


def _secure_pair():
    client_sock, server_sock = socket.socketpair()
    holder = {}
    thread = threading.Thread(target=lambda: holder.update(server=protocol.server_accept(server_sock)))
    thread.start()
    client_channel = protocol.client_handshake(client_sock)
    thread.join(timeout=10)
    return client_sock, server_sock, client_channel, holder["server"]


@pytest.fixture()
def tunnel():
    """A client and a server Multiplexer whose open handler echoes every stream back."""
    client_sock, server_sock, client_channel, server_channel = _secure_pair()

    def echo_handler(stream, request):
        if request.get("host") == "refuse.me":
            server_mux.reply(stream, 0x02)
            return
        server_mux.reply(stream, 0x00)
        while True:
            data = stream.read()
            if not data:
                stream.close_write()
                return
            stream.write(data)

    server_mux = mux.Multiplexer(server_channel, role="server", open_handler=echo_handler,
                                 chunk_size=4096, initial_window=16 * 1024)
    client_mux = mux.Multiplexer(client_channel, role="client", chunk_size=4096, initial_window=16 * 1024)
    threads = [threading.Thread(target=m.run, daemon=True) for m in (server_mux, client_mux)]
    for thread in threads:
        thread.start()
    yield client_mux, server_mux
    client_mux.close("test over")
    server_mux.close("test over")
    client_sock.close()
    server_sock.close()


def _round_trip(client_mux, payload: bytes) -> bytes:
    stream = client_mux.open_stream("echo.local", 7)
    assert stream.status == 0
    received = bytearray()
    reader = threading.Thread(target=lambda: _drain(stream, received))
    reader.start()
    stream.write(payload)
    stream.close_write()
    reader.join(timeout=20)
    client_mux.forget(stream.id)
    return bytes(received)


def _drain(stream, sink):
    while True:
        data = stream.read()
        if not data:
            return
        sink.extend(data)


def test_large_payload_survives_flow_control(tunnel):
    client_mux, _ = tunnel
    payload = os.urandom(600 * 1024)  # ~37x the 16 KB window
    assert _round_trip(client_mux, payload) == payload


def test_many_concurrent_streams_share_one_tunnel(tunnel):
    client_mux, server_mux = tunnel
    payloads = [os.urandom(50_000 + index) for index in range(12)]
    results = [None] * len(payloads)

    def worker(index):
        results[index] = _round_trip(client_mux, payloads[index])

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(len(payloads))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert results == payloads
    assert server_mux.streams_opened == 12
    assert server_mux.streams_peak >= 2  # genuinely concurrent


def test_refused_stream_reports_the_socks_reply_code(tunnel):
    client_mux, _ = tunnel
    stream = client_mux.open_stream("refuse.me", 443)
    assert stream.status == 0x02


def test_reset_propagates_to_the_peer(tunnel):
    client_mux, server_mux = tunnel
    stream = client_mux.open_stream("echo.local", 7)
    stream.reset("user cancelled")
    deadline = time.time() + 5
    while server_mux.active_streams and time.time() < deadline:
        time.sleep(0.05)
    assert server_mux.active_streams == 0


def test_closing_the_tunnel_resets_every_stream(tunnel):
    client_mux, _ = tunnel
    stream = client_mux.open_stream("echo.local", 7)
    client_mux.close("network down")
    with pytest.raises(mux.StreamClosed):
        stream.read()
    with pytest.raises(mux.StreamClosed):
        client_mux.open_stream("echo.local", 7)


def test_server_refuses_streams_beyond_the_limit():
    client_sock, server_sock, client_channel, server_channel = _secure_pair()
    started = threading.Event()

    def slow_handler(stream, request):
        server_mux.reply(stream, 0)
        started.set()
        stream.read()

    server_mux = mux.Multiplexer(server_channel, role="server", open_handler=slow_handler, max_streams=1)
    client_mux = mux.Multiplexer(client_channel, role="client")
    for m in (server_mux, client_mux):
        threading.Thread(target=m.run, daemon=True).start()
    try:
        first = client_mux.open_stream("a", 1)
        assert first.status == 0
        second = client_mux.open_stream("b", 2)
        assert second.status == 0x01
    finally:
        client_mux.close()
        server_mux.close()
        client_sock.close()
        server_sock.close()
