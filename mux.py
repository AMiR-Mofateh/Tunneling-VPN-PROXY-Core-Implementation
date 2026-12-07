"""
Many proxied TCP connections over ONE tunnel (v2 -- course bonus 6.2, multiplexing).

v1 proxy mode opened a brand-new TCP connection to the server -- and ran a
full authentication (200 000 PBKDF2 rounds) -- for every connection the
browser made. v2 authenticates once and carries every SOCKS connection as a
numbered stream inside the same encrypted tunnel.

Stream frames (payload starts with a 4-byte big-endian stream id):
    0x10 OPEN    client -> server   JSON {"host": ..., "port": ...}
    0x11 REPLY   server -> client   1-byte SOCKS5 reply code (0 = connected)
    0x12 DATA    both ways          stream bytes
    0x13 FIN     both ways          sender is done writing (TCP half-close)
    0x14 RESET   both ways          abort the stream (UTF-8 reason)
    0x15 WINDOW  both ways          4-byte credit returned by the receiver

Flow control: each stream starts with MUX_INITIAL_WINDOW bytes of credit per
direction; a writer blocks when it runs out and the reader hands credit back
as the application really consumes data. Memory per stream is therefore
bounded, and the single tunnel reader thread only ever enqueues -- one slow
consumer can never stall the other streams.
"""
import collections
import json
import socket
import struct
import threading
import time

import config
import protocol

FRAME_STREAM_OPEN = 0x10
FRAME_STREAM_REPLY = 0x11
FRAME_STREAM_DATA = 0x12
FRAME_STREAM_FIN = 0x13
FRAME_STREAM_RESET = 0x14
FRAME_STREAM_WINDOW = 0x15

_STREAM_FRAMES = {FRAME_STREAM_OPEN, FRAME_STREAM_REPLY, FRAME_STREAM_DATA,
                  FRAME_STREAM_FIN, FRAME_STREAM_RESET, FRAME_STREAM_WINDOW}

_REP_GENERAL_FAILURE = 0x01


class StreamClosed(Exception):
    """The stream (or the whole tunnel) was reset or closed."""


class MuxStream:
    def __init__(self, mux: "Multiplexer", stream_id: int, meta: dict = None):
        self.mux = mux
        self.id = stream_id
        self.meta = meta or {}
        self.status = None
        self.opened = threading.Event()
        self.reset_reason = None
        self.bytes_sent = 0
        self.bytes_received = 0
        self.created = time.monotonic()
        self._cond = threading.Condition()
        self._send_window = mux.initial_window
        self._inbound = collections.deque()
        self._inbound_bytes = 0
        self._inbound_eof = False
        self._unacked = 0
        self._fin_sent = False
        self._reset_sent = False

    # -- called by the tunnel reader thread ---------------------------------------

    def _on_data(self, data: bytes) -> None:
        with self._cond:
            if self.reset_reason is not None:
                return
            self._inbound.append(data)
            self._inbound_bytes += len(data)
            overflow = self._inbound_bytes > 2 * self.mux.initial_window
            self._cond.notify_all()
        if overflow:
            self.reset("peer ignored flow control")

    def _on_fin(self) -> None:
        with self._cond:
            self._inbound_eof = True
            self._cond.notify_all()

    def _on_reset(self, reason: str) -> None:
        with self._cond:
            if self.reset_reason is None:
                self.reset_reason = reason or "reset"
            self._cond.notify_all()
        self.opened.set()

    def _on_window(self, increment: int) -> None:
        with self._cond:
            self._send_window += increment
            self._cond.notify_all()

    def _on_reply(self, status: int) -> None:
        self.status = status
        self.opened.set()

    # -- used by the pump threads -------------------------------------------------

    def _dead(self) -> bool:
        return self.reset_reason is not None or self.mux.closed

    def write(self, data: bytes) -> None:
        """Send bytes to the peer, blocking while the flow-control window is exhausted."""
        view = memoryview(data)
        offset = 0
        while offset < len(data):
            with self._cond:
                while self._send_window <= 0 and not self._dead():
                    self._cond.wait(0.5)
                if self._dead():
                    raise StreamClosed(self.reset_reason or self.mux.close_reason or "tunnel closed")
                size = min(len(data) - offset, self._send_window, self.mux.chunk_size)
                self._send_window -= size
            self.mux.send_frame(FRAME_STREAM_DATA, self.id, bytes(view[offset:offset + size]))
            offset += size
            self.bytes_sent += size

    def read(self) -> bytes:
        """Next chunk from the peer; b"" means the peer half-closed (EOF)."""
        credit = 0
        with self._cond:
            while not self._inbound and not self._inbound_eof and not self._dead():
                self._cond.wait(0.5)
            if self._inbound:
                data = self._inbound.popleft()
                self._inbound_bytes -= len(data)
                self._unacked += len(data)
                if self._unacked >= max(1, self.mux.initial_window // 4):
                    credit, self._unacked = self._unacked, 0
            elif self._inbound_eof:
                return b""
            else:
                raise StreamClosed(self.reset_reason or self.mux.close_reason or "tunnel closed")
        if credit:
            try:
                self.mux.send_frame(FRAME_STREAM_WINDOW, self.id, struct.pack(">I", credit))
            except StreamClosed:
                pass
        self.bytes_received += len(data)
        return data

    def close_write(self) -> None:
        if self._fin_sent or self._dead():
            return
        self._fin_sent = True
        try:
            self.mux.send_frame(FRAME_STREAM_FIN, self.id)
        except StreamClosed:
            pass

    def reset(self, reason: str = "reset") -> None:
        with self._cond:
            if self.reset_reason is None:
                self.reset_reason = reason
            already_sent, self._reset_sent = self._reset_sent, True
            self._cond.notify_all()
        self.opened.set()
        if not already_sent and not self.mux.closed:
            try:
                self.mux.send_frame(FRAME_STREAM_RESET, self.id, reason.encode("utf-8")[:200])
            except StreamClosed:
                pass


class Multiplexer:
    def __init__(self, channel: "protocol.Channel", role: str, open_handler=None, on_control=None,
                 chunk_size: int = None, initial_window: int = None, max_streams: int = None):
        self.channel = channel
        self.role = role
        self.open_handler = open_handler
        self.on_control = on_control
        self.chunk_size = chunk_size or config.MUX_CHUNK_SIZE
        self.initial_window = initial_window or config.MUX_INITIAL_WINDOW
        self.max_streams = max_streams or config.MUX_MAX_STREAMS
        self.closed = False
        self.close_reason = None
        self.streams_opened = 0
        self.streams_peak = 0
        self._streams = {}
        self._lock = threading.Lock()
        self._next_id = 1

    @property
    def active_streams(self) -> int:
        with self._lock:
            return len(self._streams)

    def stream_list(self) -> list:
        with self._lock:
            streams = list(self._streams.values())
        now = time.monotonic()
        return [{"id": s.id, "host": s.meta.get("host"), "port": s.meta.get("port"),
                 "bytes_sent": s.bytes_sent, "bytes_received": s.bytes_received,
                 "age": round(now - s.created, 1)} for s in streams]

    def send_frame(self, frame_type: int, stream_id: int, payload: bytes = b"") -> None:
        if self.closed:
            raise StreamClosed(self.close_reason or "tunnel closed")
        try:
            self.channel.send(frame_type, struct.pack(">I", stream_id) + payload)
        except OSError as exc:
            self.close(f"tunnel send failed: {exc}")
            raise StreamClosed(str(exc)) from exc

    def _register(self, stream: MuxStream) -> None:
        self._streams[stream.id] = stream
        self.streams_opened += 1
        self.streams_peak = max(self.streams_peak, len(self._streams))

    def forget(self, stream_id: int) -> None:
        with self._lock:
            self._streams.pop(stream_id, None)

    # -- client side ------------------------------------------------------------------

    def open_stream(self, host: str, port: int, timeout: float = 20.0) -> MuxStream:
        with self._lock:
            if self.closed:
                raise StreamClosed(self.close_reason or "tunnel closed")
            stream_id = self._next_id
            self._next_id += 2
            stream = MuxStream(self, stream_id, {"host": host, "port": port})
            self._register(stream)
        self.send_frame(FRAME_STREAM_OPEN, stream_id, json.dumps({"host": host, "port": port}).encode("utf-8"))
        if not stream.opened.wait(timeout):
            stream.reset("open timed out")
            self.forget(stream_id)
            raise StreamClosed("open timed out")
        if stream.reset_reason is not None:
            self.forget(stream_id)
            raise StreamClosed(stream.reset_reason)
        return stream

    # -- server side ----------------------------------------------------------------------

    def reply(self, stream: MuxStream, status: int) -> None:
        stream.status = status
        self.send_frame(FRAME_STREAM_REPLY, stream.id, bytes([status]))

    def _handle_open(self, stream_id: int, body: bytes) -> None:
        try:
            request = json.loads(body.decode("utf-8"))
            if not isinstance(request, dict):
                raise ValueError("not an object")
        except (UnicodeDecodeError, ValueError):
            self.send_frame(FRAME_STREAM_REPLY, stream_id, bytes([_REP_GENERAL_FAILURE]))
            return
        with self._lock:
            refused = (self.role != "server" or self.open_handler is None
                       or stream_id in self._streams or len(self._streams) >= self.max_streams)
            if not refused:
                stream = MuxStream(self, stream_id, request)
                self._register(stream)
        if refused:
            self.send_frame(FRAME_STREAM_REPLY, stream_id, bytes([_REP_GENERAL_FAILURE]))
            return
        threading.Thread(target=self._run_handler, args=(stream, request),
                         name=f"mux-stream-{stream_id}", daemon=True).start()

    def _run_handler(self, stream: MuxStream, request: dict) -> None:
        try:
            self.open_handler(stream, request)
        except Exception as exc:
            stream.reset(f"server error: {exc}")
        finally:
            self.forget(stream.id)

    # -- reader loop ---------------------------------------------------------------------------

    def run(self) -> None:
        """Dispatch frames until the tunnel closes. Run it on a dedicated thread."""
        reason = "tunnel closed"
        try:
            while not self.closed:
                frame_type, payload = self.channel.recv()
                if frame_type == protocol.FRAME_CONTROL:
                    message = json.loads(payload.decode("utf-8"))
                    if self.on_control is not None:
                        self.on_control(message)
                    continue
                if frame_type not in _STREAM_FRAMES or len(payload) < 4:
                    raise protocol.ProtocolError(f"Unexpected frame type {frame_type} on a multiplexed tunnel")
                (stream_id,) = struct.unpack(">I", payload[:4])
                body = payload[4:]
                if frame_type == FRAME_STREAM_OPEN:
                    self._handle_open(stream_id, body)
                    continue
                with self._lock:
                    stream = self._streams.get(stream_id)
                if stream is None:
                    continue
                if frame_type == FRAME_STREAM_DATA:
                    stream._on_data(body)
                elif frame_type == FRAME_STREAM_WINDOW and len(body) >= 4:
                    stream._on_window(struct.unpack(">I", body[:4])[0])
                elif frame_type == FRAME_STREAM_FIN:
                    stream._on_fin()
                elif frame_type == FRAME_STREAM_REPLY and body:
                    stream._on_reply(body[0])
                elif frame_type == FRAME_STREAM_RESET:
                    stream._on_reset(body.decode("utf-8", errors="replace") or "reset by peer")
                    self.forget(stream_id)
        except protocol.ConnectionClosed:
            reason = "tunnel closed by peer"
        except (protocol.ProtocolError, OSError, ValueError) as exc:
            reason = str(exc) or exc.__class__.__name__
        finally:
            self.close(reason)

    def close(self, reason: str = None) -> None:
        with self._lock:
            if self.closed:
                return
            self.closed = True
            self.close_reason = reason
            streams = list(self._streams.values())
            self._streams.clear()
        for stream in streams:
            stream._on_reset(reason or "tunnel closed")


# --- pumps: glue between a real socket and a stream ------------------------------------------

def pump_socket_to_stream(sock: socket.socket, stream: MuxStream, chunk_size: int, before_write=None,
                          after_write=None) -> None:
    try:
        while True:
            data = sock.recv(chunk_size)
            if not data:
                stream.close_write()
                return
            if before_write is not None:
                before_write(len(data))
            stream.write(data)
            if after_write is not None:
                after_write(len(data))
    except StreamClosed:
        pass
    except OSError as exc:
        stream.reset(f"socket read failed: {exc}")


def pump_stream_to_socket(stream: MuxStream, sock: socket.socket, before_write=None, after_write=None) -> None:
    try:
        while True:
            data = stream.read()
            if not data:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            if before_write is not None:
                before_write(len(data))
            sock.sendall(data)
            if after_write is not None:
                after_write(len(data))
    except StreamClosed:
        _abort(sock)
    except OSError as exc:
        stream.reset(f"socket write failed: {exc}")
        _abort(sock)


def _abort(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def splice(sock: socket.socket, stream: MuxStream, chunk_size: int, inbound_hooks=(None, None),
           outbound_hooks=(None, None)) -> None:
    """
    Relay both directions until both are finished. inbound = socket -> stream,
    outbound = stream -> socket; hooks are (before_write, after_write) callables
    receiving the byte count (rate limiting and accounting live there).
    """
    outbound = threading.Thread(target=pump_stream_to_socket, args=(stream, sock, *outbound_hooks),
                                name=f"mux-out-{stream.id}", daemon=True)
    outbound.start()
    pump_socket_to_stream(sock, stream, chunk_size, *inbound_hooks)
    outbound.join()
