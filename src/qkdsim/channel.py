"""Classical channels (interfaces.Channel) and the wrappers that stack on any channel.

    InMemoryChannel       both ends in one process (tests, the single-process runner)
    TcpChannel            one TCP connection, length-prefixed frames (one process per party)
    MeteredChannel        counts messages, bytes and round trips, per phase
    AuthenticatedChannel  protects every message with a Session

A party's stack is AuthenticatedChannel(MeteredChannel(TcpChannel)): the meter sits below the
authentication, so it sees exactly what goes on the wire, and every authenticator is measured the
same way without its author doing anything.
"""

from __future__ import annotations

import queue
import socket
import struct
import time
from dataclasses import dataclass, field

from qkdsim.interfaces import Channel, ChannelError, Event, MetricsSink, Session

# --------------------------------------------------------------------------------------------
# In-memory
# --------------------------------------------------------------------------------------------

_CLOSED = object()


class InMemoryChannel:
    """One end of an in-process pipe. With timeout=0, recv() fails at once when nothing is
    waiting; with timeout > 0 it waits that many seconds (for parties running in threads)."""

    def __init__(self, inbox: queue.Queue, outbox: queue.Queue, state: dict,
                 timeout: float) -> None:
        self._inbox = inbox
        self._outbox = outbox
        self._state = state
        self._timeout = timeout

    def send(self, data: bytes) -> None:
        if self._state["closed"]:
            raise ChannelError("channel is closed")
        self._outbox.put(bytes(data))

    def recv(self) -> bytes:
        if self._state["closed"]:
            raise ChannelError("channel is closed")
        try:
            item = self._inbox.get(timeout=self._timeout) if self._timeout > 0 \
                else self._inbox.get_nowait()
        except queue.Empty:
            raise ChannelError("nothing to receive") from None
        if item is _CLOSED:
            raise ChannelError("channel is closed")
        return item

    def close(self) -> None:
        if not self._state["closed"]:
            self._state["closed"] = True
            self._inbox.put(_CLOSED)   # wake up a recv() waiting on either end
            self._outbox.put(_CLOSED)


def channel_pair(timeout: float = 0.0) -> tuple[InMemoryChannel, InMemoryChannel]:
    a_to_b: queue.Queue = queue.Queue()
    b_to_a: queue.Queue = queue.Queue()
    state = {"closed": False}
    return (InMemoryChannel(b_to_a, a_to_b, state, timeout),
            InMemoryChannel(a_to_b, b_to_a, state, timeout))


# --------------------------------------------------------------------------------------------
# TCP
# --------------------------------------------------------------------------------------------

_HEADER = struct.Struct("!I")
MAX_FRAME = 64 * 1024 * 1024
IO_TIMEOUT = 120.0


def parse_addr(addr: str) -> tuple[str, int]:
    host, sep, port = addr.rpartition(":")
    if not sep or not host:
        raise ValueError(f"expected host:port, got {addr!r}")
    return host, int(port)


def connect(addr: str, wait: float = 30.0) -> socket.socket:
    """Connect to host:port, retrying while the peer (or its DNS name) is not up yet."""
    host, port = parse_addr(addr)
    deadline = time.monotonic() + wait
    while True:
        try:
            sock = socket.create_connection((host, port), timeout=5.0)
            sock.settimeout(IO_TIMEOUT)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return sock
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)


def listen(port: int, backlog: int = 16) -> socket.socket:
    return socket.create_server(("", port), backlog=backlog)


def accept(server: socket.socket, wait: float | None = None) -> socket.socket:
    """Accept one connection. By default wait forever: a server has no reason to give up."""
    server.settimeout(wait)
    sock, _ = server.accept()
    sock.settimeout(IO_TIMEOUT)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(_HEADER.pack(len(data)) + data)


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size))
    if length > MAX_FRAME:
        raise ChannelError(f"frame of {length} bytes exceeds the limit")
    return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ChannelError("connection closed by peer")
        buf += chunk
    return bytes(buf)


class TcpChannel:
    """A Channel over one TCP connection. Socket failures become ChannelError."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def send(self, data: bytes) -> None:
        try:
            send_frame(self.sock, data)
        except OSError as e:
            raise ChannelError(f"send failed: {e}") from e

    def recv(self) -> bytes:
        try:
            return recv_frame(self.sock)
        except OSError as e:   # includes socket timeouts
            raise ChannelError(f"recv failed: {e}") from e

    def close(self) -> None:
        self.sock.close()


# --------------------------------------------------------------------------------------------
# Wrappers
# --------------------------------------------------------------------------------------------

@dataclass
class Traffic:
    messages_sent: int = 0
    messages_recv: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    round_trips: int = 0   # times this side received a reply after sending

    def add(self, other: Traffic) -> Traffic:
        return Traffic(*(a + b for a, b in zip(self.astuple(), other.astuple(), strict=True)))

    def astuple(self) -> tuple[int, ...]:
        return (self.messages_sent, self.messages_recv, self.bytes_sent, self.bytes_recv,
                self.round_trips)


@dataclass(frozen=True)
class WireRecord:
    seq: int
    phase: str
    direction: str   # "send" | "recv"
    size: int
    raw: bytes = field(repr=False)


class MeteredChannel:
    """Counts what passes through, split by `phase` (set by the caller, e.g. "handshake" before
    Authenticator.establish and "qkd" afterwards). With record=True it also keeps every message,
    which is exactly what a passive eavesdropper on the classical channel sees.

    If a sink is given, every message is also emitted as an Event (component "channel")."""

    def __init__(self, inner: Channel, *, record: bool = False, sink: MetricsSink | None = None,
                 run_id: str = "", variant: str = "", node: str = "",
                 peer: str | None = None) -> None:
        self.inner = inner
        self.phase = "default"
        self.traffic: dict[str, Traffic] = {}
        self.log: list[WireRecord] = []
        self._record = record
        self._sink = sink
        self._ids = (run_id, variant, node, peer)
        self._last: str | None = None
        self._seq = 0

    def send(self, data: bytes) -> None:
        self.inner.send(data)
        t = self.traffic.setdefault(self.phase, Traffic())
        t.messages_sent += 1
        t.bytes_sent += len(data)
        self._note("send", data)

    def recv(self) -> bytes:
        data = self.inner.recv()
        t = self.traffic.setdefault(self.phase, Traffic())
        t.messages_recv += 1
        t.bytes_recv += len(data)
        if self._last == "send":
            t.round_trips += 1
        self._note("recv", data)
        return data

    def close(self) -> None:
        self.inner.close()

    def total(self) -> Traffic:
        out = Traffic()
        for t in self.traffic.values():
            out = out.add(t)
        return out

    def _note(self, direction: str, data: bytes) -> None:
        self._last = direction
        if self._record:
            self.log.append(WireRecord(self._seq, self.phase, direction, len(data), data))
        if self._sink is not None:
            run_id, variant, node, peer = self._ids
            self._sink.emit(Event(
                run_id=run_id, variant=variant, component="channel", event=direction, node=node,
                peer=peer, bytes_sent=len(data) if direction == "send" else 0,
                extra={"phase": self.phase, "seq": self._seq, "size": len(data)},
            ))
        self._seq += 1


class AuthenticatedChannel:
    """A Channel whose messages are protected by a Session. Written once, for every scheme.

    QKD code only ever sees a Channel, so it cannot tell which authenticator is underneath."""

    def __init__(self, raw: Channel, session: Session) -> None:
        self._raw = raw
        self._session = session

    def send(self, data: bytes) -> None:
        self._raw.send(self._session.protect(data))

    def recv(self) -> bytes:
        return self._session.unprotect(self._raw.recv())

    def close(self) -> None:
        self._session.close()
        self._raw.close()
