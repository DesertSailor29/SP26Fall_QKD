"""Channel contract (in-memory and TCP), the metering wrappers, and the Authenticator contract
that every mode must pass. Kerberos runs the same kinds of checks in test_kerberos.py (it needs a
KDC)."""

import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from qkdsim import channel as net
from qkdsim.channel import (
    AuthenticatedChannel,
    MeteredChannel,
    TcpChannel,
    Traffic,
    channel_pair,
)
from qkdsim.interfaces import AuthError, ChannelError
from qkdsim.metrics import ListSink, MeteredSession, Timer
from qkdsim.noauth import NullAuthenticator
from qkdsim.psk import PSKAuthenticator

# --- channel contract --------------------------------------------------------------------------


@pytest.fixture
def tcp_pair():
    server = net.listen(0)
    port = server.getsockname()[1]
    client = net.connect(f"127.0.0.1:{port}")
    conn = net.accept(server, wait=5)
    server.close()
    a, b = TcpChannel(client), TcpChannel(conn)
    yield a, b
    a.close()
    b.close()


@pytest.fixture(params=["memory", "tcp"])
def pair(request, tcp_pair):
    return channel_pair(timeout=2) if request.param == "memory" else tcp_pair


def test_boundaries_and_order_are_kept(pair):
    a, b = pair
    msgs = [b"", b"x", bytes(range(256)) * 300]
    for m in msgs:
        a.send(m)
    assert [b.recv() for _ in msgs] == msgs
    b.send(b"back")
    assert a.recv() == b"back"


def test_recv_after_peer_closes_raises(pair):
    a, b = pair
    a.close()
    with pytest.raises(ChannelError):
        b.recv()


def test_non_blocking_memory_channel_raises_when_empty():
    a, b = channel_pair()
    with pytest.raises(ChannelError):
        b.recv()
    a.send(b"x")
    assert b.recv() == b"x"


def test_blocking_memory_channel_waits_for_a_thread():
    a, b = channel_pair(timeout=2)
    threading.Timer(0.05, a.send, args=(b"late",)).start()
    assert b.recv() == b"late"


def test_tcp_rejects_oversized_frames(tcp_pair):
    a, b = tcp_pair
    a.sock.sendall((net.MAX_FRAME + 1).to_bytes(4, "big"))
    with pytest.raises(ChannelError):
        b.recv()


def test_parse_addr():
    assert net.parse_addr("bob1:5000") == ("bob1", 5000)
    with pytest.raises(ValueError):
        net.parse_addr("bob")


def test_connect_gives_up_eventually():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]   # bound but not listening: connection refused
        with pytest.raises(OSError):
            net.connect(f"127.0.0.1:{port}", wait=0.2)


def _establish(auth, a, b, raw_a, raw_b):
    """Both sides at once: a handshake may need an answer from the other side."""
    with ThreadPoolExecutor(1) as pool:
        other = pool.submit(auth.establish, b, a, raw_b)
        return auth.establish(a, b, raw_a), other.result()


# --- metering ----------------------------------------------------------------------------------

def test_metered_channel_counts_per_phase_and_round_trips():
    a, b = channel_pair()
    sink = ListSink()
    m = MeteredChannel(a, record=True, sink=sink, run_id="r", variant="none", node="alice1",
                       peer="bob1")
    m.phase = "handshake"
    m.send(b"12345")
    b.send(b"abc")
    m.recv()
    m.phase = "qkd"
    b.send(b"x")
    m.recv()            # recv after recv: not a new round trip
    m.send(b"yy")
    assert m.traffic["handshake"] == Traffic(1, 1, 5, 3, 1)
    assert m.traffic["qkd"] == Traffic(1, 1, 2, 1, 0)
    assert m.total() == Traffic(2, 2, 7, 4, 1)
    assert [(r.direction, r.size) for r in m.log] == [("send", 5), ("recv", 3), ("recv", 1),
                                                      ("send", 2)]
    assert [(e.event, e.bytes_sent, e.extra["phase"]) for e in sink.events] == [
        ("send", 5, "handshake"), ("recv", 0, "handshake"), ("recv", 0, "qkd"),
        ("send", 2, "qkd")]
    assert sink.events[0].node == "alice1" and sink.events[0].component == "channel"


def test_metered_session_adds_up_overhead():
    auth = PSKAuthenticator()
    auth.enroll("a")
    auth.enroll("b")
    sa, sb = (MeteredSession(s) for s in _establish(auth, "a", "b", *channel_pair(timeout=2)))
    for _ in range(3):
        sb.unprotect(sa.protect(b"hello"))
    assert sa.calls == sb.calls == 3
    assert sa.overhead_bytes == sb.overhead_bytes == 3 * 40
    assert sa.cpu_ns >= 0 and sa.wall_ns > 0


def test_timer_measures_wall_and_cpu():
    with Timer() as t:
        sum(range(200_000))
    assert t.wall_ns > 0 and t.cpu_ns >= 0


# --- authenticator contract: every mode --------------------------------------------------------

def _none():
    return NullAuthenticator()


def _psk():
    a = PSKAuthenticator()
    a.enroll("alice1")
    a.enroll("bob1")
    return a


@pytest.fixture(params=[_none, _psk], ids=["none", "psk"])
def stack(request):
    auth = request.param()
    raw_a, raw_b = channel_pair(timeout=2)
    sa, sb = _establish(auth, "alice1", "bob1", raw_a, raw_b)
    alice, bob = AuthenticatedChannel(raw_a, sa), AuthenticatedChannel(raw_b, sb)
    return auth, alice, bob, raw_b


def test_authenticated_channel_round_trip(stack):
    auth, alice, bob, _ = stack
    for i in range(3):
        alice.send(f"m{i}".encode())
        assert bob.recv() == f"m{i}".encode()
        bob.send(b"")
        assert alice.recv() == b""
    assert isinstance(auth.storage_bytes("alice1"), int)


def test_tampering_is_caught_only_with_authentication(stack):
    auth, alice, bob, raw_b = stack
    alice.send(b'{"kind":"qber","payload":{"qber":0.30}}')
    wire = bytearray(raw_b.recv())
    i = wire.index(b"0.30")
    wire[i:i + 4] = b"0.00"          # an active attacker hides the eavesdropping
    session = bob._session
    if auth.name == "none":
        assert b"0.00" in session.unprotect(bytes(wire))   # accepted: nothing protects it
    else:
        with pytest.raises(AuthError):
            session.unprotect(bytes(wire))


def test_closing_the_authenticated_channel_closes_both(stack):
    _, alice, bob, _ = stack
    alice.close()
    with pytest.raises(ChannelError):
        bob.recv()
