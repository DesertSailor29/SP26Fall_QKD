"""Kerberos authenticator against a real MIT KDC in Docker, both sides on the host.

Needs Docker and python-gssapi, and takes ~10 s, so it only runs when asked:

    QKDSIM_DOCKER_TESTS=1 pytest tests/test_kerberos.py
"""

import os
import socket
import threading
import uuid

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("QKDSIM_DOCKER_TESTS") != "1",
                                reason="set QKDSIM_DOCKER_TESTS=1 to run the Docker tests")

gssapi = pytest.importorskip("gssapi")

from qkdsim.bench import provision  # noqa: E402
from qkdsim.bench.compose import RunSpec, kdc_service  # noqa: E402
from qkdsim.bench.docker import Compose, build_images  # noqa: E402
from qkdsim.channel import channel_pair  # noqa: E402
from qkdsim.interfaces import AuthError  # noqa: E402
from qkdsim.kerberos import KerberosAuthenticator  # noqa: E402
from qkdsim.protocol import run_bb84  # noqa: E402


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def kdc(tmp_path_factory):
    """A KDC with principals for one pair (alice1, qkd/bob1) and a second client (alice2)."""
    import json
    run_dir = tmp_path_factory.mktemp("krb")
    spec = RunSpec(mode="kerberos", pairs=2, run_id="test", run_dir=run_dir)
    spec.dirs()
    port = _free_port()
    (run_dir / "compose.yaml").write_text(json.dumps({
        "services": {"kdc": kdc_service(spec, uuid.uuid4().hex, publish=f"127.0.0.1:{port}")},
        "networks": {"qkd": {}}}))
    (run_dir / "krb5.conf").write_text(
        "[libdefaults]\n default_realm = PROJECT.TEST\n dns_lookup_kdc = false\n rdns = false\n"
        " dns_canonicalize_hostname = false\n udp_preference_limit = 1\n"
        f"[realms]\n PROJECT.TEST = {{\n  kdc = 127.0.0.1:{port}\n }}\n")
    build_images(kdc=True)
    compose = Compose(run_dir / "compose.yaml", f"qkdtest{os.getpid()}")
    old = os.environ.get("KRB5_CONFIG")
    os.environ["KRB5_CONFIG"] = str(run_dir / "krb5.conf")
    try:
        compose.up("kdc")
        provision.wait_for_kdc(compose)
        provision.kerberos(compose, spec)
        yield run_dir, compose
    finally:
        compose.down()
        if old is None:
            os.environ.pop("KRB5_CONFIG", None)
        else:
            os.environ["KRB5_CONFIG"] = old


def _auths(kdc, protect="mic", alice="alice1", bob="bob1"):
    run_dir, _ = kdc
    sec = run_dir / "secrets"
    a = KerberosAuthenticator(str(sec / alice / f"{alice}.keytab"), initiator=True,
                              protect=protect, ccache=str(run_dir / f"cc_{alice}_{protect}"))
    b = KerberosAuthenticator(str(sec / bob / f"{bob}.keytab"), initiator=False, protect=protect)
    return a, b


def _sessions(kdc, protect="mic", alice="alice1", expect="alice1"):
    a, b = _auths(kdc, protect, alice=alice)
    raw_a, raw_b = channel_pair(timeout=10)
    out = {}

    def bob_side():
        try:
            out["b"] = b.establish("bob1", expect, raw_b)
        except Exception as e:  # noqa: BLE001
            out["err"] = e
            raw_b.close()

    t = threading.Thread(target=bob_side)
    t.start()
    try:
        sa = a.establish(alice, "bob1", raw_a)
    finally:
        t.join(15)
    if "err" in out:
        raise out["err"]
    return sa, out["b"], a, b


@pytest.mark.parametrize("protect", ["mic", "wrap"])
def test_messages_get_through_both_ways(kdc, protect):
    sa, sb, _, _ = _sessions(kdc, protect)
    for i in range(5):
        assert sb.unprotect(sa.protect(f"msg {i}".encode())) == f"msg {i}".encode()
        assert sa.unprotect(sb.protect(b"ack")) == b"ack"
    assert sb.unprotect(sa.protect(b"")) == b""


@pytest.mark.parametrize("protect", ["mic", "wrap"])
def test_tampered_message_is_rejected(kdc, protect):
    sa, sb, _, _ = _sessions(kdc, protect)
    for pos in (5, -1):
        wire = bytearray(sa.protect(b"bases: 0110"))
        wire[pos] ^= 0x01
        with pytest.raises(AuthError):
            sb.unprotect(bytes(wire))


@pytest.mark.parametrize("protect", ["mic", "wrap"])
def test_replay_is_rejected(kdc, protect):
    sa, sb, _, _ = _sessions(kdc, protect)
    wire = sa.protect(b"go ahead")
    sb.unprotect(wire)
    with pytest.raises(AuthError):
        sb.unprotect(wire)


@pytest.mark.parametrize("protect", ["mic", "wrap"])
def test_reordering_is_rejected(kdc, protect):
    sa, sb, _, _ = _sessions(kdc, protect)
    _first, second = sa.protect(b"1"), sa.protect(b"2")
    with pytest.raises(AuthError):
        sb.unprotect(second)


@pytest.mark.parametrize("protect", ["mic", "wrap"])
def test_reflection_is_rejected(kdc, protect):
    sa, _, _, _ = _sessions(kdc, protect)
    with pytest.raises(AuthError):
        sa.unprotect(sa.protect(b"my own message"))


def test_message_from_another_session_is_rejected(kdc):
    sa1, _, _, _ = _sessions(kdc)
    _, sb2, _, _ = _sessions(kdc)
    with pytest.raises(AuthError):
        sb2.unprotect(sa1.protect(b"meant for another session"))


def test_wrong_client_is_refused(kdc):
    # alice2 has a valid ticket for bob1's service, but bob1 expects alice1
    with pytest.raises(AuthError):
        _sessions(kdc, alice="alice2", expect="alice1")


def test_mic_session_does_not_accept_wrap_tokens(kdc):
    sa, _, _, _ = _sessions(kdc, "wrap")
    _, sb, _, _ = _sessions(kdc, "mic")
    with pytest.raises(AuthError):
        sb.unprotect(sa.protect(b"x"))


def test_storage_and_timings_are_reported(kdc):
    _, _, a, b = _sessions(kdc)
    assert a.storage_bytes("alice1") > b.storage_bytes("bob1") > 0   # keytab + ccache vs keytab
    assert a.last_handshake["tgs_wall_ns"] > 0


def test_bb84_over_kerberos(kdc):
    a, b = _auths(kdc)
    r = run_bb84(2000, seed=1, auth=a, bob_auth=b, alice_id="alice1", bob_id="bob1")
    assert r.keys_match and not r.aborted
