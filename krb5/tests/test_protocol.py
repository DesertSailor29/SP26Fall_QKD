"""alice.py and bob.py as real processes, authenticated by a real MIT KDC.

Attackers sit on the wire as proxies: Alice is pointed at the proxy instead of at Bob, so the
protocol code under test is unchanged. The KDC is started here with its own database.
"""

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

pytest.importorskip("gssapi")
if not shutil.which("krb5kdc"):
    pytest.skip("needs the MIT KDC: run these in Docker, see README.md", allow_module_level=True)

import bb84  # noqa: E402
import krb  # noqa: E402

APP = Path(krb.__file__).parent
CLASSICAL, QUANTUM = ("127.0.0.1", 5000), ("127.0.0.1", 5001)
KDC_PORT = 8888


# ---------------------------------------------------------------- KDC, Bob, Alice

def wait_for_port(port, process):
    for _ in range(100):
        assert process.poll() is None, "the process stopped before it was listening"
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    pytest.fail(f"nothing is listening on port {port}")


@pytest.fixture(scope="session")
def realm(tmp_path_factory):
    """A fresh KDC with alice (who has a ticket) and Bob's keytab -> the environment to use it."""
    d = tmp_path_factory.mktemp("kdc")
    (d / "krb5.conf").write_text(f"""[libdefaults]
    default_realm = PROJECT.TEST
    dns_lookup_kdc = false
    rdns = false
    udp_preference_limit = 1
[realms]
    PROJECT.TEST = {{
        kdc = 127.0.0.1:{KDC_PORT}
    }}
""")
    (d / "kdc.conf").write_text(f"""[kdcdefaults]
    kdc_listen = {KDC_PORT}
    kdc_tcp_listen = {KDC_PORT}
[realms]
    PROJECT.TEST = {{
        database_name = {d}/principal
        key_stash_file = {d}/stash
        default_principal_flags = +preauth
    }}
""")
    env = os.environ | {
        "KRB5_CONFIG": f"{d}/krb5.conf",
        "KRB5_KDC_PROFILE": f"{d}/kdc.conf",
        "KRB5_KTNAME": f"FILE:{d}/bob.keytab",
        "KRB5CCNAME": f"FILE:{d}/ccache",
        "PYTHONUNBUFFERED": "1",
        "QKD_TIMEOUT": "6",
    }

    def sh(*cmd, **kwargs):
        subprocess.run(cmd, env=env, check=True, capture_output=True, text=True, **kwargs)

    sh("kdb5_util", "create", "-s", "-r", "PROJECT.TEST", "-P", "test-master")
    sh("kadmin.local", "addprinc", "-pw", "test-alice", "alice")
    sh("kadmin.local", "addprinc", "-randkey", "bob/localhost")
    sh("kadmin.local", "ktadd", "-k", f"{d}/bob.keytab", "bob/localhost")
    kdc = subprocess.Popen(["krb5kdc", "-n"], env=env)
    try:
        wait_for_port(KDC_PORT, kdc)
        sh("kinit", "alice", input="test-alice\n")
        yield env
    finally:
        kdc.terminate()
        kdc.wait()


@pytest.fixture
def bob(realm, tmp_path):
    """Bob, listening -> a function that returns what he has printed so far."""
    log = tmp_path / "bob.log"
    with log.open("w") as out:
        process = subprocess.Popen([sys.executable, "bob.py"], cwd=APP, env=realm,
                                   stdout=out, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            if "Listening" in log.read_text():
                break
            assert process.poll() is None, log.read_text()
            time.sleep(0.1)
        yield log.read_text
    finally:
        process.terminate()
        process.wait()


def run_alice(env, *options, classical=CLASSICAL, quantum=QUANTUM):
    """-> (exit code, output)"""
    done = subprocess.run(
        [sys.executable, "alice.py", "-n", "4000", "--bob", "{}:{}".format(*classical),
         "--quantum", "{}:{}".format(*quantum), *options],
        cwd=APP, env=env, capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout + done.stderr


def wait_for(text, output):
    """Bob may print his last lines just after Alice has exited."""
    for _ in range(50):
        if text in output():
            return
        time.sleep(0.1)
    pytest.fail(f"{text!r} not in Bob's output:\n{output()}")


# ---------------------------------------------------------------- attackers on the wire

@contextmanager
def classical_mitm(to_bob=None, to_alice=None):
    """Relay the classical channel. A hook gets the list of frames seen so far in its direction
    and returns the frame to deliver in place of the last one.

    Frame 0 is the Kerberos token. After it, every message is two frames: data, then MIC."""

    def relay(src, dst, hook):
        seen = []
        try:
            while True:
                seen.append(krb.recv_frame(src))
                krb.send_frame(dst, hook(seen) if hook else seen[-1])
        except OSError:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def serve():
        alice_side, _ = server.accept()
        with alice_side, socket.create_connection(CLASSICAL) as bob_side:
            back = threading.Thread(target=relay, args=(bob_side, alice_side, to_alice))
            back.start()
            relay(alice_side, bob_side, to_bob)
            back.join()

    with socket.create_server(("127.0.0.1", 0)) as server:
        threading.Thread(target=serve, daemon=True).start()
        yield server.getsockname()


@contextmanager
def quantum_mitm(attack):
    """Catch the pulses, deliver attack(pulses) to Bob: a list of pulses, or raw bytes."""

    def serve():
        alice_side, _ = server.accept()
        with alice_side:
            pulses = json.loads(krb.recv_frame(alice_side))
        pulses = attack(pulses)
        with socket.create_connection(QUANTUM) as bob_side:
            if isinstance(pulses, bytes):
                bob_side.sendall(pulses)
                bob_side.recv(1)  # hold the line until Bob hangs up
            else:
                krb.send_frame(bob_side, json.dumps(pulses).encode())

    with socket.create_server(("127.0.0.1", 0)) as server:
        threading.Thread(target=serve, daemon=True).start()
        yield server.getsockname()


# ---------------------------------------------------------------- the scenarios

def test_normal_run_gives_both_the_same_key(realm, bob):
    code, out = run_alice(realm)
    assert code == 0, out
    assert "authenticated as alice@PROJECT.TEST to bob/localhost@PROJECT.TEST" in out
    assert "QBER on" in out and ": 0.0% " in out
    assert "Keys match: True" in out
    wait_for("Keys match: True", bob)


def test_intercept_resend_is_detected(realm, bob):
    code, out = run_alice(realm, "--eve")
    assert code == 1
    assert "ABORT: QBER above the threshold" in out
    wait_for("ABORT: QBER above the threshold", bob)


def test_eve_cannot_wait_for_the_bases(realm, bob):
    """Eve holds the pulses back, hoping to read Alice's bases off the classical channel (signed,
    but readable) and then measure without errors. Alice must not announce them before Bob has
    the pulses, so Eve learns nothing and has to guess."""
    announced = threading.Event()
    bases = []

    def watch(seen):
        if len(seen) == 2:  # Alice's first message after the Kerberos token
            bases.extend(json.loads(seen[-1])["bases"])
            announced.set()
        return seen[-1]

    saw_bases_in_time = []

    def delayed_measurement(pulses):
        saw_bases_in_time.append(announced.wait(timeout=3))
        guess = bases if saw_bases_in_time[0] else bb84.random_bits(len(pulses))
        return [(bb84.measure(p, b), b) for p, b in zip(pulses, guess, strict=True)]

    with classical_mitm(to_bob=watch) as classical, quantum_mitm(delayed_measurement) as quantum:
        code, out = run_alice(realm, classical=classical, quantum=quantum)
    assert saw_bases_in_time == [False], "Eve read Alice's bases while she still held the pulses"
    assert code == 1
    assert "ABORT: QBER above the threshold" in out


def test_changed_message_is_rejected_by_bob(realm, bob):
    def flip_first_basis(seen):
        if len(seen) != 2:
            return seen[-1]
        msg = json.loads(seen[-1])
        msg["bases"][0] ^= 1
        return json.dumps(msg).encode()

    with classical_mitm(to_bob=flip_first_basis) as classical:
        code, out = run_alice(realm, classical=classical)
    assert code == 1, out
    wait_for("ABORT: message rejected, MIC check failed", bob)


def test_eve_cannot_turn_bobs_abort_into_accept(realm, bob):
    def forge_decision(seen):
        if len(seen) == 4:  # Bob's second message: the QBER and his decision
            return json.dumps({"qber": 0.0, "decision": "ACCEPT"}).encode()
        return seen[-1]

    with classical_mitm(to_alice=forge_decision) as classical:
        code, out = run_alice(realm, "--eve", classical=classical)
    assert code == 1
    assert "ABORT: message rejected, MIC check failed" in out
    assert "ACCEPT" not in out


def test_replayed_message_is_rejected(realm, bob):
    """Alice's first message again, with its own valid MIC, in place of her second one."""
    def replay(seen):
        return seen[-3] if len(seen) in (4, 5) else seen[-1]

    with classical_mitm(to_bob=replay) as classical:
        code, out = run_alice(realm, classical=classical)
    assert code == 1, out
    wait_for("ABORT: message rejected, MIC check failed", bob)


def test_no_ticket_no_session(realm, bob, tmp_path):
    code, out = run_alice(realm | {"KRB5CCNAME": f"FILE:{tmp_path}/empty"})
    assert code == 1
    assert "Kerberos error" in out and "kinit alice" in out
    assert "Traceback" not in out
    assert "authenticated" not in bob()


# ---------------------------------------------------------------- one bad session must not stop Bob

def frame(data):
    return struct.pack("!I", len(data)) + data


def assert_bob_still_works(env, bob):
    code, out = run_alice(env)
    assert code == 0, f"{out}\n--- Bob:\n{bob()}"
    assert "Keys match: True" in out


# The quantum link is not authenticated, so anyone can send Bob anything there.
@pytest.mark.parametrize("sent", [
    pytest.param(frame(b"[1]"), id="not-pairs"),
    pytest.param(frame(b"[[0, 7]]"), id="not-bits"),
    pytest.param(frame(b"[]"), id="no-pulses"),
    pytest.param(frame(b'{"a": 1}'), id="not-a-list"),
    pytest.param(frame(b"\xff"), id="not-text"),
    pytest.param(frame(b"[" * 200_000), id="deeply-nested"),
    pytest.param(struct.pack("!I", 2**32 - 1), id="4-GiB-announced"),
    pytest.param(b"", id="silence"),
    pytest.param(frame(b"[[0, 0], [1, 1]]"), id="too-few-pulses"),
])
def test_bad_pulses_end_only_that_session(realm, bob, sent):
    with quantum_mitm(lambda pulses: sent) as quantum:
        code, out = run_alice(realm, quantum=quantum)
    assert code == 1
    assert "Traceback" not in out + bob()
    assert "Final key" not in out + bob()
    assert_bob_still_works(realm, bob)


def test_huge_frame_before_the_login_is_refused(realm, bob):
    with socket.create_connection(CLASSICAL, timeout=3) as eve:
        eve.sendall(struct.pack("!I", 2**32 - 1))
        assert eve.recv(1) == b"", "Bob must hang up without waiting for the data"
    assert_bob_still_works(realm, bob)


def test_pulses_of_a_failed_session_are_not_used_in_the_next(realm, bob):
    """Eve gets to the quantum port just before Alice. That session fails, and Alice's connection
    is still waiting at Bob. He must not take it for the pulses of the next session."""
    def jump_the_queue(seen):
        if len(seen) == 1:  # Bob's Kerberos answer: Alice has not sent any pulses yet
            with socket.create_connection(QUANTUM) as eve:
                krb.send_frame(eve, b"[1]")
        return seen[-1]

    with classical_mitm(to_alice=jump_the_queue) as classical:
        code, _ = run_alice(realm, classical=classical)
    assert code == 1
    assert_bob_still_works(realm, bob)
