"""Alice, Bob and Eve as separate processes over real TCP on localhost, the way each container
runs them, including the coordinated start and the events the benchmark reads."""

import secrets
import socket
import subprocess
import sys
import time

import pytest

from qkdsim.metrics import read_jsonl


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def node(*args, module="qkdsim.node"):
    return subprocess.Popen([sys.executable, "-m", module, *args],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def finish(proc):
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == 0, out
    return out


def fingerprint(out):
    return [line.split("(sha256)")[1].split()[0] for line in out.splitlines()
            if "fingerprint" in line]


def wait_for(path, timeout=10):
    deadline = time.monotonic() + timeout
    while not path.exists():
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.02)


def pair(tmp_path, mode, rounds=1, pulses=4000, bob_args=(), seed=None):
    cport, qport = free_ports(2)
    common = ["--mode", mode, "--rounds", str(rounds), "--run-id", "t1",
              "--start-file", str(tmp_path / "start")]
    if seed is not None:
        common += ["--seed", str(seed)]
    if mode == "psk":
        key = tmp_path / "psk.key"
        key.write_bytes(secrets.token_bytes(32))
        common += ["--psk-file", str(key)]
    bob = node("bob", "--id", "bob1", "--peer", "alice1", "--classical-port", str(cport),
               "--quantum-port", str(qport), "--results", str(tmp_path / "bob1"), *bob_args,
               *common)
    alice = node("alice", "--id", "alice1", "--peer", "bob1", "-n", str(pulses),
                 "--bob", f"127.0.0.1:{cport}", "--quantum", f"127.0.0.1:{qport}",
                 "--results", str(tmp_path / "alice1"), *common)
    wait_for(tmp_path / "bob1" / "ready")
    wait_for(tmp_path / "alice1" / "ready")
    t0 = time.time_ns() + 200_000_000
    (tmp_path / "start").write_text(str(t0))
    return alice, bob, t0


@pytest.mark.parametrize("mode", ["none", "psk"])
def test_processes_agree_and_record_events(tmp_path, mode):
    alice, bob, t0 = pair(tmp_path, mode, rounds=2, bob_args=("--loss", "0.3"))
    out_a, out_b = finish(alice), finish(bob)
    assert "ABORT" not in out_a + out_b
    assert fingerprint(out_a) == fingerprint(out_b) and len(fingerprint(out_a)) == 2

    ev_a = read_jsonl(tmp_path / "alice1" / "events.jsonl")
    ev_b = read_jsonl(tmp_path / "bob1" / "events.jsonl")
    sessions_a = [e for e in ev_a if e["event"] == "session"]
    sessions_b = [e for e in ev_b if e["event"] == "session"]
    assert [e["extra"]["round"] for e in sessions_a] == [0, 1]
    for a, b in zip(sessions_a, sessions_b, strict=True):
        x, y = a["extra"], b["extra"]
        assert x["fingerprint"] == y["fingerprint"] != ""
        assert x["ready_ns"] > 0 and x["t_start_ns"] >= 0   # nobody starts before T0
        assert x["qkd_bytes_sent"] == y["qkd_bytes_recv"] > 0
        # sifting (4) + Cascade (start, query/parity per round, done, verify, result) + PA seed
        assert x["ec_rounds"] == y["ec_rounds"] > 0
        assert x["auth_msg_calls"] == y["auth_msg_calls"] == 4 + 4 + 2 * x["ec_rounds"] + 1
        assert x["auth_overhead_bytes"] == (0 if mode == "none" else x["auth_msg_calls"] * 40)
        assert x["leaked_bits"] == y["leaked_bits"] > 0 and x["abort_reason"] == ""
        assert 2400 < x["detected_bits"] == y["detected_bits"] < 3200   # 30% lost
        assert x["key_bits"] == y["key_bits"] == x["secret_bits"] < x["corrected_bits"]
        assert a["variant"] == ("none" if mode == "none" else "psk-hmac")
    end = [e for e in ev_a if e["event"] == "process_end"][0]["extra"]
    assert end["peak_rss_bytes"] > 1_000_000
    assert end["storage_bytes"] == (0 if mode == "none" else 32)


def test_a_seed_repeats_the_session_in_another_mode(tmp_path):
    prints = {}
    for name, mode, seed in (("a", "none", 5), ("b", "psk", 5), ("c", "psk", 6)):
        (tmp_path / name).mkdir()
        alice, bob, _ = pair(tmp_path / name, mode, rounds=2, seed=seed)
        prints[name] = fingerprint(finish(alice))
        assert prints[name] == fingerprint(finish(bob))
    assert prints["a"] == prints["b"] != prints["c"]
    assert len(set(prints["a"])) == 2   # the rounds still differ from each other


def test_psk_with_different_keys_fails(tmp_path):
    cport, qport = free_ports(2)
    k1, k2 = tmp_path / "k1", tmp_path / "k2"
    k1.write_bytes(b"\x01" * 32)
    k2.write_bytes(b"\x02" * 32)
    bob = node("bob", "--id", "bob1", "--peer", "alice1", "--mode", "psk", "--psk-file", str(k2),
               "--classical-port", str(cport), "--quantum-port", str(qport))
    time.sleep(0.3)
    alice = node("alice", "--id", "alice1", "--peer", "bob1", "--mode", "psk",
                 "--psk-file", str(k1), "--bob", f"127.0.0.1:{cport}",
                 "--quantum", f"127.0.0.1:{qport}")
    out_a, _ = alice.communicate(timeout=60)
    out_b, _ = bob.communicate(timeout=60)
    # Bob speaks first; Alice rejects his message and hangs up
    assert alice.returncode == 1 and "FAILED: AuthError: bad tag" in out_a
    assert bob.returncode == 1 and "FAILED: ChannelError" in out_b


def test_alice_and_bob_run_from_their_own_modules():
    cport, qport = free_ports(2)
    bob = node("--classical-port", str(cport), "--quantum-port", str(qport), module="qkdsim.bob")
    time.sleep(0.3)
    alice = node("-n", "2000", "--bob", f"127.0.0.1:{cport}", "--quantum", f"127.0.0.1:{qport}",
                 module="qkdsim.alice")
    out_a, out_b = finish(alice), finish(bob)
    assert "Warning" not in out_a + out_b  # e.g. runpy's "found in sys.modules" double import
    assert fingerprint(out_a) == fingerprint(out_b)


def test_eve_process_is_detected():
    cport, qport, eport = free_ports(3)
    bob = node("bob", "--classical-port", str(cport), "--quantum-port", str(qport))
    eve = node("eve", "--listen-port", str(eport), "--forward", f"127.0.0.1:{qport}")
    time.sleep(0.3)
    alice = node("alice", "-n", "4000", "--bob", f"127.0.0.1:{cport}",
                 "--quantum", f"127.0.0.1:{eport}")
    out_a, out_b, out_e = finish(alice), finish(bob), finish(eve)
    assert "ABORT" in out_a and "ABORT" in out_b
    assert "intercepted 4000 pulses" in out_e
