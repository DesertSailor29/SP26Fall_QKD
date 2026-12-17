"""The host-side benchmark code that does not need Docker: compose generation, summaries,
statistics."""

import json

import pytest

from qkdsim.bench import __main__ as cli
from qkdsim.bench import compose as gen
from qkdsim.bench import runner, summary
from qkdsim.bench.compose import RunSpec
from qkdsim.bench.plot import mean_ci95, series
from qkdsim.bench.runner import parse_mode


def spec(tmp_path, **kw):
    return RunSpec(**{"mode": "psk", "pairs": 2, "run_id": "r1", "run_dir": tmp_path, **kw})


# --- compose -----------------------------------------------------------------------------------

def test_one_container_per_party_and_own_secrets_only(tmp_path):
    doc = gen.build(spec(tmp_path, pairs=3))
    assert set(doc["services"]) == {"alice1", "bob1", "alice2", "bob2", "alice3", "bob3"}
    alice2 = doc["services"]["alice2"]
    cmd = alice2["command"]
    assert cmd[:5] == ["alice", "--id", "alice2", "--peer", "bob2"]
    assert "bob2:5000" in cmd and "bob2:5001" in cmd
    mounts = {v["target"]: v for v in alice2["volumes"]}
    assert mounts["/secrets"]["source"].endswith("secrets/alice2") and mounts["/secrets"][
        "read_only"]
    assert mounts["/control"]["read_only"] and not mounts["/results"]["read_only"]
    assert alice2["user"] == f"{spec(tmp_path).uid}:{spec(tmp_path).gid}"


def test_kerberos_adds_a_kdc_and_client_config(tmp_path):
    doc = gen.build(spec(tmp_path, mode="kerberos", krb_protect="wrap"), "pw")
    assert doc["services"]["kdc"]["environment"]["KDC_MASTER_PASSWORD"] == "pw"
    assert "ports" not in doc["services"]["kdc"]
    bob = doc["services"]["bob1"]
    assert any(v["target"] == "/etc/krb5.conf" for v in bob["volumes"])
    assert bob["command"][bob["command"].index("--krb-protect") + 1] == "wrap"
    assert "kdc" not in gen.build(spec(tmp_path))["services"]


def test_eve_sits_on_the_quantum_link(tmp_path):
    doc = gen.build(spec(tmp_path, pairs=1, eve=True))
    assert "eve1:5001" in doc["services"]["alice1"]["command"]
    assert "bob1:5001" in doc["services"]["eve1"]["command"]
    with pytest.raises(ValueError):
        spec(tmp_path, pairs=2, eve=True)


def test_fibre_model_goes_to_bob_and_post_processing_to_both(tmp_path):
    doc = gen.build(spec(tmp_path, pairs=1, error_rate=0.05, loss=0.5, ec="none", pa="none"))
    bob, alice = doc["services"]["bob1"]["command"], doc["services"]["alice1"]["command"]
    assert bob[bob.index("--error-rate") + 1] == "0.05" and bob[bob.index("--loss") + 1] == "0.5"
    assert "--error-rate" not in alice and "--loss" not in alice
    for cmd in (alice, bob):
        assert cmd[cmd.index("--ec") + 1] == "none" and cmd[cmd.index("--pa") + 1] == "none"
    with pytest.raises(ValueError):
        spec(tmp_path, loss=1.0)
    with pytest.raises(ValueError):
        spec(tmp_path, ec="ldpc")


def test_a_seed_gives_every_mode_the_same_sessions(tmp_path):
    def seeds(**kw):
        services = gen.build(spec(tmp_path, **kw), "pw")["services"]
        return {n: s["command"][s["command"].index("--seed") + 1]
                for n, s in services.items() if "--seed" in s.get("command", [])}

    psk = seeds(seed=1, repeat=3)
    assert psk == seeds(seed=1, repeat=3, mode="kerberos")
    assert psk["alice1"] == psk["bob1"] != psk["alice2"]
    assert not set(psk.values()) & set(seeds(seed=1, repeat=4).values())
    assert seeds() == {}   # OS randomness


def test_no_secrets_stay_in_the_run_folder(tmp_path):
    s = spec(tmp_path, mode="kerberos")
    s.dirs()
    (tmp_path / "secrets" / "bob1" / "bob1.keytab").write_bytes(b"key")
    path = gen.write(s, "master-password")
    assert "master-password" in path.read_text()
    gen.remove_secrets(tmp_path, "master-password")
    assert not (tmp_path / "secrets").exists() and "master-password" not in path.read_text()
    assert json.loads(path.read_text())["services"]["kdc"]


def test_spec_validation_and_dirs(tmp_path):
    with pytest.raises(ValueError):
        spec(tmp_path, mode="ldap")
    with pytest.raises(ValueError):
        spec(tmp_path, pairs=0)
    s = spec(tmp_path)
    s.dirs()
    assert (tmp_path / "results" / "bob2").is_dir() and (tmp_path / "secrets" / "alice1").is_dir()
    assert json.loads(gen.write(s).read_text())["services"]


@pytest.mark.parametrize("token,expected", [
    ("none", ("none", "mic")), ("kerberos", ("kerberos", "mic")),
    ("kerberos-wrap", ("kerberos", "wrap")), ("psk", ("psk", "mic"))])
def test_parse_mode(token, expected):
    assert parse_mode(token) == expected


@pytest.mark.parametrize("token", ["psk-wrap", "kerberos-gcm", "ldap"])
def test_parse_mode_rejects(token):
    with pytest.raises(ValueError):
        parse_mode(token)


# --- Windows / Docker Desktop -------------------------------------------------------------------

def test_spec_without_posix_user_ids(tmp_path, monkeypatch):
    monkeypatch.delattr(gen.os, "getuid")
    monkeypatch.delattr(gen.os, "getgid")
    assert gen.build(spec(tmp_path))["services"]["bob1"]["user"] == "1000:1000"


@pytest.mark.parametrize("argv", [["--modes", "none,psk", "--pairs", "1,2,4"],
                                  ["--modes", "none", "psk", "--pairs", "1", "2", "4"]])
def test_sweep_lists_with_commas_or_split_by_powershell(argv, monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "_campaign", lambda modes, pairs, args: seen.append((modes, pairs)))
    cli.main(["sweep", *argv])
    assert seen == [(["none", "psk"], [1, 2, 4])]


def test_start_time_is_in_the_containers_clock(tmp_path, monkeypatch):
    class FakeCompose:   # a VM whose clock is an hour ahead
        def exec(self, service, *cmd):
            return str(runner.time.time_ns() + 3600 * 10**9).encode() + b"\n"

    monkeypatch.setattr(runner.sys, "platform", "linux")
    assert runner._clock_skew_ns(FakeCompose(), "alice1") == 0
    monkeypatch.setattr(runner.sys, "platform", "win32")
    skew = runner._clock_skew_ns(FakeCompose(), "alice1")
    assert skew == pytest.approx(3600 * 10**9, abs=10**9)
    s = spec(tmp_path)
    s.dirs()
    t0 = runner._write_start(s, skew)
    assert t0 - runner.time.time_ns() == pytest.approx(3601 * 10**9, abs=10**9)
    assert (tmp_path / "control" / "start").read_text() == str(t0)


# --- summary -----------------------------------------------------------------------------------

def _fake_run(batch, run_id, pairs, ready_ms, mismatch=False):
    d = batch / run_id
    (d / "results").mkdir(parents=True)
    (d / "run.json").write_text(json.dumps({
        "run_id": run_id, "mode": "kerberos", "variant": "kerberos-mic", "pairs": pairs,
        "pulses": 100, "rounds": 1, "krb_protect": "mic", "repeat": 0, "wall_s": 1.0,
        "failed_parties": [], "kdc": {"kdc_cpu_ns": 5000, "kdc_as_req": pairs}}))
    for i in range(1, pairs + 1):
        for role, node, peer in (("alice", f"alice{i}", f"bob{i}"), ("bob", f"bob{i}",
                                                                       f"alice{i}")):
            fp = "x" if not (mismatch and role == "bob") else "y"
            events = [
                {"event": "session", "node": node, "peer": peer, "extra": {
                    "role": role, "mode": "kerberos", "round": 0, "fingerprint": fp,
                    "ready_ns": ready_ms[i - 1] * 1e6, "storage_bytes": 100}},
                {"event": "process_end", "node": node, "peer": peer, "extra": {
                    "role": role, "mode": "kerberos", "peak_rss_bytes": 30e6}},
            ]
            (d / "results" / node).mkdir()
            (d / "results" / node / "events.jsonl").write_text(
                "\n".join(json.dumps(e) for e in events) + "\n")


def test_summary_rows_and_aggregates(tmp_path):
    _fake_run(tmp_path, "a", 2, [10, 30])
    _fake_run(tmp_path, "b", 1, [5], mismatch=True)
    parties_csv, runs_csv = summary.summarize(tmp_path)
    parties = summary.read_csv(parties_csv)
    assert len(parties) == 6
    assert {r["keys_match"] for r in parties if r["run_id"] == "a"} == {"True"}
    assert {r["keys_match"] for r in parties if r["run_id"] == "b"} == {"False"}
    runs = {r["run_id"]: r for r in summary.read_csv(runs_csv)}
    a = runs["a"]
    assert float(a["alice_ready_ns_mean"]) == 20e6 and float(a["alice_ready_ns_max"]) == 30e6
    assert float(a["alice_proc_peak_rss_bytes_mean"]) == 30e6
    assert a["kdc_cpu_ns"] == "5000" and a["keys_match_all"] == "True"
    assert runs["b"]["keys_match_all"] == "False"


def test_failed_runs_are_left_out(tmp_path):
    _fake_run(tmp_path, "a", 1, [10])
    meta = json.loads((tmp_path / "a" / "run.json").read_text())
    meta["error"] = "DockerError: boom"
    (tmp_path / "a" / "run.json").write_text(json.dumps(meta))
    _, runs = summary.summarize(tmp_path)
    assert summary.read_csv(runs) == []


def test_session_times_start_at_t0_then_at_each_session(tmp_path):
    _fake_run(tmp_path, "a", 1, [10])
    path = tmp_path / "a" / "results" / "alice1" / "events.jsonl"
    later = {"event": "session", "node": "alice1", "peer": "bob1", "extra": {
        "role": "alice", "mode": "kerberos", "round": 1, "fingerprint": "x",
        "t_start_ns": 50, "ready_ns": 57, "end_ns": 90}}
    first = json.loads(path.read_text().splitlines()[0])
    first["extra"]["t_start_ns"] = 4e6   # after the Kerberos login, which has to count
    path.write_text(json.dumps(first) + "\n" + json.dumps(later) + "\n")
    rows = {r["round"]: r for r in summary.party_rows(tmp_path / "a") if r["role"] == "alice"}
    assert rows[0]["session_ready_ns"] == 10e6
    assert rows[1]["session_ready_ns"] == 7 and rows[1]["session_end_ns"] == 40


# --- statistics --------------------------------------------------------------------------------

def test_mean_ci95():
    assert mean_ci95([5.0]) == (5.0, 0.0)
    m, h = mean_ci95([1.0, 2.0, 3.0])
    assert m == 2.0 and h == pytest.approx(4.303 * 1.0 / 3 ** 0.5)


def test_series_groups_by_variant_and_pairs():
    rows = [{"variant": "psk-hmac", "pairs": "2", "v": "4"},
            {"variant": "psk-hmac", "pairs": "2", "v": "6"},
            {"variant": "psk-hmac", "pairs": "1", "v": "1"},
            {"variant": "none", "pairs": "1", "v": ""}]
    s = series(rows, lambda r: float(r["v"]) if r["v"] else None, divisor=1)
    assert list(s) == ["psk-hmac"]
    assert [(n, m) for n, m, _ in s["psk-hmac"]] == [(1, 1.0), (2, 5.0)]
