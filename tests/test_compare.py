"""Kerberos / PSK ratios, the "close" rule, and the report's figures."""

import csv
import math

import pytest

from qkdsim.bench import compare

COLUMNS = {   # psk value, kerberos value
    "alice_session_ready_ns_mean": (2e6, 4e6), "alice_session_end_ns_mean": (20e6, 22e6),
    "alice_session_ready_ns_max": (3e6, 6e6), "alice_session_end_ns_max": (30e6, 33e6),
    "alice_auth_msg_cpu_ns_mean": (400e3, 800e3), "bob_auth_msg_cpu_ns_mean": (400e3, 800e3),
    "alice_auth_msg_calls_mean": (100, 100), "bob_auth_msg_calls_mean": (100, 100),
    "alice_auth_overhead_bytes_mean": (4000, 3200), "bob_auth_overhead_bytes_mean": (4000, 3200),
    "alice_proc_peak_rss_bytes_mean": (36 * 2**20, 40 * 2**20),
    "bob_proc_peak_rss_bytes_mean": (36 * 2**20, 40 * 2**20),
    "alice_hs_bytes_sent_mean": (0, 700), "alice_hs_bytes_recv_mean": (0, 200),
    "alice_qkd_bytes_sent_mean": (9000, 8800), "alice_qkd_bytes_recv_mean": (9000, 8800),
}


def rows(repeats=5):
    out = []
    for n in (1, 8):
        for rep in range(repeats):
            for rnd in ("0", "1"):
                drift = 1 + rep   # the machine is slower in later repeats, for both modes alike
                for i, variant in enumerate((compare.PSK, compare.KRB)):
                    r = {"variant": variant, "pairs": str(n), "repeat": str(rep), "round": rnd,
                         "keys_match_all": "True",
                         **{c: str(v[i] * (drift if "_ns_" in c else 1))
                            for c, v in COLUMNS.items()}}
                    if variant == compare.KRB:
                        r.update(kdc_cpu_ns="500000", kdc_as_req=str(n), kdc_tgs_req=str(n),
                                 kdc_peak_rss_bytes=str(5 * 2**20))
                    out.append(r)
    return out


@pytest.mark.parametrize("low,high,expected", [
    (0.8, 0.9, "close"), (1.1, 1.25, "close"), (1.2, 1.3, "inconclusive"),
    (1.25, 1.4, "inconclusive"), (1.26, 1.4, "worse")])
def test_verdict(low, high, expected):
    assert compare.verdict(low, high) == expected


def test_overall_needs_every_number_of_pairs():
    assert compare.overall(["close", "close"]) == "close"
    assert compare.overall(["close", "inconclusive"]) == "inconclusive"
    assert compare.overall(["inconclusive", "worse", "close"]) == "worse"
    assert compare.overall([]) == "inconclusive"


def test_ratio_is_geometric_and_pairs_the_repeats():
    ratio, low, high = compare.ratio_ci95({"0": 2.0, "1": 8.0, "9": 1.0}, {"0": 1.0, "1": 1.0})
    assert ratio == pytest.approx(4.0) and low < 4 < high
    assert low * high == pytest.approx(16)          # symmetric on a log scale
    assert math.log(high / ratio) == pytest.approx(12.706 * math.log(2), rel=1e-3)
    with pytest.raises(ValueError):
        compare.ratio_ci95({"0": 2.0}, {"0": 1.0, "1": 1.0})


def test_compare_cancels_drift_and_separates_rounds():
    table = compare.compare(rows())
    got = {(r["metric"], r["round"], r["pairs"]): r for r in table}
    r = got["auth_time", "1", 8]
    assert r["ratio"] == pytest.approx(2) and r["ratio_low"] == pytest.approx(r["ratio_high"])
    assert r["psk"] == pytest.approx(6) and r["difference"] == pytest.approx(6)   # ms
    assert r["verdict"] == "worse"
    assert got["cpu_message", "0", 1]["ratio"] == pytest.approx(2)
    assert got["key_time", "0", 1]["verdict"] == "close"
    assert got["bytes_message", "0", 1]["kerberos"] == 32
    assert ("ram", "both", 1) in got and ("ram", "0", 1) not in got


def _batch(path, data):
    path.mkdir()
    with (path / "runs.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=sorted({k for r in data for k in r}))
        w.writeheader()
        w.writerows(data)
    return path


def test_compare_batch_skips_runs_whose_keys_differ(tmp_path):
    data = rows()
    data.append({**data[0], "repeat": "9", "keys_match_all": "False"})
    table, md = compare.compare_batch(_batch(tmp_path / "b", data))
    assert "| Time to authenticated | tickets cached | **worse** |" in md.read_text()
    assert "KDC CPU per request" in md.read_text() and "repeats" in table.read_text()
    with pytest.raises(ValueError):
        compare.compare_batch(_batch(tmp_path / "c", [r for r in rows() if "psk" in r["variant"]]))


def test_report_figures(tmp_path):
    pytest.importorskip("matplotlib")
    from qkdsim.bench.figures import report_figures
    scaling = tmp_path / "scaling"
    scaling.mkdir()
    (scaling / "scaling.csv").write_text(
        "repeat,n,psk_node_bytes,krb_node_bytes,psk_network_bytes,krb_network_bytes,"
        "krb_kdc_db_bytes\n0,2,32,154,64,16769,16384\n0,100,3168,154,316800,68725,53248\n")
    (scaling / "tickets.csv").write_text("repeat,peers,cache_bytes\n0,0,1036\n0,1,1733\n"
                                         "0,99,70039\n")
    out = report_figures(scaling, _batch(tmp_path / "sweep", rows()), tmp_path / "figures")
    assert len(out) == 8 and all(f.stat().st_size > 5000 for f in out)
