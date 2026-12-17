"""Kerberos against PSK in a sweep: the ratio of every cost, and whether it counts as "close".

The rule was fixed before the final sweep and is the same for every metric: the 95% confidence
interval of the ratio Kerberos / PSK (below 1: Kerberos is cheaper) is

    close          if it lies entirely at or below 1.25
    worse          if it lies entirely above 1.25
    inconclusive   otherwise

Over all numbers of pairs, a metric is close only if it is close at every one of them, and worse if
it is worse at any. The ratio is taken per repeat, where both modes carried the same QKD sessions
(same seed), and averaged on a log scale (geometric mean, Student t).
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qkdsim.bench.plot import KIB, MIB, MS, US, Row, _ratio, _sum, mean_ci95
from qkdsim.bench.summary import read_csv, write_csv

LIMIT = 1.25
PSK, KRB = "psk-hmac", "kerberos-mic"


@dataclass(frozen=True)
class Metric:
    key: str
    title: str
    value: Callable[[Row], float | None]
    unit: str
    divisor: float
    per_process: bool = False   # measured once per process, so it has no separate rounds
    main: bool = True


_AUTH_CPU = ("alice_auth_msg_cpu_ns_mean", "bob_auth_msg_cpu_ns_mean")
_AUTH_CALLS = ("alice_auth_msg_calls_mean", "bob_auth_msg_calls_mean")
_WIRE = ("alice_hs_bytes_sent_mean", "alice_hs_bytes_recv_mean",
         "alice_qkd_bytes_sent_mean", "alice_qkd_bytes_recv_mean")
METRICS = (
    Metric("auth_time", "Time to authenticated", _sum("alice_session_ready_ns_mean"), "ms", MS),
    Metric("key_time", "Time to key", _sum("alice_session_end_ns_mean"), "ms", MS),
    Metric("cpu_message", "CPU per message", _ratio(_AUTH_CPU, _AUTH_CALLS), "µs", US),
    Metric("bytes_message", "Added bytes per message",
           _ratio(("alice_auth_overhead_bytes_mean", "bob_auth_overhead_bytes_mean"),
                  _AUTH_CALLS), "B", 1),
    Metric("ram", "Process RAM (peak RSS)",
           lambda r: None if (v := _sum("alice_proc_peak_rss_bytes_mean",
                                        "bob_proc_peak_rss_bytes_mean")(r)) is None else v / 2,
           "MiB", MIB, per_process=True),
    Metric("auth_time_slowest", "Time to authenticated, slowest pair",
           _sum("alice_session_ready_ns_max"), "ms", MS, main=False),
    Metric("key_time_slowest", "Time to key, slowest pair",
           _sum("alice_session_end_ns_max"), "ms", MS, main=False),
    Metric("wire", "All classical bytes per session", _sum(*_WIRE), "KiB", KIB, main=False),
)
# The KDC has no PSK counterpart, so its load is extra cost and gets no ratio. The PSK handshake is
# just one nonce each way; it counts in "All classical bytes per session".
KDC = (
    ("kdc_cpu", "KDC CPU per run", _sum("kdc_cpu_ns"), "ms", MS),
    ("kdc_cpu_request", "KDC CPU per request", _ratio(("kdc_cpu_ns",),
                                                      ("kdc_as_req", "kdc_tgs_req")), "µs", US),
    ("kdc_requests", "KDC requests per run", _sum("kdc_as_req", "kdc_tgs_req"), "", 1),
    ("kdc_ram", "KDC RAM (peak RSS)", _sum("kdc_peak_rss_bytes"), "MiB", MIB),
    ("handshake_bytes", "Handshake bytes between Alice and Bob",
     _sum("alice_hs_bytes_sent_mean", "alice_hs_bytes_recv_mean"), "B", 1),
)


def verdict(low: float, high: float) -> str:
    return "close" if high <= LIMIT else "worse" if low > LIMIT else "inconclusive"


def overall(verdicts: list[str]) -> str:
    if "worse" in verdicts:
        return "worse"
    return "close" if verdicts and set(verdicts) == {"close"} else "inconclusive"


def ratio_ci95(kerberos: dict[str, float], psk: dict[str, float]) -> tuple[float, float, float]:
    """Geometric mean of the per-repeat ratios, and its 95% interval. At least 2 repeats."""
    logs = [math.log(kerberos[r] / psk[r]) for r in sorted(kerberos.keys() & psk.keys())]
    if len(logs) < 2:
        raise ValueError("a confidence interval needs at least 2 repeats of both modes")
    m, h = mean_ci95(logs)
    return math.exp(m), math.exp(m - h), math.exp(m + h)


def usable(batch: Path) -> list[Row]:
    return [r for r in read_csv(batch / "runs.csv") if r["keys_match_all"] == "True"]


def compare(rows: list[Row]) -> list[dict[str, Any]]:
    """One row per metric, round and number of pairs."""
    out: list[dict[str, Any]] = []
    for m in METRICS:
        for rnd in sorted({r["round"] for r in rows}):
            if m.per_process and rnd != "0":
                continue
            for n in sorted({int(r["pairs"]) for r in rows}):
                got: dict[str, dict[str, float]] = {}
                for r in rows:
                    if r["round"] == rnd and int(r["pairs"]) == n \
                            and (v := m.value(r)) is not None:
                        got.setdefault(r["variant"], {})[r["repeat"]] = v / m.divisor
                if PSK not in got or KRB not in got:
                    continue
                ratio, low, high = ratio_ci95(got[KRB], got[PSK])
                row: dict[str, Any] = {"metric": m.key, "title": m.title, "main": m.main,
                                       "unit": m.unit,
                                       "round": "both" if m.per_process else rnd, "pairs": n,
                                       "repeats": len(got[KRB].keys() & got[PSK].keys())}
                for name, variant in (("none", "none"), ("psk", PSK), ("kerberos", KRB)):
                    if variant in got:
                        row[name], row[f"{name}_ci95"] = mean_ci95(list(got[variant].values()))
                diff = [got[KRB][k] - got[PSK][k] for k in got[KRB].keys() & got[PSK].keys()]
                row["difference"], row["difference_ci95"] = mean_ci95(diff)
                row.update(ratio=ratio, ratio_low=low, ratio_high=high,
                           verdict=verdict(low, high))
                out.append(row)
    return out


def kdc_rows(rows: list[Row]) -> list[dict[str, Any]]:
    """The KDC's load and the handshake size. KDC readings cover all rounds of a run."""
    out = []
    for key, title, value, unit, div in KDC:
        for n in sorted({int(r["pairs"]) for r in rows}):
            vals = [v / div for r in rows if r["variant"] == KRB and r["round"] == "0"
                    and int(r["pairs"]) == n and (v := value(r)) is not None]
            if vals:
                mean, ci = mean_ci95(vals)
                out.append({"metric": key, "title": title, "unit": unit, "pairs": n,
                            "kerberos": mean, "kerberos_ci95": ci})
    return out


_ROUND = {"0": "first contact", "1": "tickets cached", "both": "whole process"}


def markdown(rows: list[dict[str, Any]], kdc: list[dict[str, Any]]) -> str:
    lines = ["| Metric | Session | Pairs | PSK | Kerberos | Difference | Ratio (95% CI) "
             "| Verdict |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault((r["title"], r["round"]), []).append(r)
        lines.append(
            f"| {r['title']} ({r['unit']}) | {_ROUND.get(r['round'], r['round'])} | {r['pairs']} "
            f"| {r['psk']:.4g} ± {r['psk_ci95']:.2g} | {r['kerberos']:.4g} ± "
            f"{r['kerberos_ci95']:.2g} | {r['difference']:+.3g} ± {r['difference_ci95']:.2g} "
            f"| {r['ratio']:.2f} ({r['ratio_low']:.2f}–{r['ratio_high']:.2f}) | {r['verdict']} |")
    lines += ["", "| Metric | Session | Over all numbers of pairs |", "| --- | --- | --- |"]
    for (title, rnd), members in groups.items():
        lines.append(f"| {title} | {_ROUND.get(rnd, rnd)} | "
                     f"**{overall([r['verdict'] for r in members])}** |")
    lines += ["", "| Kerberos only | Pairs | Mean ± 95% CI |", "| --- | --- | --- |"]
    lines += [f"| {r['title']} | {r['pairs']} | {r['kerberos']:.4g} ± {r['kerberos_ci95']:.2g} "
              f"{r['unit']} |" for r in kdc]
    return "\n".join(lines) + "\n"


def compare_batch(batch: Path) -> tuple[Path, Path]:
    rows = usable(batch)
    table, kdc = compare(rows), kdc_rows(rows)
    if not table:
        raise ValueError(f"{batch} has no configuration with both psk and kerberos")
    write_csv(table + kdc, batch / "compare.csv")
    md = batch / "compare.md"
    md.write_text(markdown(table, kdc), encoding="utf-8")
    return batch / "compare.csv", md
