"""Plots of a batch: each metric against the number of simultaneous pairs, one line per mode,
mean over the repeats with a 95% confidence interval (Student t). Reads runs.csv.

Static PNGs for the report. Every mode keeps its colour and marker shape in every figure (colour
follows the mode, never its rank); lines are also labelled at their right end, so identity never
depends on colour alone. The CSV files are the table view.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Callable
from pathlib import Path

from qkdsim.bench.summary import read_csv, summarize

# Fixed slot per mode (validated categorical palette: adjacent CVD dE >= 11.8, normal >= 23.8).
STYLE = {
    "none":          ("#257de0", "o", "none"),
    "psk-hmac":      ("#f47230", "s", "PSK (HMAC)"),
    "kerberos-mic":  ("#00b894", "^", "Kerberos (MIC)"),
    "kerberos-wrap": ("#f2a600", "D", "Kerberos (wrap)"),
}
TEXT, TEXT_2, GRID = "#191919", "#666666", "#e6e6e6"

Row = dict[str, str]


def _f(row: Row, *cols: str) -> float | None:
    total = 0.0
    for c in cols:
        v = row.get(c, "")
        if v in ("", None):
            return None
        total += float(v)
    return total


def _ratio(num: tuple[str, ...], den: tuple[str, ...]) -> Callable[[Row], float | None]:
    def get(row: Row) -> float | None:
        a, b = _f(row, *num), _f(row, *den)
        return a / b if a is not None and b else None
    return get


def _sum(*cols: str) -> Callable[[Row], float | None]:
    return lambda row: _f(row, *cols)


MS, US, MIB, KIB = 1e6, 1e3, 2**20, 2**10
# name, title, value(row), unit label, divisor
FIGURES: list[tuple[str, str, Callable[[Row], float | None], str, float]] = [
    ("ready", "Time from session start until the pair is authenticated (mean over pairs)",
     _sum("alice_session_ready_ns_mean"), "ms", MS),
    ("ready_max", "Time from session start until the slowest pair is authenticated",
     _sum("alice_session_ready_ns_max"), "ms", MS),
    ("as_exchange", "Kerberos AS exchange: getting the TGT (mean over pairs)",
     _sum("alice_as_wall_ns_mean"), "ms", MS),
    ("handshake", "Pair handshake, wall time (Kerberos: TGS + AP exchange)",
     _sum("alice_handshake_wall_ns_mean"), "ms", MS),
    ("time_to_key", "Time from session start until the slowest pair has its key",
     _sum("alice_session_end_ns_max"), "ms", MS),
    ("cpu_setup", "CPU time for authentication setup, Alice + Bob (incl. AS)",
     lambda r: (_f(r, "alice_handshake_cpu_ns_mean", "bob_handshake_cpu_ns_mean") or 0)
     + (_f(r, "alice_as_cpu_ns_mean") or 0) if _f(r, "alice_handshake_cpu_ns_mean") is not None
     else None, "ms", MS),
    ("cpu_per_message", "CPU time to protect or verify one message",
     _ratio(("alice_auth_msg_cpu_ns_mean", "bob_auth_msg_cpu_ns_mean"),
            ("alice_auth_msg_calls_mean", "bob_auth_msg_calls_mean")), "µs", US),
    ("auth_cpu_per_session", "CPU time for authenticating the QKD messages of one session, "
     "Alice + Bob", _sum("alice_auth_msg_cpu_ns_mean", "bob_auth_msg_cpu_ns_mean"), "ms", MS),
    ("messages", "Authenticated classical messages per session",
     _sum("alice_auth_msg_calls_mean"), "messages", 1),
    ("error_correction", "Error correction (Cascade), wall time (Alice)",
     _sum("alice_ec_wall_ns_mean"), "ms", MS),
    ("key_bits", "Final key per session (after privacy amplification)",
     _sum("alice_key_bits_mean"), "bits", 1),
    ("cpu_process", "Total CPU time of one party process (Alice)",
     _sum("alice_proc_process_cpu_ns_mean"), "ms", MS),
    ("memory_alice", "Peak memory (RSS) of Alice's process",
     _sum("alice_proc_peak_rss_bytes_mean"), "MiB", MIB),
    ("memory_bob", "Peak memory (RSS) of Bob's process",
     _sum("bob_proc_peak_rss_bytes_mean"), "MiB", MIB),
    ("storage_alice", "Authentication material held by Alice (key, or keytab + tickets)",
     _sum("alice_storage_bytes_mean"), "bytes", 1),
    ("storage_bob", "Authentication material held by Bob (key, or keytab)",
     _sum("bob_storage_bytes_mean"), "bytes", 1),
    ("wire", "Classical-channel bytes per session, both directions",
     _sum("alice_hs_bytes_sent_mean", "alice_hs_bytes_recv_mean",
          "alice_qkd_bytes_sent_mean", "alice_qkd_bytes_recv_mean"), "KiB", KIB),
    ("kdc_cpu", "KDC CPU time per run", _sum("kdc_cpu_ns"), "ms", MS),
    ("kdc_cpu_per_request", "KDC CPU time per request (AS + TGS)",
     _ratio(("kdc_cpu_ns",), ("kdc_as_req", "kdc_tgs_req")), "µs", US),
    ("kdc_memory", "KDC peak memory (RSS of krb5kdc)", _sum("kdc_peak_rss_bytes"), "MiB", MIB),
]
OVERVIEW = ("ready", "handshake", "cpu_per_message", "memory_alice", "storage_alice", "wire")

# two-sided 95% Student t quantiles, df = 1..30
_T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179,
        2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064,
        2.060, 2.056, 2.052, 2.048, 2.045, 2.042]


def mean_ci95(values: list[float]) -> tuple[float, float]:
    """Mean and half-width of the 95% confidence interval (0 for a single value)."""
    m = statistics.fmean(values)
    if len(values) < 2:
        return m, 0.0
    t = _T95[len(values) - 2] if len(values) - 1 <= len(_T95) else 1.96
    return m, t * statistics.stdev(values) / math.sqrt(len(values))


def series(rows: list[Row], value: Callable[[Row], float | None], divisor: float
           ) -> dict[str, list[tuple[int, float, float]]]:
    """variant -> [(pairs, mean, ci)] sorted by pairs."""
    groups: dict[tuple[str, int], list[float]] = {}
    for r in rows:
        v = value(r)
        if v is not None:
            groups.setdefault((r["variant"], int(r["pairs"])), []).append(v / divisor)
    out: dict[str, list[tuple[int, float, float]]] = {}
    for (variant, n), vals in sorted(groups.items(), key=lambda kv: kv[0][1]):
        out.setdefault(variant, []).append((n, *mean_ci95(vals)))
    return out


def _draw(ax, data, title: str, unit: str, small: bool = False) -> None:
    import matplotlib.ticker as mt
    order = [v for v in STYLE if v in data] + sorted(v for v in data if v not in STYLE)
    ends = []
    for variant in order:
        pts = data[variant]
        color, marker, label = STYLE.get(variant, ("#6a4ce2", "v", variant))
        xs, ys, es = zip(*pts, strict=True)
        ax.errorbar(xs, ys, yerr=es, color=color, marker=marker, markersize=6 if small else 8,
                    linewidth=2, elinewidth=1.2, capsize=3, label=label,
                    markeredgecolor="white", markeredgewidth=1.2, zorder=3)
        ends.append((ys[-1], xs[-1], label, color, marker))
    pairs = sorted({p[0] for pts in data.values() for p in pts})
    ax.set_xscale("log", base=2)
    ax.set_xticks(pairs)
    ax.xaxis.set_major_formatter(mt.FuncFormatter(lambda x, _: f"{x:g}"))
    ax.xaxis.set_minor_locator(mt.NullLocator())
    ax.set_ylim(bottom=0)
    ax.set_xlabel("simultaneous Alice–Bob pairs", color=TEXT_2)
    ax.set_ylabel(unit, color=TEXT_2)
    ax.set_title(title, color=TEXT, loc="left", fontsize=10 if small else 12)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=TEXT_2, labelsize=8 if small else 9)
    if not small:
        _end_labels(ax, ends)


def _end_labels(ax, ends) -> None:
    """Name each line at its right end, in text ink, pushed apart so they never overlap."""
    ax.figure.canvas.draw()
    to_axes = ax.transAxes.inverted()
    placed = []
    for y, x, label, _, _ in ends:
        _, fy = to_axes.transform(ax.transData.transform((x, y)))
        placed.append([fy, label])
    placed.sort()
    gap = 0.055
    for i in range(1, len(placed)):
        placed[i][0] = max(placed[i][0], placed[i - 1][0] + gap)
    for fy, label in placed:
        ax.annotate(label, xy=(1.01, fy), xycoords="axes fraction", va="center",
                    fontsize=9, color=TEXT, annotation_clip=False)


def plot_batch(batch: Path, round_: int = 0) -> list[Path]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    runs = batch / "runs.csv"
    if not runs.exists() or "alice_session_ready_ns_mean" not in runs.read_text().split("\n")[0]:
        summarize(batch)   # missing, or written before these columns existed
    rows = [r for r in read_csv(runs) if r.get("round") == str(round_)
            and r.get("keys_match_all") == "True"]
    out_dir = batch / "plots" / f"round{round_}"
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    drawn: dict[str, tuple] = {}
    note = f"mean ± 95% CI over repeats; session round {round_}" \
           + (" (first contact)" if round_ == 0 else " (tickets cached)")
    for name, title, value, unit, div in FIGURES:
        data = series(rows, value, div)
        if not data:
            continue
        drawn[name] = (data, title, unit)
        fig, ax = plt.subplots(figsize=(8, 4.6), facecolor="white")
        _draw(ax, data, title, unit)
        ax.legend(loc="upper left", frameon=False, fontsize=9, ncols=min(4, len(data)),
                  bbox_to_anchor=(0, -0.16), labelcolor=TEXT)
        fig.text(0.01, 0.01, note, color=TEXT_2, fontsize=8)
        fig.tight_layout(rect=(0, 0.03, 0.88, 1))
        path = out_dir / f"{name}.png"
        fig.savefig(path, dpi=150)
        plt.close(fig)
        written.append(path)

    panels = [n for n in OVERVIEW if n in drawn]
    if panels:
        fig, axes = plt.subplots(2, 3, figsize=(15, 8), facecolor="white")
        for ax, name in zip(axes.flat, panels, strict=False):
            data, title, unit = drawn[name]
            _draw(ax, data, title, unit, small=True)
        for ax in list(axes.flat)[len(panels):]:
            ax.set_visible(False)
        handles, labels = axes.flat[0].get_legend_handles_labels()
        fig.legend(handles, labels, loc="lower center", ncols=len(labels), frameon=False,
                   labelcolor=TEXT)
        fig.text(0.01, 0.01, note, color=TEXT_2, fontsize=8)
        fig.tight_layout(rect=(0, 0.05, 1, 1))
        path = out_dir / "overview.png"
        fig.savefig(path, dpi=130)
        plt.close(fig)
        written.append(path)
    return written
