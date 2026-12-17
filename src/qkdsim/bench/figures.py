"""The report's four figures, as PNG (300 dpi) and PDF, from one scaling batch and one sweep.

    1_secrets_per_node    long-term secrets one node stores, against n
    2_network_total       the same over the whole network, with the KDC
    3_ticket_cache        what a Kerberos node stores once it has contacted k peers
    4_kerberos_vs_psk     Kerberos / PSK ratios of the sweep, with the limit for "close"

Colours and markers are those of plot.STYLE: they belong to the mode in every figure.
"""

from __future__ import annotations

import statistics
from collections.abc import Callable
from pathlib import Path

from qkdsim.bench import compare
from qkdsim.bench.plot import GRID, STYLE, TEXT, TEXT_2, Row
from qkdsim.bench.summary import read_csv

PSK_C, PSK_M, _ = STYLE["psk-hmac"]
KRB_C, KRB_M, _ = STYLE["kerberos-mic"]
CACHE_SIZES = (50, 200, 1000)   # networks whose PSK storage is drawn in figure 3


def size_label(v: float, _pos: object = None) -> str:
    for unit, f in (("MB", 1e6), ("kB", 1e3)):
        if v >= f:
            return f"{v / f:g} {unit}"
    return f"{v:g} B"


def means(rows: list[Row], x: str, y: str) -> tuple[list[int], list[float]]:
    groups: dict[int, list[float]] = {}
    for r in rows:
        groups.setdefault(int(r[x]), []).append(float(r[y]))
    xs = sorted(groups)
    return xs, [statistics.fmean(groups[k]) for k in xs]


def _axes(ax, title: str, xlabel: str, ylabel: str = "") -> None:
    ax.set_title(title, color=TEXT, loc="left", fontsize=11)
    ax.set_xlabel(xlabel, color=TEXT_2)
    ax.set_ylabel(ylabel, color=TEXT_2)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=TEXT_2, labelsize=9, which="both")


def _log_bytes(ax, top: int) -> None:
    import matplotlib.ticker as mt
    ax.set_xscale("log")
    ax.set_yscale("log")
    low = ax.get_xlim()[0]
    ax.set_xticks([m * 10 ** e for e in range(5) for m in (1, 2, 5) if low <= m * 10 ** e <= top])
    ax.xaxis.set_major_formatter(mt.FuncFormatter(lambda x, _: f"{x:g}"))
    ax.xaxis.set_minor_locator(mt.NullLocator())
    ax.yaxis.set_major_formatter(mt.FuncFormatter(size_label))
    ax.yaxis.set_minor_locator(mt.NullLocator())


def _line(ax, xs, ys, color: str, marker: str, label: str, **kw) -> None:
    ax.plot(xs, ys, **{"color": color, "marker": marker, "label": label, "linewidth": 2,
                       "markersize": 8, "markeredgecolor": "white", "markeredgewidth": 1.2,
                       "zorder": 3, **kw})


def _end(ax, x: float, y: float, text: str, dy: float = 0) -> None:
    ax.annotate(text, xy=(x, y), xytext=(9, dy), textcoords="offset points", va="center",
                fontsize=9, color=TEXT, annotation_clip=False)


def first_n_below(rows: list[Row], kerberos: Callable[[int], float],
                  psk: Callable[[int], float]) -> int:
    """Smallest number of participants from which Kerberos stores less, up to the largest n."""
    top = max(int(r["n"]) for r in rows)
    below = [n for n in range(2, top + 1) if kerberos(n) < psk(n)]
    return below[0] if below else -1


def _secrets_per_node(ax, rows: list[Row]) -> None:
    xs, psk = means(rows, "n", "psk_node_bytes")
    _, krb = means(rows, "n", "krb_node_bytes")
    _line(ax, xs, psk, PSK_C, PSK_M, "PSK: one 32-byte key per peer")
    _line(ax, xs, krb, KRB_C, KRB_M, "Kerberos: one keytab")
    _log_bytes(ax, xs[-1])
    _axes(ax, "Long-term secrets stored by one node", "participants n (full mesh)")
    _end(ax, xs[-1], psk[-1], f"PSK\n{psk[-1]:,.0f} B")
    _end(ax, xs[-1], krb[-1], f"Kerberos\n{krb[-1]:,.0f} B")
    n = first_n_below(rows, lambda n: krb[-1], lambda n: 32 * (n - 1))
    ax.annotate(f"Kerberos stores less\nfrom n = {n}", xy=(n, krb[-1]), xytext=(12, -52),
                textcoords="offset points", fontsize=9, color=TEXT,
                arrowprops={"arrowstyle": "-", "color": TEXT_2, "linewidth": 0.8})


def _network_total(ax, rows: list[Row]) -> None:
    xs, psk = means(rows, "n", "psk_network_bytes")
    _, krb = means(rows, "n", "krb_network_bytes")
    _, db = means(rows, "n", "krb_kdc_db_bytes")
    _line(ax, xs, psk, PSK_C, PSK_M, "PSK: all nodes' keys")
    _line(ax, xs, krb, KRB_C, KRB_M, "Kerberos: all keytabs + KDC database")
    _line(ax, xs, db, KRB_C, "None", "of which the KDC database", linestyle=(0, (4, 3)),
          linewidth=1.4)
    _log_bytes(ax, xs[-1])
    _axes(ax, "Long-term secrets stored in the whole network", "participants n (full mesh)")
    _end(ax, xs[-1], psk[-1], f"PSK\n{size_label(round(psk[-1], -5))}")
    _end(ax, xs[-1], krb[-1], f"Kerberos\n{size_label(round(krb[-1], -3))}", dy=4)


def _ticket_cache(ax, rows: list[Row], tickets: list[Row]) -> None:
    keytab = statistics.fmean(float(r["krb_node_bytes"]) for r in rows)
    ks, cache = means(tickets, "peers", "cache_bytes")
    held = {k: keytab + c for k, c in zip(ks, cache, strict=True)}
    ks = [k for k in ks if k]
    _line(ax, ks, [held[k] for k in ks], KRB_C, KRB_M, "Kerberos: keytab + ticket cache")
    drawn = [n for n in CACHE_SIZES if n <= max(int(r["n"]) for r in rows)]
    for i, n in enumerate(drawn):
        y = 32 * (n - 1)
        ax.plot([1, n - 1], [y, y], color=PSK_C, linewidth=2, zorder=2,
                label="PSK: keys for all n − 1 peers" if i == 0 else None)
        ax.plot([n - 1], [y], color=PSK_C, marker=PSK_M, markersize=8, markeredgecolor="white",
                markeredgewidth=1.2, zorder=3)
        ax.annotate(f"PSK, n = {n}", xy=(n - 1, y), xytext=(9, 0), textcoords="offset points",
                    va="center", fontsize=9, color=TEXT, annotation_clip=False)
    _log_bytes(ax, ks[-1] + 1)
    _axes(ax, "What one node stores once it has contacted k peers",
          "peers contacted, k (all tickets still cached)")
    _end(ax, ks[-1], held[ks[-1]], f"Kerberos\n{size_label(round(held[ks[-1]], -3))}")


def _ratios(fig, table: list[Row]) -> None:
    import matplotlib.ticker as mt
    metrics = [m for m in compare.METRICS if m.main]
    axes = fig.subplots(1, len(metrics), sharey=True)
    pairs = sorted({int(r["pairs"]) for r in table})
    top = max(float(r["ratio_high"]) for r in table if r["main"] == "True")
    for ax, m in zip(axes, metrics, strict=True):
        ax.axhspan(0.5, compare.LIMIT, color="#f2f2f2", zorder=0)
        ax.axhline(1, color=TEXT_2, linewidth=1, zorder=1)
        for rnd, fill, shift in (("0", KRB_C, 0.94), ("1", "white", 1.06), ("both", KRB_C, 1)):
            pts = sorted((int(r["pairs"]), float(r["ratio"]), float(r["ratio_low"]),
                          float(r["ratio_high"]))
                         for r in table if r["metric"] == m.key and r["round"] == rnd)
            if not pts:
                continue
            ns, ys, lo, hi = zip(*pts, strict=True)
            ax.errorbar([n * shift for n in ns], ys,
                        yerr=[[y - a for y, a in zip(ys, lo, strict=True)],
                              [b - y for y, b in zip(ys, hi, strict=True)]],
                        color=KRB_C, marker=KRB_M, markersize=8, markerfacecolor=fill,
                        markeredgecolor=KRB_C, linewidth=1.4, elinewidth=1.2, capsize=3, zorder=3,
                        label={"0": "first contact", "1": "tickets cached"}.get(rnd))
        ax.set_xscale("log", base=2)
        ax.set_yscale("log")
        ax.set_ylim(0.7, top * 1.1)
        ax.set_xlim(pairs[0] * 0.75, pairs[-1] * 1.35)
        ax.set_xticks(pairs)
        ax.xaxis.set_major_formatter(mt.FuncFormatter(lambda x, _: f"{x:g}"))
        ax.xaxis.set_minor_locator(mt.NullLocator())
        ax.set_yticks([t for t in (0.75, 1, 1.25, 1.5, 2, 3, 4, 6) if t <= top * 1.1])
        ax.yaxis.set_major_formatter(mt.FuncFormatter(lambda y, _: f"{y:g}×"))
        ax.yaxis.set_minor_locator(mt.NullLocator())
        _axes(ax, m.title.replace(" per message", " / message"), "simultaneous pairs",
              "Kerberos / PSK" if ax is axes[0] else "")
    axes[-1].annotate('"close" (≤ 1.25×)', xy=(1.02, compare.LIMIT), va="center",
                      xycoords=("axes fraction", "data"), fontsize=9, color=TEXT,
                      annotation_clip=False)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncols=2, frameon=False, labelcolor=TEXT,
               fontsize=9)


def report_figures(scaling: Path, sweep: Path, out: Path) -> list[Path]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows, tickets = read_csv(scaling / "scaling.csv"), read_csv(scaling / "tickets.csv")
    table = read_csv(compare.compare_batch(sweep)[0])
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    def save(fig, name: str) -> None:
        for ext in ("png", "pdf"):
            path = out / f"{name}.{ext}"
            # no creation date, so unchanged numbers give unchanged files
            fig.savefig(path, dpi=300, bbox_inches="tight",
                        metadata={"CreationDate": None} if ext == "pdf" else None)
            written.append(path)
        plt.close(fig)

    for name, draw in (("1_secrets_per_node", lambda ax: _secrets_per_node(ax, rows)),
                       ("2_network_total", lambda ax: _network_total(ax, rows)),
                       ("3_ticket_cache", lambda ax: _ticket_cache(ax, rows, tickets))):
        fig, ax = plt.subplots(figsize=(7, 4.4), facecolor="white")
        draw(ax)
        ax.legend(loc="upper left", frameon=False, fontsize=9, labelcolor=TEXT)
        fig.tight_layout(rect=(0, 0, 0.9, 1))
        save(fig, name)

    fig = plt.figure(figsize=(14, 4.2), facecolor="white")
    _ratios(fig, table)
    fig.tight_layout(rect=(0, 0.07, 0.93, 1), w_pad=2)
    save(fig, "4_kerberos_vs_psk")
    return written
