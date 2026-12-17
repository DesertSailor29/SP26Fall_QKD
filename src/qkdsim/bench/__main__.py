"""python -m qkdsim.bench {run,sweep,scaling,compare,figures,summarize,plot,demo} ...

See docs/BENCHMARK.md.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

from qkdsim.bench import summary
from qkdsim.bench.compose import RunSpec
from qkdsim.bench.docker import REPO, DockerError, build_images
from qkdsim.bench.runner import batch_dir, make_run_id, parse_mode, run_once

DEFAULT_ERROR_RATE = 0.02   # = qkdsim.party.DEFAULT_ERROR_RATE (party imports numpy; this not)


def _items(values: list[str]) -> list[str]:
    """Split on commas and spaces: PowerShell turns `1,2,4` into the three arguments `1 2 4`."""
    return [x.strip() for v in values for x in v.split(",") if x.strip()]


def _add_run_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--pulses", type=int, default=10_000, help="qubits per session")
    p.add_argument("--repeats", type=int, default=3, help="fresh containers per configuration")
    p.add_argument("--rounds", type=int, default=1,
                   help="sessions per pair in one run (round 0 = first contact)")
    p.add_argument("--out", type=Path, default=REPO / "results", help="results directory")
    p.add_argument("--batch", default=None, help="batch name (default: date-time)")
    p.add_argument("--timeout", type=float, default=900, help="seconds per run")
    p.add_argument("--keep", action="store_true", help="leave the containers after a run")
    p.add_argument("--seed", type=int, default=1,
                   help="the same QKD sessions in every mode of a repeat; 0: new randomness for "
                        "every session")
    _add_qkd_args(p)


def _add_qkd_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--error-rate", type=float, default=DEFAULT_ERROR_RATE,
                   help="fibre: chance that a pulse's bit is flipped (~ the QBER)")
    p.add_argument("--loss", type=float, default=0.0,
                   help="fibre: chance that a pulse is lost before Bob's detector")
    p.add_argument("--ec", choices=("cascade", "none"), default="cascade",
                   help="error correction")
    p.add_argument("--pa", choices=("toeplitz", "none"), default="toeplitz",
                   help="privacy amplification")


def _qkd_kw(args: argparse.Namespace) -> dict[str, object]:
    return {"error_rate": args.error_rate, "loss": args.loss, "ec": args.ec, "pa": args.pa}


def _host_info() -> dict[str, object]:
    """What the numbers depend on: the machine and the Docker engine."""
    info: dict[str, object] = {"cpus": os.cpu_count(), "platform": platform.platform(),
                               "machine": platform.machine(), "python": platform.python_version()}
    try:
        info["docker"] = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}} ({{.Server.Os}})"],
            capture_output=True, text=True, timeout=30).stdout.strip()
        info["docker_mem_bytes"] = int(subprocess.run(
            ["docker", "info", "--format", "{{.MemTotal}}"],
            capture_output=True, text=True, timeout=30).stdout.strip() or 0)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return info


def _campaign(modes: list[str], pairs: list[int], args: argparse.Namespace) -> int:
    parsed = [parse_mode(m) for m in modes]
    build_images(kdc=any(m == "kerberos" for m, _ in parsed))
    batch = batch_dir(args.out, args.batch)
    (batch / "batch.json").write_text(json.dumps(
        {"modes": modes, "pairs": pairs, "pulses": args.pulses, "repeats": args.repeats,
         "rounds": args.rounds, "seed": args.seed or None, **_qkd_kw(args),
         "started": time.strftime("%Y-%m-%d %H:%M:%S"),
         "host": _host_info()}, indent=1))
    total = len(parsed) * len(pairs) * args.repeats
    print(f"batch {batch}: {total} runs", flush=True)
    failures = 0
    k = 0
    # Repeats are the outer loop, so slow drift of the machine spreads over every configuration.
    for rep in range(args.repeats):
        for n in pairs:
            for mode, protect in parsed:
                k += 1
                spec = RunSpec(mode=mode, pairs=n, run_id="", run_dir=Path(), pulses=args.pulses,
                               rounds=args.rounds, krb_protect=protect, repeat=rep,
                               seed=args.seed or None,
                               **_qkd_kw(args))
                spec.run_id = make_run_id(spec.variant, n, rep)
                spec.run_dir = batch / spec.run_id
                print(f"[{k}/{total}] {spec.variant}, {n} pair(s), repeat {rep}", flush=True)
                try:
                    meta = run_once(spec, timeout=args.timeout, keep=args.keep,
                                    log=lambda s: print(s, flush=True))
                except (DockerError, OSError) as e:
                    failures += 1
                    print(f"  FAILED: {e}", flush=True)
                    continue
                _, runs = summary.summarize(batch)
                bad = meta["failed_parties"]
                failures += bool(bad)
                print(f"  done in {meta['wall_s']:.2f}s"
                      + (f"; FAILED parties: {', '.join(bad[:6])}" if bad else ""), flush=True)
    summary.summarize(batch)
    print(f"results: {batch}/runs.csv, {batch}/parties.csv"
          + (f"; {failures} run(s) had failures" if failures else ""), flush=True)
    return 1 if failures else 0


def _scaling(args: argparse.Namespace) -> int:
    from qkdsim.bench import scaling
    sizes = [int(n) for n in _items(args.nodes)]
    build_images(kdc=True)
    batch = batch_dir(args.out, args.batch)
    (batch / "batch.json").write_text(json.dumps(
        {"scenario": "scaling", "nodes": sizes, "repeats": args.repeats,
         "started": time.strftime("%Y-%m-%d %H:%M:%S"), "host": _host_info()}, indent=1))
    for f in scaling.run(batch, sizes, args.repeats, log=lambda s: print(s, flush=True)):
        print(f"wrote {f}")
    return 0


def _demo(args: argparse.Namespace) -> int:
    mode, protect = parse_mode(args.auth)
    build_images(kdc=mode == "kerberos")
    batch = batch_dir(args.out, "demo")
    spec = RunSpec(mode=mode, pairs=1, run_id="", run_dir=Path(), pulses=args.pulses,
                   rounds=args.rounds, krb_protect=protect, eve=args.eve,
                   extra_party_args=["--show", "32"], **_qkd_kw(args))
    spec.run_id = make_run_id(spec.variant + ("-eve" if args.eve else ""), 1, 0)
    spec.run_dir = batch / spec.run_id
    meta = run_once(spec, timeout=args.timeout, log=lambda s: None)
    lines = []
    for line in (spec.run_dir / "logs.txt").read_text().splitlines():
        svc, sep, rest = line.partition("|")
        if sep and not svc.strip().startswith("kdc"):
            ts, _, text = rest.strip().partition(" ")
            lines.append((ts, text))
    for _, text in sorted(lines):
        print(text)
    print(f"events and logs: {spec.run_dir}")
    return 1 if meta["failed_parties"] else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qkdsim.bench", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="one configuration, repeated")
    r.add_argument("--mode", default="psk",
                   help="none | psk | kerberos | kerberos-mic | kerberos-wrap")
    r.add_argument("--pairs", type=int, default=1, help="simultaneous Alice-Bob pairs")
    _add_run_args(r)

    s = sub.add_parser("sweep", help="every mode x every number of pairs, repeated")
    s.add_argument("--modes", nargs="+", default=["none,psk,kerberos"],
                   help="comma-separated modes")
    s.add_argument("--pairs", nargs="+", default=["1,2,4,8,16"],
                   help="comma-separated numbers of pairs (2 parties each)")
    _add_run_args(s)

    sm = sub.add_parser("summarize", help="rebuild parties.csv and runs.csv of a batch")
    sm.add_argument("batch", type=Path)

    pl = sub.add_parser("plot", help="plot a batch (needs matplotlib)")
    pl.add_argument("batch", type=Path)
    pl.add_argument("--round", type=int, default=0, help="which session round to plot")

    sc = sub.add_parser("scaling", help="stored key material against the number of participants")
    sc.add_argument("--nodes", nargs="+", default=["2,5,10,20,30,35,40,50,100,200,500,1000"],
                    help="comma-separated numbers of participants (full mesh)")
    sc.add_argument("--repeats", type=int, default=3, help="fresh keys and a fresh KDC each time")
    sc.add_argument("--out", type=Path, default=REPO / "results", help="results directory")
    sc.add_argument("--batch", default=None, help="batch name (default: date-time)")

    c = sub.add_parser("compare", help="Kerberos / PSK ratios of a sweep, and which are close")
    c.add_argument("batch", type=Path)

    fg = sub.add_parser("figures", help="the report's figures (needs matplotlib)")
    fg.add_argument("--scaling", type=Path, required=True, help="batch of the scaling scenario")
    fg.add_argument("--sweep", type=Path, required=True, help="batch of the sweep")
    fg.add_argument("--out", type=Path, default=REPO / "docs" / "figures")

    d = sub.add_parser("demo", help="one pair in Docker, printing what the parties say")
    d.add_argument("--auth", default="none", help="none | psk | kerberos | kerberos-wrap")
    d.add_argument("--eve", action="store_true", help="Eve intercepts the quantum link")
    d.add_argument("-n", "--pulses", type=int, default=10_000)
    d.add_argument("--rounds", type=int, default=1)
    _add_qkd_args(d)
    d.add_argument("--out", type=Path, default=REPO / "results")
    d.add_argument("--timeout", type=float, default=300)

    args = p.parse_args(argv)
    if args.cmd == "run":
        return _campaign([args.mode], [args.pairs], args)
    if args.cmd == "sweep":
        return _campaign(_items(args.modes), [int(n) for n in _items(args.pairs)], args)
    if args.cmd == "summarize":
        parties, runs = summary.summarize(args.batch)
        print(f"wrote {parties} and {runs}")
        return 0
    if args.cmd == "plot":
        from qkdsim.bench.plot import plot_batch
        for f in plot_batch(args.batch, args.round):
            print(f"wrote {f}")
        return 0
    if args.cmd == "scaling":
        return _scaling(args)
    if args.cmd == "compare":
        from qkdsim.bench.compare import compare_batch
        table, md = compare_batch(args.batch)
        print(md.read_text(encoding="utf-8") + f"wrote {table} and {md}")
        return 0
    if args.cmd == "figures":
        from qkdsim.bench.figures import report_figures
        for f in report_figures(args.scaling, args.sweep, args.out):
            print(f"wrote {f}")
        return 0
    return _demo(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DockerError as e:   # the image build: Docker missing or not running
        sys.exit(f"error: {e}")
