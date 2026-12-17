"""Turn the events of a batch of runs into two CSV files.

    parties.csv  one row per party per session (round): every measurement that party took
    runs.csv     one row per run and round: per role (alice/bob) the mean of every numeric
                 column, the p95 and max of the timing columns, and the KDC's load

Times are in ns, sizes in bytes, as recorded. Plotting converts units.
"""

from __future__ import annotations

import csv
import json
import math
import statistics
from pathlib import Path
from typing import Any

# Timing columns that also get a p95 and a max across the pairs of a run (the slowest pair is
# what a user of N simultaneous links would wait for).
SPREAD = ("ready_ns", "end_ns", "session_ready_ns", "session_end_ns",
          "handshake_wall_ns", "as_wall_ns", "tgs_wall_ns",
          "connect_wall_ns", "qkd_wall_ns", "ec_wall_ns")
_META = ("run_id", "mode", "variant", "pairs", "pulses", "rounds", "krb_protect", "repeat",
         "error_rate", "loss", "ec", "pa", "seed")


def _read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def party_rows(run_dir: Path) -> list[dict[str, Any]]:
    meta = json.loads((run_dir / "run.json").read_text())
    base = {k: meta.get(k) for k in _META}
    rows: list[dict[str, Any]] = []
    for node_dir in sorted((run_dir / "results").iterdir()):
        events = _read_events(node_dir / "events.jsonl")
        proc = next((e["extra"] for e in events if e["event"] == "process_end"), {})
        proc_cols = {f"proc_{k}": v for k, v in proc.items() if k not in ("role", "mode")}
        for e in events:
            if e["event"] not in ("session", "session_error"):
                continue
            x = dict(e["extra"])
            rows.append({**base, "node": e["node"], "peer": e["peer"], "role": x.pop("role"),
                         "round": x.pop("round"), "ok": e["event"] == "session",
                         **{k: v for k, v in x.items() if k != "mode"}, **proc_cols})
    for r in rows:
        # ready_ns and end_ns count from T0, so in round 1 they contain all of round 0. These two
        # count from the start of the session itself: T0 in round 0 (which includes the Kerberos
        # login), the start of its own connect in later rounds.
        since = r.get("t_start_ns", 0) if r["round"] else 0
        for name in ("ready_ns", "end_ns"):
            if r.get(name) is not None:
                r[f"session_{name}"] = r[name] - since
    # does each party's key match its peer's (same round)?
    fp = {(r["node"], r["round"]): r.get("fingerprint") for r in rows}
    for r in rows:
        mine, theirs = r.get("fingerprint"), fp.get((r["peer"], r["round"]))
        r["keys_match"] = bool(mine) and mine == theirs
    return rows


def _num(v: Any) -> float | None:
    if isinstance(v, bool) or v is None or v == "":
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _pct(values: list[float], q: float) -> float:
    s = sorted(values)
    return s[min(len(s) - 1, max(0, math.ceil(q * len(s)) - 1))]


def run_rows(rows: list[dict[str, Any]], run_meta: dict[str, dict[str, Any]]
             ) -> list[dict[str, Any]]:
    groups: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault((r["run_id"], r["round"]), []).append(r)
    out = []
    for (run_id, rnd), members in sorted(groups.items()):
        meta = run_meta.get(run_id, {})
        row: dict[str, Any] = {k: members[0].get(k) for k in _META}
        row.update(round=rnd, sessions_ok=sum(r["ok"] for r in members),
                   sessions=len(members),
                   keys_match_all=all(r["keys_match"] for r in members),
                   failed_parties=len(meta.get("failed_parties", [])),
                   wall_s=meta.get("wall_s"))
        for role in ("alice", "bob"):
            mine = [r for r in members if r["role"] == role and r["ok"]]
            cols = sorted({k for r in mine for k in r if _num(r[k]) is not None}
                          - set(_META) - {"round"})
            for c in cols:
                vals = [v for r in mine if (v := _num(r.get(c))) is not None]
                if not vals:
                    continue
                row[f"{role}_{c}_mean"] = statistics.fmean(vals)
                if c in SPREAD:
                    row[f"{role}_{c}_p95"] = _pct(vals, 0.95)
                    row[f"{role}_{c}_max"] = max(vals)
        row.update(meta.get("kdc", {}))
        out.append(row)
    return out


def write_csv(rows: list[dict[str, Any]], path: Path) -> None:
    cols: list[str] = []
    for r in rows:
        cols += [k for k in r if k not in cols]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def summarize(batch: Path) -> tuple[Path, Path]:
    """(Re)build parties.csv and runs.csv from every run directory in a batch."""
    all_rows: list[dict[str, Any]] = []
    metas: dict[str, dict[str, Any]] = {}
    for run_dir in sorted(p for p in batch.iterdir() if (p / "run.json").exists()):
        meta = json.loads((run_dir / "run.json").read_text())
        if "error" in meta:
            continue
        metas[meta["run_id"]] = meta
        all_rows += party_rows(run_dir)
    parties, runs = batch / "parties.csv", batch / "runs.csv"
    write_csv(all_rows, parties)
    write_csv(run_rows(all_rows, metas), runs)
    return parties, runs


def read_csv(path: Path) -> list[dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))
