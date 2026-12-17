"""One benchmark run: N pairs at once, from provisioning to collected results.

    1. write the compose file; provision PSK keys, or start a fresh KDC and create principals
    2. start every party container; Bobs listen, Alices get ready and wait
    3. once every party has written its ready marker, write T0 = now + LEAD to control/start;
       all Alices start at T0
    4. wait until every party container has exited; read the KDC's load; save the logs
    5. tear everything down (the KDC database goes with it) and delete the keys from the run folder
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from qkdsim.bench import compose as gen
from qkdsim.bench import provision
from qkdsim.bench.compose import RunSpec
from qkdsim.bench.docker import Compose, DockerError, run

LEAD_NS = 1_000_000_000   # between "everyone is ready" and T0


def _status(compose: Compose, parties: list[str]) -> dict[str, tuple[str, int]]:
    """service -> (state, exit code) for the party containers."""
    ids = compose.container_ids(*parties)
    if not ids:
        return {}
    out = run(["docker", "inspect", "--format",
               '{{index .Config.Labels "com.docker.compose.service"}} '
               "{{.State.Status}} {{.State.ExitCode}}", *ids]).stdout.decode()
    res: dict[str, tuple[str, int]] = {}
    for line in out.splitlines():
        name, state, code = line.split()
        res[name] = (state, int(code))
    return res


def _wait_ready(spec: RunSpec, compose: Compose, timeout: float) -> None:
    parties = spec.parties()
    deadline = time.monotonic() + timeout
    last_check = 0.0
    while True:
        missing = [n for n in parties if not (spec.run_dir / "results" / n / "ready").exists()]
        if not missing:
            return
        now = time.monotonic()
        if now > deadline:
            raise DockerError(f"not ready after {timeout:.0f}s: {', '.join(missing[:8])}")
        if now - last_check > 2:
            last_check = now
            dead = [n for n, (state, _) in _status(compose, parties).items()
                    if state == "exited" and n in missing]
            if dead:
                raise DockerError(f"exited before getting ready: {', '.join(dead[:8])}\n"
                                  + compose.logs(*dead[:2])[-3000:])
        time.sleep(0.05)


def _host_memory() -> dict[str, int]:
    """Free memory and pages swapped so far, to show that a run fitted into RAM (Linux only)."""
    try:
        mem = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        vm = dict(line.split() for line in Path("/proc/vmstat").read_text().splitlines())
        return {"available_bytes": int(mem["MemAvailable"].split()[0]) * 1024,
                "swapped_pages": int(vm["pswpin"]) + int(vm["pswpout"])}
    except (OSError, KeyError, ValueError):
        return {}


def _clock_skew_ns(compose: Compose, service: str) -> int:
    """Container clock minus host clock. On Linux it is the same clock. Docker Desktop (Windows,
    macOS) runs the containers in a VM whose clock can be off from the host's, and T0 has to be
    in the containers' time. Accurate to about half the duration of one `docker compose exec`,
    which only moves the lead before T0, not the times the parties measure from it."""
    if sys.platform.startswith("linux"):
        return 0
    before = time.time_ns()
    there = int(compose.exec(service, "date", "+%s%N"))
    return there - (before + time.time_ns()) // 2


def _write_start(spec: RunSpec, skew_ns: int = 0) -> int:
    t0 = time.time_ns() + skew_ns + LEAD_NS
    tmp = spec.run_dir / "control" / "start.tmp"
    tmp.write_text(str(t0))
    tmp.replace(spec.run_dir / "control" / "start")   # atomic: nobody reads half a number
    return t0


def _wait_exit(compose: Compose, parties: list[str], timeout: float) -> dict[str, int]:
    ids = compose.container_ids(*parties)
    try:
        subprocess.run(["docker", "wait", *ids], capture_output=True, timeout=timeout,
                       check=False)
    except subprocess.TimeoutExpired:
        raise DockerError(f"parties still running after {timeout:.0f}s") from None
    return {name: code for name, (_, code) in _status(compose, parties).items()}


def run_once(spec: RunSpec, *, timeout: float = 900, keep: bool = False,
             log: Callable[[str], None] = print) -> dict[str, Any]:
    """Run one benchmark and return its metadata (also saved as run.json in the run dir)."""
    spec.dirs()
    kdc_password = secrets.token_hex(16)
    path = gen.write(spec, kdc_password)
    compose = Compose(path, project=f"qkdbench{os.getpid()}")
    meta: dict[str, Any] = {
        "run_id": spec.run_id, "mode": spec.mode, "variant": spec.variant,
        "pairs": spec.pairs, "pulses": spec.pulses, "rounds": spec.rounds,
        "krb_protect": spec.krb_protect, "eve": spec.eve, "repeat": spec.repeat,
        "error_rate": spec.error_rate, "loss": spec.loss, "ec": spec.ec, "pa": spec.pa,
        "seed": spec.seed,
        "started": time.time(),
    }
    compose.down()   # leftovers of an interrupted run
    try:
        t = time.monotonic()
        if spec.mode == "psk":
            provision.psk(spec)
        elif spec.mode == "kerberos":
            compose.up("kdc")
            provision.wait_for_kdc(compose)
            provision.kerberos(compose, spec)
        meta["provision_s"] = round(time.monotonic() - t, 3)

        t = time.monotonic()
        compose.up(*spec.parties())
        _wait_ready(spec, compose, timeout=max(120.0, 2.0 * spec.pairs))
        meta["startup_s"] = round(time.monotonic() - t, 3)

        mem = _host_memory()   # every party is up now, so this is close to the low point
        kdc_before = provision.kdc_stats(compose) if spec.mode == "kerberos" else {}
        meta["clock_skew_ns"] = skew = _clock_skew_ns(compose, spec.parties()[0])
        meta["t0_ns"] = _write_start(spec, skew)
        log(f"  {spec.run_id}: {len(spec.parties())} parties ready, started")
        codes = _wait_exit(compose, spec.parties(), timeout)
        meta["wall_s"] = round((time.time_ns() + skew - meta["t0_ns"]) / 1e9, 3)
        meta["exit_codes"] = codes
        if mem:
            meta["host_available_bytes"] = mem["available_bytes"]
            meta["host_swapped_pages"] = _host_memory()["swapped_pages"] - mem["swapped_pages"]
        meta["failed_parties"] = sorted(n for n, c in codes.items() if c != 0)
        if spec.mode == "kerberos":
            after = provision.kdc_stats(compose)
            meta["kdc"] = {
                **after,
                "kdc_cpu_ns": after["kdc_cpu_ns"] - kdc_before["kdc_cpu_ns"],
                "kdc_as_req": after["kdc_as_req"] - kdc_before["kdc_as_req"],
                "kdc_tgs_req": after["kdc_tgs_req"] - kdc_before["kdc_tgs_req"],
                "kdc_peak_rss_before_bytes": kdc_before["kdc_peak_rss_bytes"],
            }
        (spec.run_dir / "logs.txt").write_text(compose.logs())
    except BaseException as e:
        meta["error"] = f"{type(e).__name__}: {e}"
        try:
            (spec.run_dir / "logs.txt").write_text(compose.logs())
        except Exception:  # noqa: BLE001 - keep the original error
            pass
        raise
    finally:
        meta["finished"] = time.time()
        (spec.run_dir / "run.json").write_text(json.dumps(meta, indent=1))
        if not keep:
            compose.down()
            gen.remove_secrets(spec.run_dir, kdc_password)
    return meta


def parse_mode(token: str) -> tuple[str, str]:
    """'none' | 'psk' | 'kerberos' | 'kerberos-mic' | 'kerberos-wrap' -> (mode, krb_protect)."""
    mode, _, protect = token.partition("-")
    if mode not in gen.MODES or (protect and (mode != "kerberos"
                                              or protect not in ("mic", "wrap"))):
        raise ValueError(f"unknown mode {token!r}")
    return mode, protect or "mic"


def make_run_id(variant: str, pairs: int, repeat: int) -> str:
    return f"{variant}-n{pairs}-r{repeat}-{time.strftime('%H%M%S')}"


def batch_dir(out: Path, name: str | None) -> Path:
    d = out / (name or time.strftime("%Y%m%d-%H%M%S"))
    d.mkdir(parents=True, exist_ok=True)
    return d
