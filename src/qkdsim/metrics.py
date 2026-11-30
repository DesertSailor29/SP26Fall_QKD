"""Measurement helpers: metric sinks, phase timers, and process memory/network readings.

Time is measured twice for every phase: wall time (time.perf_counter_ns) and CPU time of this
process (time.process_time_ns). A party process is single-threaded, so process CPU time is the
party's own CPU time; time spent waiting for the peer or the KDC shows up only in wall time.
"""

from __future__ import annotations

import dataclasses
import json
import resource
import sys
import time
from pathlib import Path
from typing import IO, Any

from qkdsim.interfaces import Event, Session

# --------------------------------------------------------------------------------------------
# Sinks (interfaces.MetricsSink)
# --------------------------------------------------------------------------------------------


def event_to_dict(e: Event) -> dict[str, Any]:
    return dataclasses.asdict(e)


class ListSink:
    """Keeps events in memory (tests)."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def emit(self, e: Event) -> None:
        self.events.append(e)


class JsonlSink:
    """Appends one JSON object per event to a file, flushed at once, so a crash loses nothing."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f: IO[str] = self.path.open("a", encoding="utf-8")

    def emit(self, e: Event) -> None:
        self._f.write(json.dumps(event_to_dict(e), separators=(",", ":")) + "\n")
        self._f.flush()

    def close(self) -> None:
        self._f.close()


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# --------------------------------------------------------------------------------------------
# Timing
# --------------------------------------------------------------------------------------------

class Timer:
    """with Timer() as t: ...   then t.wall_ns, t.cpu_ns."""

    wall_ns: int = 0
    cpu_ns: int = 0

    def __enter__(self) -> Timer:
        self._wall = time.perf_counter_ns()
        self._cpu = time.process_time_ns()
        return self

    def __exit__(self, *exc: object) -> None:
        self.wall_ns = time.perf_counter_ns() - self._wall
        self.cpu_ns = time.process_time_ns() - self._cpu


class MeteredSession:
    """Wraps a Session and adds up what protect/unprotect cost: CPU and wall time, the number of
    messages, and the bytes the scheme adds to each message (tag, counter, token header)."""

    def __init__(self, inner: Session) -> None:
        self.inner = inner
        self.calls = 0
        self.cpu_ns = 0
        self.wall_ns = 0
        self.overhead_bytes = 0

    def protect(self, msg: bytes) -> bytes:
        with Timer() as t:
            wire = self.inner.protect(msg)
        self._add(t, len(wire) - len(msg))
        return wire

    def unprotect(self, wire: bytes) -> bytes:
        with Timer() as t:
            msg = self.inner.unprotect(wire)
        self._add(t, len(wire) - len(msg))
        return msg

    def close(self) -> None:
        self.inner.close()

    def _add(self, t: Timer, overhead: int) -> None:
        self.calls += 1
        # thread-level CPU would be finer, but a party process is single-threaded
        self.cpu_ns += t.cpu_ns
        self.wall_ns += t.wall_ns
        self.overhead_bytes += overhead


# --------------------------------------------------------------------------------------------
# Memory and network of this process / container
# --------------------------------------------------------------------------------------------

def peak_rss_bytes() -> int:
    """Peak resident memory of this process so far."""
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024   # Linux reports KiB


def _read_int(path: str) -> int | None:
    try:
        return int(Path(path).read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def cgroup_memory_peak_bytes() -> int | None:
    """Peak memory of the whole container (cgroup v2), or None outside a container."""
    return _read_int("/sys/fs/cgroup/memory.peak")


def net_bytes(iface: str = "eth0") -> tuple[int | None, int | None]:
    """(received, sent) bytes on the container's network interface, all traffic and headers
    included: classical channel, quantum link and, for Kerberos, the KDC."""
    base = f"/sys/class/net/{iface}/statistics"
    return _read_int(f"{base}/rx_bytes"), _read_int(f"{base}/tx_bytes")
