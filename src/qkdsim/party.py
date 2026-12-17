"""What the Alice and Bob processes share: options, the authenticator for each mode, the
coordinated start, and recording measurements.

This module is the composition root for a party process: it is the one place that names concrete
authenticators. Everything else only sees the interfaces.

Coordinated start (used by the benchmark, see qkdsim.bench): every party writes `<results>/ready`
once it is set up. When all parties are ready, the host writes a start time T0 (ns since the
epoch) to the shared start file, and every Alice begins at T0. All containers on one host share
its clock, so times relative to T0 are comparable across parties.
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path
from typing import Any

import numpy as np

from qkdsim.bb84 import fingerprint
from qkdsim.channel import MeteredChannel, Traffic
from qkdsim.interfaces import Authenticator, Event, KeyBlock, QKDConfig
from qkdsim.metrics import (
    JsonlSink,
    ListSink,
    MeteredSession,
    cgroup_memory_peak_bytes,
    net_bytes,
    peak_rss_bytes,
)
from qkdsim.rng import RandomSource, SeededRandom, SystemRandom

CLASSICAL_PORT = 5000
QUANTUM_PORT = 5001
REALM = "PROJECT.TEST"
MODES = ("none", "psk", "kerberos")
DEFAULT_ERROR_RATE = 0.02   # fibre model default: a typical deployed link has a QBER of 1-3%
_DEFAULTS = QKDConfig()


def log(who: str, text: str) -> None:
    print(f"[{who}] {text}", flush=True)


def add_common_args(p: argparse.ArgumentParser, default_id: str, default_peer: str) -> None:
    """Options Alice and Bob both take."""
    p.add_argument("--id", default=default_id, help="this node's name")
    p.add_argument("--peer", default=default_peer, help="the other party's node name")
    p.add_argument("--mode", choices=MODES, default="none",
                   help="how the classical channel is authenticated")
    p.add_argument("--rounds", type=int, default=1,
                   help="QKD sessions to run one after another (later ones reuse cached tickets)")
    p.add_argument("--psk-file", default="/secrets/psk.key",
                   help="psk: file holding the 32-byte pre-shared key for this pair")
    p.add_argument("--krb-keytab", default=None,
                   help="kerberos: this node's keytab (default /secrets/<id>.keytab)")
    p.add_argument("--krb-ccache", default=None,
                   help="kerberos: credential cache file (default /tmp/krb5cc_qkd_<id>)")
    p.add_argument("--krb-protect", choices=("mic", "wrap"), default="mic",
                   help="kerberos: integrity tag only (mic) or encrypt as well (wrap)")
    p.add_argument("--realm", default=REALM, help="kerberos realm")
    p.add_argument("--run-id", default="local", help="run id written into every event")
    p.add_argument("--results", default=None,
                   help="directory for events.jsonl and the ready marker (none: just log)")
    p.add_argument("--start-file", default=None,
                   help="wait for a start time in this file before starting (benchmark)")
    p.add_argument("--show", type=int, default=0, help="how many key bits to print")
    p.add_argument("--threshold", type=float, default=_DEFAULTS.qber_threshold,
                   help="QBER abort threshold")
    p.add_argument("--sample-fraction", type=float, default=_DEFAULTS.sample_fraction,
                   help="share of the sifted key sacrificed for the QBER estimate")
    p.add_argument("--ec", choices=("cascade", "none"), default=_DEFAULTS.error_correction,
                   help="error correction (both sides must agree)")
    p.add_argument("--pa", choices=("toeplitz", "none"), default=_DEFAULTS.privacy_amplification,
                   help="privacy amplification (both sides must agree)")
    p.add_argument("--seed", type=int, default=None,
                   help="BENCHMARK ONLY, the keys become predictable: draw the QKD randomness from "
                        "this seed, so that every authentication mode carries the same sessions")


_STREAMS = ("alice", "bob", "fibre")


def qkd_rng(args: argparse.Namespace, stream: str, rnd: int) -> RandomSource:
    """The randomness of one QKD session: the OS generator, or with --seed a reproducible stream
    per party and round. Authentication keys never come from here."""
    if args.seed is None:
        return SystemRandom()
    return SeededRandom(np.random.SeedSequence([args.seed, _STREAMS.index(stream), rnd]))


def qkd_config(args: argparse.Namespace) -> QKDConfig:
    if not 0 < args.sample_fraction <= 1:
        raise SystemExit("--sample-fraction must be in (0, 1]")
    return QKDConfig(sample_fraction=args.sample_fraction, qber_threshold=args.threshold,
                     error_correction=args.ec, privacy_amplification=args.pa)


def variant_name(args: argparse.Namespace) -> str:
    return {"none": "none", "psk": "psk-hmac",
            "kerberos": f"kerberos-{args.krb_protect}"}[args.mode]


def make_authenticator(args: argparse.Namespace, initiator: bool) -> Authenticator:
    if args.mode == "none":
        from qkdsim.noauth import NullAuthenticator
        return NullAuthenticator()
    if args.mode == "psk":
        from qkdsim.psk import PSKAuthenticator
        key = Path(args.psk_file).read_bytes()
        return PSKAuthenticator(keys={(args.id, args.peer): key})
    from qkdsim.kerberos import KerberosAuthenticator  # needs python-gssapi
    return KerberosAuthenticator(
        keytab=args.krb_keytab or f"/secrets/{args.id}.keytab",
        initiator=initiator, realm=args.realm, protect=args.krb_protect,
        ccache=args.krb_ccache or f"/tmp/krb5cc_qkd_{args.id}",
    )


# --------------------------------------------------------------------------------------------
# Coordinated start
# --------------------------------------------------------------------------------------------

def mark_ready(args: argparse.Namespace) -> None:
    if args.results:
        Path(args.results).mkdir(parents=True, exist_ok=True)
        (Path(args.results) / "ready").write_text(str(time.time_ns()))


def _read_start(path: Path) -> int:
    while True:
        try:
            return int(path.read_text())
        except (OSError, ValueError):   # not written yet
            time.sleep(0.005)


def wait_for_start(args: argparse.Namespace) -> int:
    """Block until the agreed start time T0 and return it (now, without a start file)."""
    if not args.start_file:
        return time.time_ns()
    t0 = _read_start(Path(args.start_file))
    delay = (t0 - time.time_ns()) / 1e9
    if delay > 0:
        time.sleep(delay)
    return t0


def start_time(args: argparse.Namespace) -> int:
    """T0, for a party that does not wait for it (Bob): read it once it exists."""
    return _read_start(Path(args.start_file)) if args.start_file else time.time_ns()


# --------------------------------------------------------------------------------------------
# Recording
# --------------------------------------------------------------------------------------------

class Recorder:
    """Emits interfaces.Event records for one party to <results>/events.jsonl."""

    def __init__(self, args: argparse.Namespace, role: str) -> None:
        self.args = args
        self.role = role
        self.variant = variant_name(args)
        self.sink: JsonlSink | ListSink = (JsonlSink(Path(args.results) / "events.jsonl")
                                           if args.results else ListSink())

    def log(self, text: str) -> None:
        log(self.args.id, text)

    def emit(self, component: str, event: str, cpu_ns: int | None = None,
             **extra: Any) -> None:
        self.sink.emit(Event(
            run_id=self.args.run_id, variant=self.variant, component=component, event=event,
            node=self.args.id, peer=self.args.peer, cpu_ns=cpu_ns,
            round_trips=int(extra.get("hs_round_trips", 0)) + int(extra.get("qkd_round_trips", 0)),
            bytes_sent=int(extra.get("hs_bytes_sent", 0)) + int(extra.get("qkd_bytes_sent", 0)),
            extra={"role": self.role, "mode": self.args.mode, **extra},
        ))

    def finish(self, auth: Authenticator, me: str) -> None:
        """Final per-process numbers: peak memory, total CPU, network bytes, storage."""
        rx, tx = net_bytes()
        self.emit("process", "process_end", cpu_ns=time.process_time_ns(),
                  process_cpu_ns=time.process_time_ns(), peak_rss_bytes=peak_rss_bytes(),
                  cgroup_memory_peak_bytes=cgroup_memory_peak_bytes(),
                  net_rx_bytes=rx, net_tx_bytes=tx, storage_bytes=auth.storage_bytes(me))
        if isinstance(self.sink, JsonlSink):
            self.sink.close()


def handshake_details(auth: Authenticator) -> dict[str, Any]:
    """Sub-phase timings an authenticator reports about its last handshake (Kerberos: TGS)."""
    return dict(getattr(auth, "last_handshake", {}) or {})


def session_metrics(meter: MeteredChannel, msession: MeteredSession, block: KeyBlock,
                    auth: Authenticator, me: str, key_bits: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for phase, prefix in (("handshake", "hs"), ("qkd", "qkd")):
        t = meter.traffic.get(phase, Traffic())
        out.update({f"{prefix}_messages_sent": t.messages_sent,
                    f"{prefix}_messages_recv": t.messages_recv,
                    f"{prefix}_bytes_sent": t.bytes_sent, f"{prefix}_bytes_recv": t.bytes_recv,
                    f"{prefix}_round_trips": t.round_trips})
    out.update(
        auth_msg_calls=msession.calls, auth_msg_cpu_ns=msession.cpu_ns,
        auth_msg_wall_ns=msession.wall_ns, auth_overhead_bytes=msession.overhead_bytes,
        pulses=block.raw_bits, detected_bits=block.detected_bits,
        sifted_bits=block.sifted_bits, leaked_bits=block.leaked_bits, key_bits=key_bits,
        qber=block.qber, aborted=block.aborted, abort_reason=block.abort_reason,
        fingerprint=fingerprint(block.key) if not block.aborted else "",
        storage_bytes=auth.storage_bytes(me),
    )
    return out


ABORT_TEXT = {
    "qber": "error rate too high, the channel may be eavesdropped",
    "ec_failed": "the keys still differ after error correction",
    "key_too_short": "nothing left after privacy amplification (too much leaked)",
}


def report(rec: Recorder, party: Any, block: KeyBlock, show: int) -> None:
    lost = block.raw_bits - block.detected_bits
    rec.log(f"detected {block.detected_bits} of {block.raw_bits} pulses"
            + (f" ({lost} lost)" if lost else "")
            + f"; sifted key: {block.sifted_bits} bits; QBER {block.qber:.1%} on "
            f"{party.sample_size} sample bits (abort above {party.config.qber_threshold:.0%})")
    st = party.stats
    if "corrected_bits" in st and party.config.error_correction != "none":
        fixed = f", {st['ec_errors_corrected']} errors fixed" if rec.role == "bob" else ""
        rec.log(f"error correction ({party.config.error_correction}): {st['ec_rounds']} round "
                f"trips, {block.leaked_bits} bits leaked{fixed}")
    if "pa_wall_ns" in st and party.config.privacy_amplification != "none":
        rec.log(f"privacy amplification: {st['corrected_bits']} -> {len(party.key)} bits")
    if block.aborted:
        rec.log(f"ABORT: {ABORT_TEXT.get(block.abort_reason, block.abort_reason)}; "
                "key discarded")
        return
    if show:
        bits = "".join(map(str, party.key[:show]))
        rec.log(f"final key bits: {bits}{'...' if len(party.key) > show else ''}")
    rec.log(f"final key: {len(party.key)} bits, fingerprint (sha256) {fingerprint(block.key)}"
            "  <- compare with the other side")
