"""Run one party per process: python -m qkdsim.node {alice,bob,eve} [options]

Alice and Bob have their own modules (qkdsim.alice, qkdsim.bob); this module picks one to run.
Eve's process is still here until she gets her own module.

Topology of one pair (the benchmark runs N such pairs at once, see qkdsim.bench):

    alice ──quantum──▶ bob                  (no Eve)
    alice ──quantum──▶ eve ──quantum──▶ bob (with Eve: Alice is pointed at Eve instead)
    alice ◀──classical (TCP, authenticated)──▶ bob

Neither Alice nor Bob is told whether Eve is present; they find out from the QBER.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from qkdsim import channel as net
from qkdsim.party import QUANTUM_PORT, log
from qkdsim.quantum import InterceptResendEve, recv_pulses, send_pulses
from qkdsim.rng import SystemRandom

ROLES = ("alice", "bob", "eve")


def run_eve(args: argparse.Namespace) -> int:
    server = net.listen(args.listen_port)
    log("eve", f"tapping the quantum link on :{args.listen_port}, forwarding to {args.forward}")
    if args.results:
        Path(args.results).mkdir(parents=True, exist_ok=True)
        (Path(args.results) / "ready").write_text("eve")
    with net.accept(server) as asock:
        pulses = recv_pulses(asock)
    server.close()

    eve = InterceptResendEve(SystemRandom())
    resent = eve.transmit(pulses)
    log("eve", f"intercepted {len(pulses)} pulses, measured each in a random basis")
    with net.connect(args.forward) as bsock:
        send_pulses(bsock, resent)
    log("eve", "resent my measurement results to bob")
    return 0


def eve_main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qkdsim.node eve",
                                description="Run Eve, an intercept-resend eavesdropper on the "
                                            "quantum link.")
    p.add_argument("--listen-port", type=int, default=QUANTUM_PORT)
    p.add_argument("--forward", default=f"bob:{QUANTUM_PORT}", help="Bob's quantum host:port")
    p.add_argument("--results", default=None, help="directory for the ready marker")
    return run_eve(p.parse_args(argv))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qkdsim.node", description="Run one BB84 party.",
                                epilog="Options after the role go to that party, "
                                       "e.g. python -m qkdsim.node alice --help")
    p.add_argument("role", choices=ROLES)
    p.add_argument("args", nargs=argparse.REMAINDER, help="options for that party")
    ns = p.parse_args(argv)
    if ns.role == "alice":
        from qkdsim.alice import main as party_main
    elif ns.role == "bob":
        from qkdsim.bob import main as party_main
    else:
        party_main = eve_main
    return party_main(ns.args)


if __name__ == "__main__":
    sys.exit(main())
