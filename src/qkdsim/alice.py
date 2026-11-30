"""Alice, the sender: python -m qkdsim.alice [options]

`Alice` is her side of one BB84 session (interfaces.QKDSender). She prepares random bits in random
bases, sends them over the quantum link, and runs her side of the post-processing with Bob over the
classical channel (message flow: see qkdsim.bb84). She owns her randomness and secrets and only
ever sees a Channel, so she cannot tell which authenticator protects it.

As a process (`run`), she connects to Bob, authenticates, and runs one or more QKD sessions,
measuring every phase (see qkdsim.party).
"""

from __future__ import annotations

import argparse
import sys
import time

import numpy as np

from qkdsim import channel as net
from qkdsim import party
from qkdsim.bb84 import key_block, sample_size
from qkdsim.channel import AuthenticatedChannel, MeteredChannel, TcpChannel
from qkdsim.codec import ProtocolError, decode_bits, encode_bits, recv_msg, send_msg
from qkdsim.interfaces import Channel, KeyBlock, PulseSender, QKDConfig
from qkdsim.metrics import MeteredSession, Timer
from qkdsim.quantum import Pulses, TcpPulseSender
from qkdsim.rng import RandomSource, SystemRandom
from qkdsim.sifting import matching_mask, sift

__all__ = ["Alice", "main", "run", "sample_size"]


class Alice:
    """One BB84 session on Alice's side. After run(), the intermediate results stay readable
    (sifted_key, sample_size, qber, key) for logging and tests."""

    def __init__(self, rng: RandomSource | None = None, config: QKDConfig | None = None,
                 local: str = "alice", peer: str = "bob", block_id: int = 0) -> None:
        self.rng = rng if rng is not None else SystemRandom()
        self.config = config if config is not None else QKDConfig()
        self.local, self.peer, self.block_id = local, peer, block_id
        self.bits: np.ndarray | None = None
        self.bases: np.ndarray | None = None
        self.sifted_key: np.ndarray | None = None
        self.sample_size = 0
        self.qber: float | None = None
        self.key: np.ndarray | None = None

    def run(self, n_pulses: int, quantum: PulseSender, classical: Channel) -> KeyBlock:
        if n_pulses <= 0:
            raise ValueError("n_pulses must be positive")
        self.bits, self.bases = self.rng.bits(n_pulses), self.rng.bits(n_pulses)
        quantum.send(Pulses(bits=self.bits.copy(), bases=self.bases.copy()))

        bob_bases = decode_bits(recv_msg(classical, "bases")["bases"])
        if bob_bases.shape != self.bases.shape:
            raise ProtocolError("Bob announced a different number of bases than pulses sent")
        mask = matching_mask(self.bases, bob_bases)
        send_msg(classical, "sift", {"mask": encode_bits(mask)})
        self.sifted_key = sift(self.bits, mask)

        # Reveal a random sample of the sifted key so Bob can count errors on it.
        n = len(self.sifted_key)
        self.sample_size = sample_size(n, self.config.sample_fraction)
        sample = np.zeros(n, dtype=bool)
        sample[self.rng.sample(n, self.sample_size)] = True
        send_msg(classical, "sample", {"mask": encode_bits(sample),
                                       "bits": encode_bits(self.sifted_key[sample])})
        self.key = self.sifted_key[~sample].copy()

        self.qber = float(recv_msg(classical, "qber")["qber"])
        return key_block(self.local, self.peer, self.block_id, self.key, self.qber,
                         raw_bits=n_pulses, sifted_bits=n,
                         threshold=self.config.qber_threshold)


def run(args: argparse.Namespace) -> int:
    """Alice as her own process (e.g. her own container), over TCP."""
    me = args.id
    rec = party.Recorder(args, role="alice")
    auth = party.make_authenticator(args, initiator=True)
    config = party.qkd_config(args)
    party.mark_ready(args)
    t0 = party.wait_for_start(args)
    rec.log(f"mode {rec.variant}; {args.rounds} session(s) with {args.peer} at {args.bob}")

    login: dict[str, int] = {}
    if hasattr(auth, "login"):   # Kerberos: AS exchange, the TGT comes from the keytab
        with Timer() as t:
            auth.login(me)
        login = {"as_wall_ns": t.wall_ns, "as_cpu_ns": t.cpu_ns}
        rec.emit("auth", "as_exchange", cpu_ns=t.cpu_ns, wall_ns=t.wall_ns)
        rec.log(f"got a TGT in {t.wall_ns / 1e6:.1f} ms")

    failed = False
    for rnd in range(args.rounds):
        m: dict[str, object] = {"round": rnd, "t_start_ns": time.time_ns() - t0}
        if rnd == 0:
            m.update(login)
        classical: Channel | None = None
        try:
            with Timer() as t:
                sock = net.connect(args.bob)
            m.update(connect_wall_ns=t.wall_ns, connect_cpu_ns=t.cpu_ns)
            classical = TcpChannel(sock)
            meter = MeteredChannel(classical)
            meter.phase = "handshake"
            with Timer() as t:
                session = auth.establish(me, args.peer, meter)
            m.update(handshake_wall_ns=t.wall_ns, handshake_cpu_ns=t.cpu_ns,
                     **party.handshake_details(auth))
            m["ready_ns"] = time.time_ns() - t0

            meter.phase = "qkd"
            msession = MeteredSession(session)
            classical = AuthenticatedChannel(meter, msession)
            alice = Alice(SystemRandom(), config, me, args.peer, block_id=rnd)
            pulses = TcpPulseSender(args.quantum)
            with Timer() as t:
                block = alice.run(args.pulses, pulses, classical)
            m.update(qkd_wall_ns=t.wall_ns, qkd_cpu_ns=t.cpu_ns, quantum_bytes=pulses.bytes_sent)
            m["end_ns"] = time.time_ns() - t0
            m.update(party.session_metrics(meter, msession, block, auth, me,
                                          key_bits=len(alice.key)))
            m["sample_bits"] = alice.sample_size
            rec.emit("qkd", "session", **m)
            party.report(rec, alice, block, args.show)
        except Exception as e:  # noqa: BLE001 - record and carry on with the next round
            failed = True
            rec.emit("qkd", "session_error", round=rnd, error=f"{type(e).__name__}: {e}")
            rec.log(f"session {rnd} FAILED: {type(e).__name__}: {e}")
        finally:
            if classical is not None:
                classical.close()
    rec.finish(auth, me)
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qkdsim.alice", description="Run Alice, the sender.")
    party.add_common_args(p, default_id="alice", default_peer="bob")
    p.add_argument("-n", "--pulses", type=int, default=1000, help="qubits to send per session")
    p.add_argument("--bob", default=f"bob:{party.CLASSICAL_PORT}", help="Bob's classical host:port")
    p.add_argument("--quantum", default=f"bob:{party.QUANTUM_PORT}",
                   help="where the quantum link goes, host:port (Bob, or Eve to tap it)")
    args = p.parse_args(argv)
    if args.pulses <= 0:
        p.error("--pulses must be positive")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
