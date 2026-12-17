"""Bob, the receiver: python -m qkdsim.bob [options]

`Bob` is his side of one BB84 session (interfaces.QKDReceiver). He measures every incoming pulse
in a random basis, then runs his side of the post-processing with Alice over the classical channel
(message flow: see qkdsim.bb84).

As a process (`run`), he listens on two ports, one per channel, and serves a fixed number of
sessions from his one peer. Alice connects to the classical port; the quantum port is reached by
Alice, or by Eve when she taps the link. He waits for Alice as long as it takes.
"""

from __future__ import annotations

import argparse
import sys
import time

import numpy as np

from qkdsim import channel as net
from qkdsim import party
from qkdsim.bb84 import key_block, post_process
from qkdsim.cascade import make_corrector
from qkdsim.channel import AuthenticatedChannel, MeteredChannel, TcpChannel
from qkdsim.codec import ProtocolError, decode_bits, encode_bits, recv_msg, send_msg
from qkdsim.interfaces import (
    Channel,
    ErrorCorrector,
    KeyBlock,
    PrivacyAmplifier,
    PulseReceiver,
    QKDConfig,
    Role,
)
from qkdsim.metrics import MeteredSession, Timer
from qkdsim.privacy import make_amplifier
from qkdsim.quantum import FibreReceiver, NoisyChannel, TcpPulseReceiver, measure
from qkdsim.rng import RandomSource, SystemRandom
from qkdsim.sifting import sift


class Bob:
    """One BB84 session on Bob's side. After run(), the intermediate results stay readable
    (see Alice)."""

    def __init__(self, rng: RandomSource | None = None, config: QKDConfig | None = None,
                 local: str = "bob", peer: str = "alice", block_id: int = 0,
                 corrector: ErrorCorrector | None = None,
                 amplifier: PrivacyAmplifier | None = None) -> None:
        self.rng = rng if rng is not None else SystemRandom()
        self.config = config if config is not None else QKDConfig()
        self.local, self.peer, self.block_id = local, peer, block_id
        self.corrector = corrector if corrector is not None else make_corrector(
            self.config.error_correction, self.rng, self.config.cascade_passes)
        self.amplifier = amplifier if amplifier is not None else make_amplifier(
            self.config.privacy_amplification, self.rng)
        self.bases: np.ndarray | None = None
        self.results: np.ndarray | None = None
        self.detected_bits = 0
        self.sifted_key: np.ndarray | None = None
        self.sample_size = 0
        self.qber: float | None = None
        self.key: np.ndarray | None = None
        self.leaked_bits = 0
        self.abort_reason = ""
        self.stats: dict[str, int] = {}

    def run(self, quantum: PulseReceiver, classical: Channel) -> KeyBlock:
        pulses = quantum.receive()
        self.bases = self.rng.bits(len(pulses))
        self.results = measure(pulses, self.bases, self.rng)
        detected = pulses.detected()   # lost pulses never click
        self.detected_bits = int(detected.sum())
        send_msg(classical, "bases", {"detected": encode_bits(detected),
                                      "bases": encode_bits(self.bases[detected])})

        mask = decode_bits(recv_msg(classical, "sift")["mask"]).astype(bool)
        if mask.shape != (self.detected_bits,):
            raise ProtocolError("sift mask does not fit the pulses detected")
        self.sifted_key = sift(self.results[detected], mask)

        msg = recv_msg(classical, "sample")
        sample = decode_bits(msg["mask"]).astype(bool)
        alice_bits = decode_bits(msg["bits"])
        if sample.shape != self.sifted_key.shape or not sample.any() \
                or alice_bits.shape != (int(sample.sum()),):
            raise ProtocolError("sample does not fit the sifted key")
        errors = int(np.count_nonzero(alice_bits != self.sifted_key[sample]))
        self.sample_size = int(sample.sum())
        self.qber = errors / self.sample_size
        send_msg(classical, "qber", {"qber": self.qber})
        remaining = self.sifted_key[~sample].copy()
        done = post_process(Role.BOB, remaining, self.qber, self.config, self.corrector,
                            self.amplifier, classical)
        self.key, self.leaked_bits = done.key, done.leaked_bits
        self.abort_reason, self.stats = done.abort_reason, done.stats
        return key_block(self.local, self.peer, self.block_id, self.key, self.qber,
                         raw_bits=len(pulses), sifted_bits=len(self.sifted_key),
                         leaked_bits=self.leaked_bits, abort_reason=self.abort_reason,
                         detected_bits=self.detected_bits)


def run(args: argparse.Namespace) -> int:
    """Bob as his own process (e.g. his own container), over TCP."""
    me = args.id
    rec = party.Recorder(args, role="bob")
    auth = party.make_authenticator(args, initiator=False)
    config = party.qkd_config(args)
    classical_server = net.listen(args.classical_port)
    quantum_server = net.listen(args.quantum_port)
    rec.log(f"mode {rec.variant}; listening: classical :{args.classical_port}, "
            f"quantum :{args.quantum_port}; fibre: error rate {args.error_rate:.1%}, "
            f"loss {args.loss:.1%}")
    party.mark_ready(args)

    failed = False
    for rnd in range(args.rounds):
        sock = net.accept(classical_server)
        t0 = party.start_time(args)   # Alice connects only after the start, so it is known now
        m: dict[str, object] = {"round": rnd, "t_start_ns": time.time_ns() - t0}
        classical: Channel = TcpChannel(sock)
        try:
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
            bob = Bob(party.qkd_rng(args, "bob", rnd), config, me, args.peer, block_id=rnd)
            pulses = FibreReceiver(TcpPulseReceiver(quantum_server),
                                   NoisyChannel(party.qkd_rng(args, "fibre", rnd),
                                                args.error_rate, args.loss))
            with Timer() as t:
                block = bob.run(pulses, classical)
            m.update(qkd_wall_ns=t.wall_ns, qkd_cpu_ns=t.cpu_ns,
                     quantum_bytes=pulses.bytes_received)
            m["end_ns"] = time.time_ns() - t0
            m.update(party.session_metrics(meter, msession, block, auth, me,
                                          key_bits=len(bob.key)))
            m.update(sample_bits=bob.sample_size, **bob.stats)
            rec.emit("qkd", "session", **m)
            party.report(rec, bob, block, args.show)
        except Exception as e:  # noqa: BLE001 - record and carry on with the next round
            failed = True
            rec.emit("qkd", "session_error", round=rnd, error=f"{type(e).__name__}: {e}")
            rec.log(f"session {rnd} FAILED: {type(e).__name__}: {e}")
        finally:
            classical.close()
    classical_server.close()
    quantum_server.close()
    rec.finish(auth, me)
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qkdsim.bob", description="Run Bob, the receiver.")
    party.add_common_args(p, default_id="bob", default_peer="alice")
    p.add_argument("--classical-port", type=int, default=party.CLASSICAL_PORT)
    p.add_argument("--quantum-port", type=int, default=party.QUANTUM_PORT)
    p.add_argument("--error-rate", type=float, default=party.DEFAULT_ERROR_RATE,
                   help="fibre model: chance that a pulse's bit is flipped (~ the QBER)")
    p.add_argument("--loss", type=float, default=0.0,
                   help="fibre model: chance that a pulse is lost before Bob's detector")
    args = p.parse_args(argv)
    if not 0 <= args.error_rate <= 0.5:
        p.error("--error-rate must be in [0, 0.5]")
    if not 0 <= args.loss < 1:
        p.error("--loss must be in [0, 1)")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
