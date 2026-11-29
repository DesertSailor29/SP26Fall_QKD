"""Single-process BB84 runner: Alice and Bob in two threads, joined by in-memory channels.

Same parties and the same channel stack as the one-process-per-party setup (see qkdsim.node), so
this is the quick way to check a change. Message flow: see qkdsim.bb84.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import numpy as np

from qkdsim.alice import Alice
from qkdsim.bob import Bob
from qkdsim.channel import AuthenticatedChannel, MeteredChannel, WireRecord, channel_pair
from qkdsim.interfaces import Authenticator, KeyBlock, QKDConfig
from qkdsim.noauth import NullAuthenticator
from qkdsim.quantum import InProcessPulseLink, InterceptResendEve, PerfectChannel, QuantumChannel
from qkdsim.rng import RandomSource, SeededRandom, SystemRandom

TIMEOUT = 30.0


@dataclass(frozen=True)
class BB84Result:
    n_pulses: int
    sifted_bits: int
    sample_size: int
    qber: float
    aborted: bool
    alice_key: np.ndarray  # sifted key minus the public sample
    bob_key: np.ndarray
    alice_block: KeyBlock
    bob_block: KeyBlock
    transcript: list[WireRecord]   # the classical channel as seen from Alice's end

    @property
    def keys_match(self) -> bool:
        return np.array_equal(self.alice_key, self.bob_key)


def make_rngs(seed: int | None) -> tuple[RandomSource, RandomSource, RandomSource]:
    """Independent randomness for Alice, Bob and Eve: OS CSPRNG by default, seeded if given."""
    if seed is None:
        return SystemRandom(), SystemRandom(), SystemRandom()
    seq_a, seq_b, seq_e = np.random.SeedSequence(seed).spawn(3)
    return SeededRandom(seq_a), SeededRandom(seq_b), SeededRandom(seq_e)


def run_bb84(
    n_pulses: int,
    seed: int | None = None,
    eve: bool = False,
    channel: QuantumChannel | None = None,
    sample_fraction: float = QKDConfig.sample_fraction,
    qber_threshold: float = QKDConfig.qber_threshold,
    auth: Authenticator | None = None,
    bob_auth: Authenticator | None = None,
    alice_id: str = "alice",
    bob_id: str = "bob",
) -> BB84Result:
    """Run one session. `auth` authenticates the classical channel (default: none); pass
    `bob_auth` too when each side has its own authenticator object (e.g. Kerberos)."""
    if n_pulses <= 0:
        raise ValueError("n_pulses must be positive")
    if eve and channel is not None:
        raise ValueError("pass either eve=True or a channel, not both")
    rng_a, rng_b, rng_e = make_rngs(seed)
    if channel is None:
        channel = InterceptResendEve(rng_e) if eve else PerfectChannel()
    auth_a = auth if auth is not None else NullAuthenticator()
    auth_b = bob_auth if bob_auth is not None else auth_a
    config = QKDConfig(sample_fraction=sample_fraction, qber_threshold=qber_threshold, seed=seed)

    raw_a, raw_b = channel_pair(timeout=TIMEOUT)
    meter = MeteredChannel(raw_a, record=True)
    link = InProcessPulseLink(channel, timeout=TIMEOUT)
    alice = Alice(rng_a, config, alice_id, bob_id)
    bob = Bob(rng_b, config, bob_id, alice_id)

    def bob_side() -> KeyBlock:
        session = auth_b.establish(bob_id, alice_id, raw_b)
        return bob.run(link, AuthenticatedChannel(raw_b, session))

    with ThreadPoolExecutor(max_workers=1) as pool:
        bob_future = pool.submit(bob_side)
        try:
            meter.phase = "handshake"
            session = auth_a.establish(alice_id, bob_id, meter)
            meter.phase = "qkd"
            alice_block = alice.run(n_pulses, link, AuthenticatedChannel(meter, session))
        except BaseException:
            raw_a.close()   # wakes Bob up, so the thread ends
            raise
        bob_block = bob_future.result(timeout=TIMEOUT)

    return BB84Result(
        n_pulses=n_pulses,
        sifted_bits=len(alice.sifted_key),
        sample_size=alice.sample_size,
        qber=bob.qber,
        aborted=alice_block.aborted,
        alice_key=alice.key,
        bob_key=bob.key,
        alice_block=alice_block,
        bob_block=bob_block,
        transcript=meter.log,
    )
