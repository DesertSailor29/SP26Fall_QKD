"""Error correction (Cascade), privacy amplification (Toeplitz) and the fibre model."""

from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pytest

from qkdsim.cascade import CONFIRM_BITS, Cascade, NoCorrection, initial_block_size
from qkdsim.channel import channel_pair
from qkdsim.codec import ProtocolError, encode_msg, recv_msg, send_msg
from qkdsim.interfaces import Role
from qkdsim.privacy import (
    NoAmplification,
    ToeplitzAmplifier,
    binary_entropy,
    secret_key_length,
    toeplitz_hash,
)
from qkdsim.quantum import (
    ChainedChannel,
    InterceptResendEve,
    NoisyChannel,
    Pulses,
    decode_pulses,
    encode_pulses,
)
from qkdsim.rng import SeededRandom


def both(alice_fn, bob_fn):
    """Run Alice's and Bob's side of a stage against each other over in-memory channels."""
    a, b = channel_pair(timeout=10)
    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(bob_fn, b)
        try:
            ra = alice_fn(a)
        except BaseException:
            a.close()
            raise
        return ra, fut.result(timeout=10)


def noisy_copy(key, n_errors, rng):
    bob = key.copy()
    bob[rng.choice(len(key), n_errors, replace=False)] ^= 1
    return bob


# --- Cascade ---------------------------------------------------------------------------------

@pytest.mark.parametrize(("n", "qber"), [(1, 0.0), (2, 0.5), (3, 0.1), (17, 0.06), (500, 0.0),
                                         (2000, 0.01), (4000, 0.03), (4000, 0.08)])
def test_cascade_makes_keys_equal(n, qber):
    gen = np.random.default_rng(n)
    alice_key = gen.integers(0, 2, n, dtype=np.uint8)
    errors = round(n * qber)
    bob_key = noisy_copy(alice_key, errors, gen)
    ra, rb = both(lambda ch: Cascade(SeededRandom(1)).run(Role.ALICE, alice_key, qber, ch),
                  lambda ch: Cascade(SeededRandom(2)).run(Role.BOB, bob_key, qber, ch))
    assert ra.verified and rb.verified
    assert np.array_equal(ra.key, alice_key) and np.array_equal(rb.key, alice_key)
    assert rb.errors_corrected == errors   # every flip fixes a real error
    assert ra.leaked_bits == rb.leaked_bits >= CONFIRM_BITS
    assert ra.rounds == rb.rounds >= 1
    assert not np.shares_memory(rb.key, bob_key)   # Bob's input is left alone


def test_cascade_leaks_somewhat_more_than_the_shannon_limit():
    gen = np.random.default_rng(0)
    n, qber = 10_000, 0.03
    alice_key = gen.integers(0, 2, n, dtype=np.uint8)
    bob_key = noisy_copy(alice_key, int(n * qber), gen)
    ra, _ = both(lambda ch: Cascade(SeededRandom(1)).run(Role.ALICE, alice_key, qber, ch),
                 lambda ch: Cascade(SeededRandom(2)).run(Role.BOB, bob_key, qber, ch))
    efficiency = (ra.leaked_bits - CONFIRM_BITS) / (n * binary_entropy(qber))
    assert 1.0 < efficiency < 1.6


def test_cascade_reports_a_failure_it_cannot_fix():
    # Two errors in the only block of a single pass: the parities agree, nothing is found.
    alice_key = np.array([0, 1, 1, 0, 1, 0, 0, 1], np.uint8)
    bob_key = alice_key.copy()
    bob_key[[0, 1]] ^= 1
    assert initial_block_size(0.0, 8) == 8
    ra, rb = both(lambda ch: Cascade(SeededRandom(1), passes=1).run(Role.ALICE, alice_key, 0, ch),
                  lambda ch: Cascade(SeededRandom(2), passes=1).run(Role.BOB, bob_key, 0, ch))
    assert not ra.verified and not rb.verified


def test_cascade_alice_rejects_queries_outside_the_key():
    def bob(ch):
        recv_msg(ch, "ec_start")
        send_msg(ch, "ec_query", {"pass": [0], "lo": [0], "hi": [99]})
    with pytest.raises(ProtocolError):
        both(lambda ch: Cascade(SeededRandom(1)).run(Role.ALICE, np.zeros(16, np.uint8), 0, ch),
             bob)


def test_cascade_bob_rejects_a_start_for_another_key_length():
    def alice(ch):
        ch.send(encode_msg("ec_start", {"seed": 1, "block": 4, "passes": 4, "n": 99}))
        return None
    a, b = channel_pair(timeout=2)
    alice(a)
    with pytest.raises(ProtocolError):
        Cascade().run(Role.BOB, np.zeros(16, np.uint8), 0.0, b)


def test_initial_block_size():
    assert initial_block_size(0.073, 10_000) == 10
    assert initial_block_size(0.0, 10_000) == 73      # floor of 1%
    assert initial_block_size(0.5, 10_000) == 2
    assert initial_block_size(0.01, 5) == 5


def test_no_correction_sends_nothing():
    a, _ = channel_pair()
    key = np.array([1, 0, 1], np.uint8)
    r = NoCorrection().run(Role.BOB, key, 0.05, a)
    assert np.array_equal(r.key, key) and r.leaked_bits == 0 and r.verified


# --- privacy amplification -------------------------------------------------------------------

@pytest.mark.parametrize(("n", "m"), [(1, 1), (5, 3), (64, 64), (300, 120), (1000, 1)])
def test_toeplitz_hash_equals_the_matrix_product(n, m):
    gen = np.random.default_rng(n * m)
    seed = gen.integers(0, 2, n + m - 1, dtype=np.uint8)
    key = gen.integers(0, 2, n, dtype=np.uint8)
    t = np.array([[seed[i - j + n - 1] for j in range(n)] for i in range(m)], dtype=np.int64)
    assert np.array_equal(toeplitz_hash(seed, key, m), (t @ key) % 2)


def test_toeplitz_hash_is_exact_for_long_keys():
    gen = np.random.default_rng(3)
    n, m = 60_000, 30_000
    seed = gen.integers(0, 2, n + m - 1, dtype=np.uint8)
    key = gen.integers(0, 2, n, dtype=np.uint8)
    y = toeplitz_hash(seed, key, m)
    for i in (0, 1, m // 2, m - 1):   # spot-check rows against the definition
        row = seed[i + n - 1 - np.arange(n)]
        assert y[i] == int(row.astype(np.int64) @ key) % 2


def test_toeplitz_both_sides_get_the_same_key():
    key = np.random.default_rng(0).integers(0, 2, 500, dtype=np.uint8)
    ka, kb = both(lambda ch: ToeplitzAmplifier(SeededRandom(1)).run(Role.ALICE, key, 200, ch),
                  lambda ch: ToeplitzAmplifier(SeededRandom(2)).run(Role.BOB, key, 200, ch))
    assert len(ka) == 200 and np.array_equal(ka, kb)


def test_toeplitz_bob_rejects_another_output_length():
    key = np.zeros(100, np.uint8)
    with pytest.raises(ProtocolError):
        both(lambda ch: ToeplitzAmplifier().run(Role.ALICE, key, 50, ch),
             lambda ch: ToeplitzAmplifier().run(Role.BOB, key, 40, ch))


def test_no_amplification_keeps_the_key():
    key = np.array([1, 1, 0, 1], np.uint8)
    assert np.array_equal(NoAmplification().run(Role.ALICE, key, 4, None), key)


def test_binary_entropy_and_secret_length():
    assert binary_entropy(0) == 0 and binary_entropy(0.5) == pytest.approx(1)
    assert binary_entropy(0.11) == pytest.approx(0.4999, abs=1e-3)
    assert secret_key_length(1000, 0.0, 0, 1e-10) == 1000 - 67   # 2 log2(1e10) = 66.4
    assert secret_key_length(1000, 0.05, 300, 1e-10) == int(1000 * (1 - binary_entropy(0.05))
                                                            - 300 - 66.44)
    assert secret_key_length(1000, 0.11, 600) == 0
    assert secret_key_length(0, 0.0, 0) == 0


# --- fibre model -----------------------------------------------------------------------------

def test_noisy_channel_loses_and_flips_at_the_given_rates():
    rng = SeededRandom(0)
    n = 100_000
    p = Pulses(bits=np.zeros(n, np.uint8), bases=np.zeros(n, np.uint8))
    out = NoisyChannel(rng, error_rate=0.05, loss=0.3).transmit(p)
    assert abs(out.lost.mean() - 0.3) < 0.01
    assert abs(out.bits.mean() - 0.05) < 0.005
    assert np.array_equal(out.detected(), ~out.lost)
    assert not p.bits.any() and p.lost is None   # the input is untouched


def test_perfect_noisy_channel_marks_nothing_lost():
    p = Pulses(bits=np.ones(10, np.uint8), bases=np.zeros(10, np.uint8))
    out = NoisyChannel(SeededRandom(0)).transmit(p)
    assert out.lost is None and out.detected().all() and np.array_equal(out.bits, p.bits)


def test_noisy_channel_rejects_bad_rates():
    with pytest.raises(ValueError):
        NoisyChannel(SeededRandom(0), error_rate=0.6)
    with pytest.raises(ValueError):
        NoisyChannel(SeededRandom(0), loss=1.0)


def test_loss_survives_eve_and_the_wire():
    n = 1000
    p = Pulses(bits=np.zeros(n, np.uint8), bases=np.zeros(n, np.uint8))
    lossy = ChainedChannel(NoisyChannel(SeededRandom(1), loss=0.5),
                           InterceptResendEve(SeededRandom(2)))
    out = lossy.transmit(p)
    assert out.lost is not None and 400 < out.lost.sum() < 600
    back = decode_pulses(encode_pulses(out))
    assert np.array_equal(back.lost, out.lost) and np.array_equal(back.bits, out.bits)


def test_pulses_validate_the_loss_mask():
    with pytest.raises(ValueError):
        Pulses(bits=np.zeros(3, np.uint8), bases=np.zeros(3, np.uint8),
               lost=np.zeros(2, bool))


def test_seeded_and_system_random_floats():
    from qkdsim.rng import SystemRandom
    for src in (SeededRandom(0), SystemRandom()):
        x = src.random(10_000)
        assert x.shape == (10_000,) and (x >= 0).all() and (x < 1).all()
        assert abs(x.mean() - 0.5) < 0.02
