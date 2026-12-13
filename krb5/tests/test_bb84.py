"""The BB84 functions on their own: no network, no Kerberos."""

import random

import bb84
import pytest

N = 4000  # large enough that the statistical checks practically never fail by chance


def exchange(eve=False):
    """One run up to sifting -> (Alice's sifted key, Bob's sifted key)."""
    bits, a_bases, b_bases = (bb84.random_bits(N) for _ in range(3))
    qubits = bb84.alice_prepare(bits, a_bases)
    if eve:
        qubits = bb84.eve_intercept(qubits)
    measured = bb84.bob_measure(qubits, b_bases)
    return bb84.sift(a_bases, b_bases, bits), bb84.sift(a_bases, b_bases, measured)


def error_rate(alice, bob):
    return sum(a != b for a, b in zip(alice, bob, strict=True)) / len(alice)


def test_same_basis_returns_the_bit():
    assert all(bb84.measure((bit, basis), basis) == bit for bit in (0, 1) for basis in (0, 1))


def test_wrong_basis_is_a_coin_flip():
    ones = sum(bb84.measure((1, 0), 1) for _ in range(N))
    assert ones / N == pytest.approx(0.5, abs=0.06)


def test_sift_keeps_only_matching_bases():
    assert bb84.sift([0, 0, 1, 1], [0, 1, 1, 0], [1, 0, 0, 1]) == [1, 0]


def test_without_eve_the_sifted_keys_are_equal():
    alice, bob = exchange()
    assert alice == bob
    assert len(alice) / N == pytest.approx(0.5, abs=0.06)


def test_intercept_resend_causes_about_25_percent_errors():
    assert error_rate(*exchange(eve=True)) == pytest.approx(0.25, abs=0.07)


def test_qber_counts_the_wrong_sample_bits():
    assert bb84.qber([0, 2, 3], [1, 1, 0], [1, 0, 0, 0]) == pytest.approx(1 / 3)


def test_sample_positions_are_dropped_from_the_key():
    idx = bb84.pick_sample(100)
    assert len(set(idx)) == 25
    assert bb84.drop(list(range(100)), idx) == [i for i in range(100) if i not in idx]


def test_randomness_does_not_depend_on_a_seed():
    """A seeded generator would let anyone who learns its state compute the key."""
    random.seed(1)
    first = bb84.random_bits(256), bb84.pick_sample(1000)
    random.seed(1)
    assert (bb84.random_bits(256), bb84.pick_sample(1000)) != first
