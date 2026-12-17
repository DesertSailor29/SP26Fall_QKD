"""Bare-bones BB84, just functions (taken from the bb84_minimal branch).

A qubit is modelled as a (bit, basis) pair. Basis 0 = rectilinear (+), basis 1 = diagonal (x).
Measuring in the same basis it was prepared in returns the bit; measuring in the other basis
returns a random bit. Nothing else from quantum mechanics is modelled.
"""

import hashlib
import random

QBER_THRESHOLD = 0.11
SAMPLE_FRACTION = 0.25

_rng = random.SystemRandom()  # the operating system's secure generator, not a seeded one


def random_bits(n):
    return [_rng.randint(0, 1) for _ in range(n)]


def alice_prepare(bits, bases):
    """Alice encodes each bit in her chosen basis -> list of 'qubits'."""
    return list(zip(bits, bases, strict=True))


def check_qubits(qubits):
    """The quantum link is not authenticated, so Bob may receive anything on it."""
    if not isinstance(qubits, list) or not qubits:
        raise ValueError("no list of qubits on the quantum link")
    if not all(q in ([0, 0], [0, 1], [1, 0], [1, 1]) for q in qubits):
        raise ValueError("something on the quantum link is not a (bit, basis) pair")
    return qubits


def measure(qubit, basis):
    """Measure one qubit in a basis. Wrong basis = coin flip."""
    bit, prep_basis = qubit
    if basis == prep_basis:
        return bit
    return _rng.randint(0, 1)


def eve_intercept(qubits):
    """Intercept-resend attack: Eve measures in a random basis and resends what she saw."""
    eve_bases = random_bits(len(qubits))
    return [(measure(q, b), b) for q, b in zip(qubits, eve_bases, strict=True)]


def bob_measure(qubits, bases):
    return [measure(q, b) for q, b in zip(qubits, bases, strict=True)]


def sift(alice_bases, bob_bases, bits):
    """Keep only the positions where Alice and Bob used the same basis."""
    return [bit for a, b, bit in zip(alice_bases, bob_bases, bits, strict=True) if a == b]


def pick_sample(key_length, fraction=SAMPLE_FRACTION):
    """Alice picks which sifted positions to reveal publicly for the error estimate."""
    size = max(1, int(key_length * fraction))
    return sorted(_rng.sample(range(key_length), size))


def qber(sample_idx, sample_bits, key):
    """Fraction of the revealed sample bits that differ from our own key."""
    errors = sum(key[i] != bit for i, bit in zip(sample_idx, sample_bits, strict=True))
    return errors / len(sample_idx)


def drop(key, idx):
    """Throw away the revealed sample positions: they are public now."""
    idx = set(idx)
    return [bit for i, bit in enumerate(key) if i not in idx]


def fingerprint(key):
    """Short SHA-256 of the key, safe to print and compare; never print the key itself."""
    return hashlib.sha256("".join(map(str, key)).encode()).hexdigest()[:16]


def show(label, values, limit=20):
    s = "".join(str(v) for v in values[:limit])
    more = "..." if len(values) > limit else ""
    print(f"{label:<22}{s}{more}  ({len(values)})")
