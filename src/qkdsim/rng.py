"""Randomness sources.

Normal runs draw from the OS CSPRNG (os.urandom). Tests inject a seeded NumPy generator so runs are
reproducible. Never use the `random` module for protocol randomness.
"""

import os
import random
from typing import Protocol

import numpy as np


class RandomSource(Protocol):
    def bits(self, n: int) -> np.ndarray:
        """Return n independent uniform bits as a uint8 array of 0s and 1s."""
        ...

    def sample(self, n: int, k: int) -> np.ndarray:
        """Return k distinct positions drawn uniformly from range(n), sorted."""
        ...

    def random(self, n: int) -> np.ndarray:
        """Return n independent uniform floats in [0, 1) (for loss and noise in the fibre model)."""
        ...


class SystemRandom:
    """Cryptographically secure bits from os.urandom. The default for real runs."""

    def bits(self, n: int) -> np.ndarray:
        raw = np.frombuffer(os.urandom((n + 7) // 8), dtype=np.uint8)
        return np.unpackbits(raw)[:n].copy()

    def sample(self, n: int, k: int) -> np.ndarray:
        # random.SystemRandom draws from os.urandom, not from the Mersenne Twister.
        return np.sort(np.array(random.SystemRandom().sample(range(n), k), dtype=np.int64))

    def random(self, n: int) -> np.ndarray:
        # 53 random bits per float, the precision of a double.
        raw = np.frombuffer(os.urandom(8 * n), dtype=np.uint64)
        return (raw >> np.uint64(11)).astype(np.float64) * 2.0 ** -53


class SeededRandom:
    """Deterministic bits from a seeded NumPy generator. For tests and reproducible runs only."""

    def __init__(self, seed: int | np.random.SeedSequence) -> None:
        self._gen = np.random.default_rng(seed)

    def bits(self, n: int) -> np.ndarray:
        return self._gen.integers(0, 2, size=n, dtype=np.uint8)

    def sample(self, n: int, k: int) -> np.ndarray:
        return np.sort(self._gen.choice(n, size=k, replace=False).astype(np.int64))

    def random(self, n: int) -> np.ndarray:
        return self._gen.random(n)
