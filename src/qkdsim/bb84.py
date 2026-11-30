"""What Alice's and Bob's sides of BB84 share: the message flow, the sample size and the result.

Classical messages, all through the (authenticated) classical Channel:

  Bob   -> Alice  "bases"   Bob's measurement bases
  Alice -> Bob    "sift"    mask of positions where the bases matched
  Alice -> Bob    "sample"  random positions of the sifted key and Alice's bits there
  Bob   -> Alice  "qber"    error rate Bob found on that sample

The sample is public after this exchange, so both sides drop it from the key. Error correction and
privacy amplification are not implemented yet, so the final key is the sifted key minus the sample
and `leaked_bits` is 0.
"""

from __future__ import annotations

import hashlib

import numpy as np

from qkdsim.interfaces import KeyBlock


def sample_size(n_sifted: int, fraction: float) -> int:
    """How many sifted bits to sacrifice for error estimation (at least 1, at most all)."""
    if n_sifted <= 0:
        raise ValueError("no sifted bits to estimate the error rate on")
    if not 0 < fraction <= 1:
        raise ValueError("sample fraction must be in (0, 1]")
    return min(n_sifted, max(1, round(n_sifted * fraction)))


def link_id(a: str, b: str) -> str:
    return "--".join(sorted((a, b)))


def key_block(local: str, peer: str, block_id: int, key_bits: np.ndarray, qber: float,
              raw_bits: int, sifted_bits: int, threshold: float) -> KeyBlock:
    aborted = qber > threshold
    return KeyBlock(
        link_id=link_id(local, peer), block_id=block_id,
        key=b"" if aborted else np.packbits(key_bits).tobytes(),
        qber=qber, raw_bits=raw_bits, sifted_bits=sifted_bits, leaked_bits=0, aborted=aborted,
    )


def fingerprint(key: bytes) -> str:
    """Short SHA-256 fingerprint to compare keys across parties. Never print the key itself."""
    return hashlib.sha256(key).hexdigest()[:16]
