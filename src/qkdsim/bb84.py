"""What Alice's and Bob's sides of BB84 share: the message flow, the sample size, the
post-processing after the QBER estimate, and the result.

Classical messages, all through the (authenticated) classical Channel:

  Bob   -> Alice  "bases"   which pulses Bob detected, and his measurement bases for those
  Alice -> Bob    "sift"    mask of the detected positions where the bases matched
  Alice -> Bob    "sample"  random positions of the sifted key and Alice's bits there
  Bob   -> Alice  "qber"    error rate Bob found on that sample
  -- stop here if the QBER is above the threshold --
  error correction          "ec_*" messages, see qkdsim.cascade (none with --ec none)
  privacy amplification     "pa_seed", see qkdsim.privacy (none with --pa none)

The sample is public after this exchange, so both sides drop it from the key. Error correction
makes Bob's key equal to Alice's and counts the bits it disclosed; privacy amplification shrinks
the key by everything Eve may know (qkdsim.privacy.secret_key_length).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

import numpy as np

from qkdsim.interfaces import (
    Bits,
    Channel,
    ErrorCorrector,
    KeyBlock,
    PrivacyAmplifier,
    QKDConfig,
    Role,
)
from qkdsim.metrics import Timer
from qkdsim.privacy import secret_key_length


def sample_size(n_sifted: int, fraction: float) -> int:
    """How many sifted bits to sacrifice for error estimation (at least 1, at most all)."""
    if n_sifted <= 0:
        raise ValueError("no sifted bits to estimate the error rate on")
    if not 0 < fraction <= 1:
        raise ValueError("sample fraction must be in (0, 1]")
    return min(n_sifted, max(1, round(n_sifted * fraction)))


def link_id(a: str, b: str) -> str:
    return "--".join(sorted((a, b)))


@dataclass
class PostProcessed:
    key: Bits                 # final key (empty if aborted)
    leaked_bits: int = 0
    abort_reason: str = ""    # "" | "qber" | "ec_failed" | "key_too_short"
    stats: dict[str, int] = field(default_factory=dict)


def post_process(role: Role, key: Bits, qber: float, config: QKDConfig,
                 corrector: ErrorCorrector, amplifier: PrivacyAmplifier,
                 channel: Channel) -> PostProcessed:
    """Everything after the QBER estimate. Both sides call it with the same qber, so they take
    the same branches; `key` is the sifted key without the sample."""
    empty = np.zeros(0, dtype=np.uint8)
    if qber > config.qber_threshold:
        return PostProcessed(empty, abort_reason="qber")

    with Timer() as t:
        corrected = corrector.run(role, key, qber, channel)
    stats = {"ec_wall_ns": t.wall_ns, "ec_cpu_ns": t.cpu_ns, "ec_rounds": corrected.rounds,
             "ec_errors_corrected": corrected.errors_corrected,
             "corrected_bits": len(corrected.key)}
    leaked = corrected.leaked_bits
    if not corrected.verified:
        return PostProcessed(empty, leaked, "ec_failed", stats)

    if config.privacy_amplification == "none":
        out_bits = len(corrected.key)
    else:
        out_bits = secret_key_length(len(corrected.key), qber, leaked, config.pa_epsilon)
    stats["secret_bits"] = out_bits
    if out_bits <= 0:
        return PostProcessed(empty, leaked, "key_too_short", stats)
    with Timer() as t:
        final = amplifier.run(role, corrected.key, out_bits, channel)
    stats.update(pa_wall_ns=t.wall_ns, pa_cpu_ns=t.cpu_ns)
    return PostProcessed(final, leaked, "", stats)


def key_block(local: str, peer: str, block_id: int, key_bits: np.ndarray, qber: float,
              raw_bits: int, sifted_bits: int, leaked_bits: int = 0, abort_reason: str = "",
              detected_bits: int | None = None) -> KeyBlock:
    aborted = bool(abort_reason)
    return KeyBlock(
        link_id=link_id(local, peer), block_id=block_id,
        key=b"" if aborted else np.packbits(key_bits).tobytes(),
        qber=qber, raw_bits=raw_bits, sifted_bits=sifted_bits, leaked_bits=leaked_bits,
        aborted=aborted, detected_bits=raw_bits if detected_bits is None else detected_bits,
        abort_reason=abort_reason,
    )


def fingerprint(key: bytes) -> str:
    """Short SHA-256 fingerprint to compare keys across parties. Never print the key itself."""
    return hashlib.sha256(key).hexdigest()[:16]
