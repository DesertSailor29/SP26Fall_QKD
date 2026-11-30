"""Privacy amplification: shrink the corrected key so that what Eve knows about it no longer
matters, by hashing it with a random Toeplitz matrix (a 2-universal hash family).

How much to shrink (asymptotic BB84 bound, Shor-Preskill, no finite-key corrections):

    m = n (1 - h(QBER)) - leaked_EC - 2 log2(1/epsilon)

n (1 - h(QBER)) is what remains secret after Eve's attack on the quantum channel (her information
grows with the error rate she causes), leaked_EC is every bit error correction disclosed, and the
last term is the security margin for a failure probability epsilon. If m <= 0, no key can be
made and the session aborts.

Message (Alice -> Bob, authenticated): "pa_seed"  the output length m and the n + m - 1 seed bits
that define the m x n Toeplitz matrix. The seed is public; the key stays secret.
"""

from __future__ import annotations

import math

import numpy as np

from qkdsim.codec import ProtocolError, decode_bits, encode_bits, recv_msg, send_msg
from qkdsim.interfaces import Bits, Channel, Role
from qkdsim.rng import RandomSource, SystemRandom


def binary_entropy(p: float) -> float:
    p = min(max(p, 0.0), 0.5)
    if p == 0:
        return 0.0
    return -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def secret_key_length(n: int, qber: float, leaked_bits: int, epsilon: float = 1e-10) -> int:
    """Bits of secret key that n corrected bits yield (0 if none)."""
    if not 0 < epsilon < 1:
        raise ValueError("epsilon must be in (0, 1)")
    if n <= 0:
        return 0
    m = n * (1 - binary_entropy(qber)) - leaked_bits - 2 * math.log2(1 / epsilon)
    return max(0, min(n, math.floor(m)))


def toeplitz_hash(seed: Bits, key: Bits, out_bits: int) -> Bits:
    """y = T x mod 2 for the m x n Toeplitz matrix T[i, j] = seed[i - j + n - 1].

    Each y_i is a sum of products seed[i + n - 1 - j] * key[j], i.e. entry i + n - 1 of the
    convolution of seed and key, computed with an FFT in O((n + m) log(n + m)) without building
    the matrix (which would take n * m bytes).
    """
    n, m = len(key), out_bits
    if len(seed) != n + m - 1:
        raise ValueError("a Toeplitz seed for an m x n matrix has n + m - 1 bits")
    size = 1 << (len(seed) + n - 2).bit_length()
    conv = np.fft.irfft(np.fft.rfft(seed.astype(np.float64), size)
                        * np.fft.rfft(key.astype(np.float64), size), size)
    return (np.rint(conv[n - 1:n - 1 + m]).astype(np.int64) & 1).astype(np.uint8)


class ToeplitzAmplifier:
    """PrivacyAmplifier: Alice picks the seed and sends it; both hash their key with it."""

    name = "toeplitz"

    def __init__(self, rng: RandomSource | None = None) -> None:
        self.rng = rng if rng is not None else SystemRandom()

    def run(self, role: Role, key: Bits, out_bits: int, channel: Channel) -> Bits:
        n = len(key)
        if not 0 < out_bits <= n:
            raise ValueError("output length must be in 1..len(key)")
        if role is Role.ALICE:
            seed = self.rng.bits(n + out_bits - 1)
            send_msg(channel, "pa_seed", {"out_bits": out_bits, "seed": encode_bits(seed)})
        else:
            msg = recv_msg(channel, "pa_seed")
            if msg.get("out_bits") != out_bits:
                raise ProtocolError(f"Alice wants {msg.get('out_bits')} key bits, "
                                    f"Bob computed {out_bits}")
            seed = decode_bits(msg["seed"])
            if len(seed) != n + out_bits - 1:
                raise ProtocolError("pa_seed has the wrong length")
        return toeplitz_hash(seed, key, out_bits)


class NoAmplification:
    """PrivacyAmplifier that keeps the first `out_bits` bits; the parties pass the whole key
    when privacy amplification is off. Eve's knowledge stays in the key: baseline only."""

    name = "none"

    def run(self, role: Role, key: Bits, out_bits: int, channel: Channel) -> Bits:
        return key[:out_bits].copy()


def make_amplifier(name: str, rng: RandomSource) -> ToeplitzAmplifier | NoAmplification:
    if name == "toeplitz":
        return ToeplitzAmplifier(rng)
    if name == "none":
        return NoAmplification()
    raise ValueError(f"unknown privacy amplification {name!r} (toeplitz | none)")
