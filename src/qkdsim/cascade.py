"""Error correction: Cascade (Brassard & Salvail, 1993), simplified and batched.

Alice's key is the reference; Bob finds and flips his wrong bits by asking Alice for the parity
of parts of her key. Every parity Alice reveals is one bit of information for Eve (`leaked_bits`),
which privacy amplification later removes.

Pass p shuffles the key with a permutation both sides derive from a public seed (pass 0: no
shuffle) and cuts it into blocks of k_p = k_1 * 2^p bits (at most a quarter of the key), with
k_1 = 0.73 / QBER. Six passes by default, not the original four, which leave an undetected pair
of errors in about 1 key in 100 at 1-2% QBER on keys of a few thousand bits. A block whose
parity differs holds an odd number of errors, and a binary search (parity of the left half, then
of the half that differs, ...) finds one of them. Flipping that bit changes the parity of the
blocks holding it in the earlier passes, which may expose an error that was hidden there in a
pair: that block gets searched again (the "cascade").

Batched: all open searches advance together, so one request/reply round trip asks for one
parity per open search. This is how practical implementations keep the round trips down; the
number of parities revealed is the same as one search at a time.

Messages (Alice <-> Bob, through the authenticated channel):

  Alice -> Bob    "ec_start"   public seed, k_1, number of passes, key length
  Bob   -> Alice  "ec_query"   ranges to give the parity of: (pass, lo, hi) in that pass's order
  Alice -> Bob    "ec_parity"  one parity bit per range                  (repeated per round)
  Bob   -> Alice  "ec_done"
  Alice -> Bob    "ec_verify"  64-bit hash of her key, to confirm the keys now agree
  Bob   -> Alice  "ec_result"  whether his key has the same hash
"""

from __future__ import annotations

import hashlib
import math

import numpy as np

from qkdsim.codec import ProtocolError, decode_bits, encode_bits, recv_any, recv_msg, send_msg
from qkdsim.interfaces import Bits, Channel, Corrected, Role
from qkdsim.rng import RandomSource, SystemRandom

QBER_FLOOR = 0.01     # block sizes as if the QBER were at least 1% (a 0% sample proves little)
CONFIRM_BITS = 64     # length of the confirmation hash, counted as leaked
MAX_PASSES = 16


def initial_block_size(qber: float, n: int) -> int:
    """k_1 = 0.73 / QBER (Cascade's rule of thumb), at least 2 bits and at most the key."""
    k = math.ceil(0.73 / max(qber, QBER_FLOOR))
    return max(1, min(n, max(2, k)))


def confirm_tag(seed: int, key: Bits) -> str:
    data = b"qkdsim-ec-confirm" + seed.to_bytes(8, "big") + len(key).to_bytes(8, "big")
    return hashlib.sha256(data + np.packbits(key).tobytes()).digest()[:CONFIRM_BITS // 8].hex()


class _Layout:
    """The shuffles and block boundaries of every pass (identical on both sides)."""

    def __init__(self, n: int, k1: int, passes: int, seed: int) -> None:
        self.n = n
        # Doubling, but capped at a quarter of the key: a block holding the whole key can never
        # expose a pair of errors, so such a pass would only leak bits.
        cap = max(k1, -(-n // 4))
        self.sizes = [min(n, cap, k1 << p) for p in range(passes)]
        self.perms = [np.arange(n)] + [np.random.default_rng([seed, p]).permutation(n)
                                       for p in range(1, passes)]
        self.pos = []  # pos[p][i] = where key bit i sits in pass p's order
        for perm in self.perms:
            inv = np.empty(n, dtype=np.int64)
            inv[perm] = np.arange(n)
            self.pos.append(inv)

    def n_blocks(self, p: int) -> int:
        return -(-self.n // self.sizes[p])

    def block_range(self, p: int, b: int) -> tuple[int, int]:
        return b * self.sizes[p], min(self.n, (b + 1) * self.sizes[p])

    def block_of(self, p: int, i: int) -> int:
        return int(self.pos[p][i]) // self.sizes[p]

    def parity(self, key: Bits, p: int, lo: int, hi: int) -> int:
        return int(key[self.perms[p][lo:hi]].sum()) & 1


def _seed_from(rng: RandomSource) -> int:
    return int.from_bytes(np.packbits(rng.bits(64)).tobytes(), "big")


class Cascade:
    """ErrorCorrector: Cascade with `passes` passes. The original 4 leave an undetected pair of
    errors in about 1 key in 100 at a QBER of 1-2% (the confirmation hash then aborts); 6 passes
    bring that below 1 in 1000 for a few more leaked bits."""

    name = "cascade"

    def __init__(self, rng: RandomSource | None = None, passes: int = 6) -> None:
        if not 1 <= passes <= MAX_PASSES:
            raise ValueError(f"passes must be in 1..{MAX_PASSES}")
        self.rng = rng if rng is not None else SystemRandom()
        self.passes = passes

    def run(self, role: Role, key: Bits, qber: float, channel: Channel) -> Corrected:
        if len(key) == 0:
            raise ValueError("nothing to correct")
        if role is Role.ALICE:
            return self._alice(key, qber, channel)
        return self._bob(key, channel)

    # Alice answers parity questions about her (fixed) key.
    def _alice(self, key: Bits, qber: float, channel: Channel) -> Corrected:
        n = len(key)
        seed = _seed_from(self.rng)
        k1 = initial_block_size(qber, n)
        send_msg(channel, "ec_start", {"seed": seed, "block": k1, "passes": self.passes, "n": n})
        layout = _Layout(n, k1, self.passes, seed)
        # Prefix sums of the shuffled key per pass: parity of any range in O(1).
        sums = [np.concatenate(([0], np.cumsum(key[perm], dtype=np.int64)))
                for perm in layout.perms]
        revealed = rounds = 0
        while True:
            kind, msg = recv_any(channel, ("ec_query", "ec_done"))
            if kind == "ec_done":
                break
            try:
                ps, los, his = (np.asarray(msg[k], dtype=np.int64) for k in ("pass", "lo", "hi"))
            except (KeyError, TypeError, ValueError) as e:
                raise ProtocolError(f"malformed ec_query: {e}") from e
            if not (ps.shape == los.shape == his.shape and ps.ndim == 1 and len(ps)
                    and ((ps >= 0) & (ps < self.passes)).all()
                    and ((los >= 0) & (los < his) & (his <= n)).all()):
                raise ProtocolError("ec_query asks for ranges outside the key")
            parity = np.empty(len(ps), dtype=np.uint8)
            for p in range(self.passes):
                sel = ps == p
                if sel.any():
                    parity[sel] = (sums[p][his[sel]] - sums[p][los[sel]]) & 1
            send_msg(channel, "ec_parity", {"parity": encode_bits(parity)})
            revealed += len(parity)
            rounds += 1
        send_msg(channel, "ec_verify", {"tag": confirm_tag(seed, key)})
        ok = recv_msg(channel, "ec_result").get("ok") is True
        return Corrected(key=key.copy(), leaked_bits=revealed + CONFIRM_BITS, verified=ok,
                         rounds=rounds)

    # Bob asks the questions and flips his bits.
    def _bob(self, key: Bits, channel: Channel) -> Corrected:
        start = recv_msg(channel, "ec_start")
        try:
            seed, k1, passes, n = (int(start[k]) for k in ("seed", "block", "passes", "n"))
        except (KeyError, TypeError, ValueError) as e:
            raise ProtocolError(f"malformed ec_start: {e}") from e
        if n != len(key) or not 1 <= k1 <= n or not 1 <= passes <= MAX_PASSES \
                or not 0 <= seed < 2 ** 64:
            raise ProtocolError("ec_start does not fit this key")
        key = key.copy()
        layout = _Layout(n, k1, passes, seed)
        alice_parity: dict[int, list[int]] = {}   # pass -> Alice's parity of each block
        # Open searches, one per block at most: (pass, block) -> [lo, hi, Alice's parity of lo:hi]
        searches: dict[tuple[int, int], list[int]] = {}
        stats = {"revealed": 0, "rounds": 0, "flips": 0}

        def ask(queries: list[tuple[int, int, int]]) -> list[int]:
            send_msg(channel, "ec_query", {"pass": [q[0] for q in queries],
                                           "lo": [q[1] for q in queries],
                                           "hi": [q[2] for q in queries]})
            parity = decode_bits(recv_msg(channel, "ec_parity")["parity"])
            if len(parity) != len(queries):
                raise ProtocolError("ec_parity does not answer every range asked")
            stats["revealed"] += len(queries)
            stats["rounds"] += 1
            return [int(x) for x in parity]

        def recheck(p: int, b: int) -> None:
            """After a flip: drop a search whose range no longer differs, open one for a block
            that now differs."""
            s = searches.get((p, b))
            if s is not None and layout.parity(key, p, s[0], s[1]) == s[2]:
                del searches[(p, b)]
                s = None
            if s is None:
                lo, hi = layout.block_range(p, b)
                if layout.parity(key, p, lo, hi) != alice_parity[p][b]:
                    searches[(p, b)] = [lo, hi, alice_parity[p][b]]

        for p in range(passes):
            blocks = [layout.block_range(p, b) for b in range(layout.n_blocks(p))]
            alice_parity[p] = ask([(p, lo, hi) for lo, hi in blocks])
            for b, (lo, hi) in enumerate(blocks):
                if layout.parity(key, p, lo, hi) != alice_parity[p][b]:
                    searches[(p, b)] = [lo, hi, alice_parity[p][b]]
            while searches:
                # Searches narrowed down to one bit: that bit is wrong. Flip it and cascade.
                while single := [k for k, s in searches.items() if s[1] - s[0] == 1]:
                    for k in single:
                        s = searches.get(k)
                        if s is None or s[1] - s[0] != 1:
                            continue
                        del searches[k]
                        if layout.parity(key, k[0], s[0], s[1]) == s[2]:
                            continue   # already fixed by another search this round
                        i = int(layout.perms[k[0]][s[0]])
                        key[i] ^= 1
                        stats["flips"] += 1
                        for q in alice_parity:
                            recheck(q, layout.block_of(q, i))
                if not searches:
                    break
                # One round trip: the parity of the left half of every open search.
                keys = list(searches)
                halves = [(k[0], searches[k][0], (searches[k][0] + searches[k][1]) // 2)
                          for k in keys]
                for k, (q, lo, mid), left in zip(keys, halves, ask(halves), strict=True):
                    hi, whole = searches[k][1], searches[k][2]
                    if layout.parity(key, q, lo, mid) != left:
                        searches[k] = [lo, mid, left]
                    else:
                        searches[k] = [mid, hi, whole ^ left]

        send_msg(channel, "ec_done", {})
        ok = recv_msg(channel, "ec_verify").get("tag") == confirm_tag(seed, key)
        send_msg(channel, "ec_result", {"ok": ok})
        return Corrected(key=key, leaked_bits=stats["revealed"] + CONFIRM_BITS, verified=ok,
                         rounds=stats["rounds"], errors_corrected=stats["flips"])


class NoCorrection:
    """ErrorCorrector that does nothing: no messages, nothing leaked. With a nonzero QBER the
    two keys then differ, and nothing notices. Only for comparing with runs without
    error correction (and for an error rate of 0)."""

    name = "none"

    def run(self, role: Role, key: Bits, qber: float, channel: Channel) -> Corrected:
        return Corrected(key=key.copy(), leaked_bits=0)


def make_corrector(name: str, rng: RandomSource, passes: int = 6) -> Cascade | NoCorrection:
    if name == "cascade":
        return Cascade(rng, passes)
    if name == "none":
        return NoCorrection()
    raise ValueError(f"unknown error correction {name!r} (cascade | none)")
