"""Eve records one honest PSK session and later plays Bob to a fresh Alice with the recording.

Bob speaks first and Alice cannot tell from the content that his messages are old, so only the
authentication can stop this. Before the session nonces existed, Alice accepted and Eve ended up
with her whole key: she measures Alice's new pulses in Bob's old, public bases."""

import json

import numpy as np
import pytest

from qkdsim.alice import Alice
from qkdsim.channel import AuthenticatedChannel, channel_pair
from qkdsim.codec import decode_bits
from qkdsim.interfaces import AuthError, QKDConfig
from qkdsim.protocol import run_bb84
from qkdsim.psk import PSKAuthenticator, PSKSession
from qkdsim.quantum import measure
from qkdsim.rng import SystemRandom

PULSES = 2000


class NoNonces(PSKAuthenticator):
    """The PSK mode as it was before: nothing distinguishes one session from another."""

    def establish(self, local, peer, via):
        return PSKSession(local, peer, self._keys[(min(local, peer), max(local, peer))], b"", b"")


def payload(wire):
    return json.loads(wire[8:-32])["payload"]


def play_bob(auth):
    """Returns (Alice's key, Eve's key) if Alice accepts; raises what Alice raises."""
    off = {"error_correction": "none", "privacy_amplification": "none"}
    old = run_bb84(PULSES, auth=auth, **off)
    recorded = [r.raw for r in old.transcript if r.direction == "recv"]
    bases = decode_bits(payload(next(m for m in recorded if b'"bases"' in m))["bases"])

    raw_alice, eve = channel_pair(timeout=1)
    for message in recorded:   # the old nonce too, if there is one
        eve.send(message)

    class EveAtTheFibre:
        def send(self, pulses):
            self.bits = measure(pulses, bases, SystemRandom())

    fibre = EveAtTheFibre()
    alice = Alice(SystemRandom(), QKDConfig(**off))
    session = auth.establish("alice", "bob", raw_alice)
    alice.run(PULSES, fibre, AuthenticatedChannel(raw_alice, session))
    sifted = fibre.bits[decode_bits(payload(eve.recv())["mask"]).astype(bool)]
    return alice.key, sifted[~decode_bits(payload(eve.recv())["mask"]).astype(bool)]


def enrolled(cls):
    auth = cls()
    auth.enroll("alice")
    auth.enroll("bob")
    return auth


def test_the_attack_works_without_nonces():
    """Shows that the test below tests something."""
    alice_key, eve_key = play_bob(enrolled(NoNonces))
    assert len(alice_key) > 0 and np.array_equal(alice_key, eve_key)


def test_a_recorded_session_cannot_be_replayed_to_alice():
    with pytest.raises(AuthError, match="bad tag"):
        play_bob(enrolled(PSKAuthenticator))
