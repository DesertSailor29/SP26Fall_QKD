import numpy as np
import pytest

from qkdsim.bb84 import fingerprint, key_block, link_id, sample_size
from qkdsim.codec import ProtocolError, decode_bits, decode_msg, encode_bits, encode_msg
from qkdsim.quantum import (
    InProcessPulseLink,
    InterceptResendEve,
    PerfectChannel,
    Pulses,
    decode_pulses,
    encode_pulses,
    measure,
)
from qkdsim.rng import SeededRandom, SystemRandom
from qkdsim.sifting import matching_mask, sift

# --- rng ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("src", [SystemRandom(), SeededRandom(1)])
@pytest.mark.parametrize("n", [1, 7, 8, 9, 1000])
def test_bits_shape_and_values(src, n):
    b = src.bits(n)
    assert b.shape == (n,) and b.dtype == np.uint8
    assert set(np.unique(b)) <= {0, 1}


def test_seeded_is_reproducible():
    assert np.array_equal(SeededRandom(5).bits(100), SeededRandom(5).bits(100))


# --- quantum -----------------------------------------------------------------------------------

def test_matching_basis_returns_prepared_bit():
    rng = SeededRandom(0)
    p = Pulses(bits=rng.bits(1000), bases=rng.bits(1000))
    assert np.array_equal(measure(p, p.bases.copy(), rng), p.bits)


def test_wrong_basis_gives_coin_flip():
    n = 10_000
    p = Pulses(bits=np.zeros(n, np.uint8), bases=np.zeros(n, np.uint8))
    out = measure(p, np.ones(n, np.uint8), SeededRandom(0))
    assert abs(out.mean() - 0.5) < 0.02  # ~4 sigma


def test_perfect_channel_copies():
    p = Pulses(bits=np.array([0, 1], np.uint8), bases=np.array([1, 0], np.uint8))
    q = PerfectChannel().transmit(p)
    assert np.array_equal(p.bits, q.bits) and np.array_equal(p.bases, q.bases)
    assert not np.shares_memory(p.bits, q.bits)


def test_pulses_reject_mismatched_lengths():
    with pytest.raises(ValueError):
        Pulses(bits=np.zeros(3, np.uint8), bases=np.zeros(4, np.uint8))


# --- sifting -----------------------------------------------------------------------------------

def test_sifting_keeps_matching_positions():
    a = np.array([0, 1, 0, 1, 1], np.uint8)
    b = np.array([0, 0, 0, 1, 0], np.uint8)
    mask = matching_mask(a, b)
    assert mask.tolist() == [True, False, True, True, False]
    assert sift(np.array([1, 1, 0, 1, 0], np.uint8), mask).tolist() == [1, 0, 1]


# --- codec -------------------------------------------------------------------------------------

def test_message_roundtrip_is_canonical():
    a = encode_msg("sift", {"b": 1, "a": [1, 2]})
    assert a == encode_msg("sift", {"a": [1, 2], "b": 1})
    assert decode_msg(a, "sift") == {"a": [1, 2], "b": 1}


@pytest.mark.parametrize("data", [b"not json", b'{"kind": "sift"}', b"[]"])
def test_malformed_messages_raise_protocol_error(data):
    with pytest.raises(ProtocolError):
        decode_msg(data, "sift")


def test_unexpected_kind_raises_protocol_error():
    with pytest.raises(ProtocolError):
        decode_msg(encode_msg("qber", {}), "sift")


def test_malformed_bit_field_raises_protocol_error():
    with pytest.raises(ProtocolError):
        decode_bits({"n": 100, "b64": "AA=="})


@pytest.mark.parametrize("n", [0, 1, 8, 13, 1000])
def test_bit_codec_roundtrip(n):
    bits = SeededRandom(n).bits(n)
    assert np.array_equal(decode_bits(encode_bits(bits)), bits)


@pytest.mark.parametrize("src", [SystemRandom(), SeededRandom(0)])
def test_sample_positions_are_distinct_sorted_in_range(src):
    idx = src.sample(100, 30)
    assert len(idx) == 30 == len(set(idx.tolist()))
    assert list(idx) == sorted(idx) and idx.min() >= 0 and idx.max() < 100


def test_sample_size_bounds():
    assert sample_size(100, 0.25) == 25
    assert sample_size(1, 0.25) == 1
    with pytest.raises(ValueError):
        sample_size(0, 0.25)
    with pytest.raises(ValueError):
        sample_size(10, 0)


def test_eve_resends_in_her_own_bases():
    rng = SeededRandom(5)
    pulses = Pulses(bits=rng.bits(1000), bases=rng.bits(1000))
    eve = InterceptResendEve(SeededRandom(6))
    out = eve.transmit(pulses)
    assert np.array_equal(out.bases, eve.bases) and np.array_equal(out.bits, eve.results)
    same = eve.bases == pulses.bases
    assert np.array_equal(out.bits[same], pulses.bits[same])


def test_pulses_codec_roundtrip():
    rng = SeededRandom(2)
    p = Pulses(bits=rng.bits(333), bases=rng.bits(333))
    q = decode_pulses(encode_pulses(p))
    assert np.array_equal(p.bits, q.bits) and np.array_equal(p.bases, q.bases)


def test_in_process_pulse_link_applies_the_quantum_link():
    rng = SeededRandom(3)
    p = Pulses(bits=rng.bits(100), bases=rng.bits(100))
    eve = InterceptResendEve(SeededRandom(4))
    link = InProcessPulseLink(eve, timeout=1)
    link.send(p)
    assert np.array_equal(link.receive().bases, eve.bases)
    with pytest.raises(TimeoutError):
        InProcessPulseLink(timeout=0.01).receive()


# --- bb84 helpers ------------------------------------------------------------------------------

def test_key_block_and_link_id():
    key = np.array([1, 0, 1, 1, 0, 0, 0, 1, 1], np.uint8)
    b = key_block("bob1", "alice1", 3, key, qber=0.0, raw_bits=40, sifted_bits=20)
    assert b.link_id == link_id("alice1", "bob1") == "alice1--bob1"
    assert b.key == np.packbits(key).tobytes() and not b.aborted and b.block_id == 3
    assert b.detected_bits == 40 and b.abort_reason == ""
    bad = key_block("a", "b", 0, key, qber=0.2, raw_bits=40, sifted_bits=20, abort_reason="qber")
    assert bad.aborted and bad.key == b""
    assert len(fingerprint(b.key)) == 16 and fingerprint(b.key) != fingerprint(b"")
