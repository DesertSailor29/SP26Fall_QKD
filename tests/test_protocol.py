import json

import numpy as np
import pytest

from qkdsim import run_bb84
from qkdsim.privacy import secret_key_length
from qkdsim.psk import PSKAuthenticator


@pytest.mark.parametrize("seed", [0, 1, 2, None])
def test_sifted_keys_match_without_noise(seed):
    r = run_bb84(2000, seed=seed)
    assert r.keys_match
    assert r.sifted_bits > 0


def test_sifted_length_is_about_half():
    n = 10_000
    r = run_bb84(n, seed=123)
    # Binomial(n, 1/2): sigma = 50. Allow 4 sigma.
    assert abs(r.sifted_bits - n / 2) < 200


def test_seeded_runs_are_reproducible():
    a, b = run_bb84(500, seed=7), run_bb84(500, seed=7)
    assert np.array_equal(a.alice_key, b.alice_key)
    assert [e.raw for e in a.transcript] == [e.raw for e in b.transcript]


def test_different_seeds_differ():
    assert not np.array_equal(run_bb84(500, seed=1).alice_key, run_bb84(500, seed=2).alice_key)


def test_keys_are_not_shared_objects():
    r = run_bb84(500, seed=0)
    assert not np.shares_memory(r.alice_key, r.bob_key)


def test_transcript_has_sifting_and_qber_messages():
    r = run_bb84(100, seed=0, error_correction="none", privacy_amplification="none")
    # from Alice's end: Bob's bases in, sift and sample out, QBER in
    assert [(e.direction, e.phase) for e in r.transcript] == [
        ("recv", "qkd"), ("send", "qkd"), ("send", "qkd"), ("recv", "qkd")]
    assert b'"kind":"bases"' in r.transcript[0].raw   # unauthenticated: plain JSON on the wire


def kinds(r):
    return [json.loads(e.raw)["kind"] for e in r.transcript]


def test_transcript_with_error_correction_and_privacy_amplification():
    r = run_bb84(4000, seed=0, error_rate=0.03)
    k = kinds(r)
    assert k[:5] == ["bases", "sift", "sample", "qber", "ec_start"]
    assert k[-4:] == ["ec_done", "ec_verify", "ec_result", "pa_seed"]
    middle = k[5:-4]
    assert middle == ["ec_query", "ec_parity"] * (len(middle) // 2)
    assert len(middle) // 2 == r.alice_stats["ec_rounds"] == r.bob_stats["ec_rounds"] > 4


def test_psk_mode_agrees_and_adds_tags():
    auth = PSKAuthenticator()
    auth.enroll("alice")
    auth.enroll("bob")
    plain, tagged = run_bb84(1000, seed=5), run_bb84(1000, seed=5, auth=auth)
    assert tagged.keys_match and not tagged.aborted
    assert np.array_equal(plain.alice_key, tagged.alice_key)   # auth does not change the key
    nonces, messages = tagged.transcript[:2], tagged.transcript[2:]
    assert [(e.phase, len(e.raw)) for e in nonces] == [("handshake", 16)] * 2   # one each way
    overhead = [t.size - p.size for p, t in zip(plain.transcript, messages, strict=True)]
    assert overhead == [8 + 32] * len(plain.transcript)   # counter + HMAC-SHA256 tag per message


def test_key_blocks_agree():
    r = run_bb84(2000, seed=9)
    a, b = r.alice_block, r.bob_block
    assert a.key == b.key and a.link_id == b.link_id == "alice--bob"
    assert a.raw_bits == b.raw_bits == 2000 and a.sifted_bits == b.sifted_bits == r.sifted_bits
    assert a.leaked_bits == b.leaked_bits > 0 and not a.aborted


def test_rejects_nonpositive_pulses():
    with pytest.raises(ValueError):
        run_bb84(0)


def test_no_eve_gives_zero_qber_and_a_key():
    r = run_bb84(4000, seed=3)
    assert r.qber == 0 and not r.aborted
    assert r.keys_match
    corrected = r.sifted_bits - r.sample_size
    assert r.alice_stats["corrected_bits"] == corrected
    assert len(r.alice_key) == secret_key_length(corrected, 0.0, r.leaked_bits) < corrected


def test_sample_is_removed_from_key():
    r = run_bb84(1000, seed=4, sample_fraction=0.5, error_correction="none",
                 privacy_amplification="none")
    assert abs(r.sample_size - r.sifted_bits / 2) <= 1
    assert len(r.alice_key) == len(r.bob_key) == r.sifted_bits - r.sample_size


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_intercept_resend_eve_is_detected(seed):
    r = run_bb84(4000, seed=seed, eve=True)
    # Expected QBER 25%; sample ~500 bits gives sigma ~2%.
    assert 0.17 < r.qber < 0.33
    assert r.aborted and r.abort_reason == "qber"
    assert not r.keys_match


def test_eve_and_channel_are_exclusive():
    from qkdsim.quantum import PerfectChannel
    with pytest.raises(ValueError):
        run_bb84(100, eve=True, channel=PerfectChannel())
    with pytest.raises(ValueError):
        run_bb84(100, error_rate=0.01, channel=PerfectChannel())


@pytest.mark.parametrize("seed", [0, 1, 2, 3])
def test_noisy_fibre_is_corrected(seed):
    r = run_bb84(8000, seed=seed, error_rate=0.04)
    assert 0.02 < r.qber < 0.07 and not r.aborted
    assert r.keys_match
    assert r.bob_stats["ec_errors_corrected"] > 0
    st = r.alice_stats
    assert len(r.alice_key) == st["secret_bits"] == secret_key_length(
        st["corrected_bits"], r.qber, r.leaked_bits)


def test_without_error_correction_noisy_keys_differ():
    r = run_bb84(4000, seed=1, error_rate=0.04, error_correction="none",
                 privacy_amplification="none")
    assert not r.aborted and len(r.alice_key) == len(r.bob_key) > 0
    assert not r.keys_match   # nothing corrects or even notices the errors


def test_loss_reduces_detections_but_keys_still_match():
    r = run_bb84(10_000, seed=2, loss=0.6, error_rate=0.02)
    assert abs(r.detected_bits - 4000) < 200   # Binomial(10000, 0.4): sigma ~ 49
    assert abs(r.sifted_bits - r.detected_bits / 2) < 150
    assert r.keys_match


def test_noisy_seeded_runs_are_reproducible():
    a, b = (run_bb84(3000, seed=11, error_rate=0.03, loss=0.2) for _ in range(2))
    assert np.array_equal(a.alice_key, b.alice_key)
    assert [e.raw for e in a.transcript] == [e.raw for e in b.transcript]


def test_too_much_leakage_leaves_no_key():
    # 15% errors: 1 - h(0.15) = 0.39 of the key is secret, but Cascade leaks more than that.
    r = run_bb84(6000, seed=0, error_rate=0.15, qber_threshold=0.3)
    assert r.aborted and r.abort_reason == "key_too_short"
    assert len(r.alice_key) == len(r.bob_key) == 0


def test_eve_through_a_noisy_fibre_is_detected():
    r = run_bb84(4000, seed=5, eve=True, error_rate=0.02, loss=0.3)
    assert r.qber > 0.2 and r.abort_reason == "qber"
