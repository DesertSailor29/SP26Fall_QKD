from concurrent.futures import ThreadPoolExecutor

import pytest

from qkdsim.interfaces import AuthError, ChannelError
from qkdsim.mocks import AuthenticatedChannel, channel_pair
from qkdsim.psk import KEY_BYTES, NONCE_BYTES, PSKAuthenticator


@pytest.fixture
def auth():
    a = PSKAuthenticator()
    a.enroll("alice")
    a.enroll("bob")
    return a


def handshake(auth_a, auth_b, raw_a=None, raw_b=None, a="alice", b="bob"):
    """Both sides establish at the same time, as two programs would."""
    if raw_a is None:
        raw_a, raw_b = channel_pair(timeout=2)
    with ThreadPoolExecutor(1) as pool:
        bob = pool.submit(auth_b.establish, b, a, raw_b)
        return auth_a.establish(a, b, raw_a), bob.result()


def sessions(auth):
    return handshake(auth, auth)


# --- normal use --------------------------------------------------------------------------------

def test_messages_get_through_both_ways(auth):
    raw_a, raw_b = channel_pair(timeout=2)
    a, b = handshake(auth, auth, raw_a, raw_b)
    alice, bob = AuthenticatedChannel(raw_a, a), AuthenticatedChannel(raw_b, b)
    for i in range(5):
        alice.send(f"hello {i}".encode())
        assert bob.recv() == f"hello {i}".encode()
        bob.send(b"ack")
        assert alice.recv() == b"ack"


def test_empty_message(auth):
    a, b = sessions(auth)
    assert b.unprotect(a.protect(b"")) == b""


def test_separate_programs_with_same_provisioned_key():
    key = bytes(range(KEY_BYTES))
    alice_side = PSKAuthenticator(keys={("alice", "bob"): key})
    bob_side = PSKAuthenticator(keys={("bob", "alice"): key})
    a, b = handshake(alice_side, bob_side)
    assert b.unprotect(a.protect(b"sifting data")) == b"sifting data"


# --- attacks: every one must raise AuthError ---------------------------------------------------

@pytest.mark.parametrize("pos", [0, 7, 8, 12, -1])  # counter, message, tag
def test_tampered_byte_is_rejected(auth, pos):
    a, b = sessions(auth)
    wire = bytearray(a.protect(b"bases: 0110"))
    wire[pos] ^= 0x01
    with pytest.raises(AuthError):
        b.unprotect(bytes(wire))


def test_replay_is_rejected(auth):
    a, b = sessions(auth)
    wire = a.protect(b"go ahead")
    b.unprotect(wire)
    with pytest.raises(AuthError):
        b.unprotect(wire)


def test_reordering_is_rejected(auth):
    a, b = sessions(auth)
    first, second = a.protect(b"1"), a.protect(b"2")
    with pytest.raises(AuthError):
        b.unprotect(second)
    assert b.unprotect(first) == b"1"


def test_reflection_is_rejected(auth):
    a, _ = sessions(auth)
    with pytest.raises(AuthError):
        a.unprotect(a.protect(b"my own message"))


def test_wrong_key_is_rejected():
    one, two = PSKAuthenticator(), PSKAuthenticator()
    for x in (one, two):
        x.enroll("alice")
        x.enroll("bob")
    a, b = handshake(one, two)
    with pytest.raises(AuthError):
        b.unprotect(a.protect(b"hi"))


def test_message_meant_for_someone_else_is_rejected():
    auth = PSKAuthenticator()
    for n in ("alice", "bob", "carol"):
        auth.enroll(n)
    to_bob, _ = handshake(auth, auth)
    _, carol = handshake(auth, auth, b="carol")
    with pytest.raises(AuthError):
        carol.unprotect(to_bob.protect(b"for bob"))


def test_message_from_an_earlier_session_is_rejected(auth):
    """Same key, same counter, same message: only the nonces tell the sessions apart."""
    old_a, _ = sessions(auth)
    new_a, new_b = sessions(auth)
    with pytest.raises(AuthError):
        new_b.unprotect(old_a.protect(b"bases: 0110"))
    assert new_b.unprotect(new_a.protect(b"bases: 0110")) == b"bases: 0110"


def test_changed_nonce_is_noticed_with_the_first_message(auth):
    """Eve swaps Bob's nonce for one of hers: the two sides then compute different tags."""
    raw_a, eve_a = channel_pair(timeout=2)
    eve_b, raw_b = channel_pair(timeout=2)
    eve_a.send(bytes(NONCE_BYTES))
    eve_b.send(bytes(NONCE_BYTES))
    a = auth.establish("alice", "bob", raw_a)
    b = auth.establish("bob", "alice", raw_b)
    with pytest.raises(AuthError):
        b.unprotect(a.protect(b"x"))


@pytest.mark.parametrize("nonce", [b"", b"short", bytes(NONCE_BYTES + 1)])
def test_nonce_of_the_wrong_length_is_refused(auth, nonce):
    raw_a, eve = channel_pair(timeout=2)
    eve.send(nonce)
    with pytest.raises(AuthError):
        auth.establish("alice", "bob", raw_a)


def test_peer_that_never_answers_fails_the_handshake(auth):
    raw_a, _ = channel_pair()
    with pytest.raises(AuthError):
        auth.establish("alice", "bob", raw_a)


def test_truncated_message_is_rejected(auth):
    a, b = sessions(auth)
    with pytest.raises(AuthError):
        b.unprotect(a.protect(b"x")[:20])


def test_unenrolled_node_cannot_establish(auth):
    with pytest.raises(AuthError):
        auth.establish("alice", "eve", None)


def test_closed_session_refuses(auth):
    a, _ = sessions(auth)
    a.close()
    with pytest.raises(AuthError):
        a.protect(b"x")


# --- bookkeeping -------------------------------------------------------------------------------

def test_storage_grows_with_number_of_peers():
    auth = PSKAuthenticator()
    for n in ("a", "b", "c", "d"):
        auth.enroll(n)
    assert all(auth.storage_bytes(n) == 3 * KEY_BYTES for n in "abcd")


def test_bad_key_length_is_refused():
    with pytest.raises(ValueError):
        PSKAuthenticator(keys={("alice", "bob"): b"short"})


def test_in_memory_channel_errors():
    a, b = channel_pair()
    with pytest.raises(ChannelError):
        b.recv()
    a.close()
    with pytest.raises(ChannelError):
        a.send(b"x")
