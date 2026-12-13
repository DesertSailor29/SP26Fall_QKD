"""What does a GSSAPI MIC catch on its own? Runs both ends of the context in one process.

Needs Alice's credential cache (KRB5CCNAME) and Bob's keytab (KRB5_KTNAME), so the test runner
runs it in Bob's container with a copy of Alice's cache. No network and no BB84 involved: this
isolates the MIC check from the protocol logic around it.

For each set of context flags it signs messages as Alice and verifies them as Bob, then prints
one JSON line: {flags: {check: "accepted" | "rejected: <reason>"}}.
"""

import json
import sys

sys.path.insert(0, "/app")

import gssapi  # noqa: E402
import krb  # noqa: E402

F = gssapi.RequirementFlag
FLAGSETS = {
    # what app/krb.py asked for before the tests (only mutual authentication and integrity)
    "mutual+integrity only": [F.mutual_authentication, F.integrity],
    # what app/krb.py asks for now: replay and sequence detection as well
    "with replay+sequence": [F.mutual_authentication, F.integrity,
                             F.replay_detection, F.out_of_sequence_detection],
}


def make_pair(flags):
    svc = krb._service_name()
    alice = gssapi.SecurityContext(name=svc, usage="initiate", flags=flags)
    bob = gssapi.SecurityContext(creds=gssapi.Credentials(name=svc, usage="accept"),
                                 usage="accept")
    ap_rep = bob.step(alice.step())
    alice.step(ap_rep)
    assert alice.complete and bob.complete
    return alice, bob


def verify(ctx, data, mic):
    try:
        ctx.verify_signature(data, mic)
        return "accepted"
    except gssapi.exceptions.GSSError as err:
        return "rejected: " + " ".join(str(err).split())[:160]


def flip(b):
    i = len(b) // 2
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


def run(flags):
    """Every check gets a fresh context, so one check cannot leave a sequence gap for the next."""
    out = {"flags granted": sorted(f.name for f in make_pair(flags)[0].actual_flags)}

    alice, bob = make_pair(flags)
    m = b'{"bases": [0, 1, 1, 0]}'
    out["valid message"] = verify(bob, m, alice.get_signature(m))

    alice, bob = make_pair(flags)
    m = b'{"n": 1}'
    out["tampered data"] = verify(bob, flip(m), alice.get_signature(m))

    alice, bob = make_pair(flags)
    m = b'{"n": 2}'
    out["tampered MIC"] = verify(bob, m, flip(alice.get_signature(m)))

    # replay: the same signed message delivered twice
    alice, bob = make_pair(flags)
    m = b'{"n": 3}'
    mic = alice.get_signature(m)
    verify(bob, m, mic)
    out["replayed message"] = verify(bob, m, mic)

    # gap: a message is dropped and the next one arrives
    alice, bob = make_pair(flags)
    m1, m2 = b'{"n": 4}', b'{"n": 5}'
    alice.get_signature(m1)
    out["after a dropped message"] = verify(bob, m2, alice.get_signature(m2))

    # reorder: Alice sends m1 then m2, Bob receives m2 then m1. Receiving m2 first looks like
    # a gap (checked above); this checks the old message that comes in last.
    alice, bob = make_pair(flags)
    m1, m2 = b'{"n": 6}', b'{"n": 7}'
    s1, s2 = alice.get_signature(m1), alice.get_signature(m2)
    verify(bob, m2, s2)
    out["reordered (older message arrives last)"] = verify(bob, m1, s1)

    # reflection: a message Alice signed comes back to Alice as if from Bob
    alice, bob = make_pair(flags)
    m = b'{"n": 8}'
    out["reflected to its sender"] = verify(alice, m, alice.get_signature(m))

    # a MIC from another session (another session key)
    alice, bob = make_pair(flags)
    other_alice, _ = make_pair(flags)
    m = b'{"n": 9}'
    out["MIC from another session"] = verify(bob, m, other_alice.get_signature(m))
    return out


def main():
    print(json.dumps({name: run(flags) for name, flags in FLAGSETS.items()}))


if __name__ == "__main__":
    main()
