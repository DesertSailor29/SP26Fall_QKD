"""Alice: run one BB84 session with Bob. Run `kinit alice` first.

    python3 alice.py            # n = 1000 pulses
    python3 alice.py --eve      # Eve does intercept-resend on the quantum link
    python3 alice.py -n 5000
"""

import argparse
import json
import sys

import bb84
import gssapi
import krb


def run(args):
    # 1. Classical channel: connect to Bob and authenticate with Kerberos
    print(f"Connecting to Bob's classical channel at {args.bob}")
    with krb.connect(args.bob) as sock:
        ctx = krb.authenticate_to_bob(sock)
        print(f"Kerberos: authenticated as {ctx.initiator_name} to {ctx.target_name} "
              "(mutual authentication OK, every classical message now carries a MIC)")

        # 2. Alice picks random bits and random bases, prepares qubits
        bits = bb84.random_bits(args.n)
        bases = bb84.random_bits(args.n)
        qubits = bb84.alice_prepare(bits, bases)
        bb84.show("Alice bits", bits)
        bb84.show("Alice bases", bases)

        # 3. Quantum channel (not authenticated; optionally Eve in the middle)
        if args.eve:
            print("Eve intercepts the quantum link (intercept-resend)")
            qubits = bb84.eve_intercept(qubits)
        with krb.connect(args.quantum) as qsock:
            krb.send_frame(qsock, json.dumps(qubits).encode())
        print(f"Sent {len(qubits)} qubits over the quantum link to {args.quantum}")

        # 4. Sifting: bases are announced publicly (signed), keep matching positions.
        # Bob goes first: his message proves that he has already measured. If Alice went first,
        # Eve could hold the pulses back, read the bases and measure without causing errors.
        bob_bases = krb.recv(sock, ctx)["bases"]
        krb.send(sock, ctx, {"bases": bases})
        key = bb84.sift(bases, bob_bases, bits)
        bb84.show("Bob bases", bob_bases)
        bb84.show("Alice sifted", key)

        # 5. Error estimation: reveal a random sample, Bob reports the QBER and his decision
        idx = bb84.pick_sample(len(key))
        krb.send(sock, ctx, {"sample_idx": idx, "sample_bits": [key[i] for i in idx]})
        reply = krb.recv(sock, ctx)
        print(f"QBER on {len(idx)} sample bits: {reply['qber']:.1%} "
              f"(threshold {bb84.QBER_THRESHOLD:.0%})")
        if reply["decision"] != "ACCEPT":
            print("ABORT: QBER above the threshold, the quantum link was likely eavesdropped")
            return 1
        key = bb84.drop(key, idx)
        bb84.show("Final key (Alice)", key)
        print("ACCEPT")

        # 6. Compare fingerprints (diagnostic only; a real system would not need this)
        mine = bb84.fingerprint(key)
        krb.send(sock, ctx, {"fingerprint": mine})
        reply = krb.recv(sock, ctx)
        print(f"Alice key fingerprint: {mine}")
        print(f"Bob key fingerprint:   {reply['fingerprint']}")
        print(f"Keys match: {reply['match']}")
        return 0 if reply["match"] else 1


def main():
    parser = argparse.ArgumentParser(
        description="BB84 Alice, classical channel authenticated by Kerberos")
    parser.add_argument("-n", type=int, default=1000, help="number of pulses (default 1000)")
    parser.add_argument("--eve", action="store_true", help="put Eve on the quantum link")
    parser.add_argument("--bob", default="bob:5000", help="Bob's classical channel")
    parser.add_argument("--quantum", default="bob:5001", help="Bob's quantum link")
    args = parser.parse_args()
    if args.n < 20:
        parser.error("-n must be at least 20")

    try:
        return run(args)
    except gssapi.exceptions.GSSError as err:
        print(f"Kerberos error: {err}")
        print("Hint: run `kinit alice` first (and `klist` to check the ticket).")
    except krb.Rejected as err:
        print(f"ABORT: {err}")
    except OSError as err:
        print(f"Network error: {err}. Check Bob's side: `docker compose logs bob`")
    except (ValueError, KeyError) as err:  # e.g. Bob did not receive as many pulses as she sent
        print(f"Session failed, unexpected message: {err!r}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
