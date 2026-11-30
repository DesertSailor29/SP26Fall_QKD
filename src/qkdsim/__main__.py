"""Command line: python -m qkdsim -n 1000 [--auth none|psk] [--eve] [--error-rate 0.02] ...

Runs Alice and Bob in one process. For one container per party, see run.sh and qkdsim.bench.
Kerberos needs a KDC, so it only runs in the container setup.
"""

import argparse
from collections import Counter

from qkdsim.interfaces import QKDConfig
from qkdsim.party import ABORT_TEXT, DEFAULT_ERROR_RATE
from qkdsim.protocol import run_bb84


def main() -> None:
    p = argparse.ArgumentParser(prog="qkdsim", description="Run one BB84 session in one process.")
    p.add_argument("-n", "--pulses", type=int, default=10_000, help="qubits Alice sends")
    p.add_argument("--auth", choices=("none", "psk"), default="none",
                   help="how the classical channel is authenticated")
    p.add_argument("--eve", action="store_true", help="put an intercept-resend Eve on the link")
    p.add_argument("--error-rate", type=float, default=DEFAULT_ERROR_RATE,
                   help="fibre: chance that a pulse's bit is flipped (~ the QBER)")
    p.add_argument("--loss", type=float, default=0.0,
                   help="fibre: chance that a pulse is lost before Bob's detector")
    p.add_argument("--ec", choices=("cascade", "none"), default="cascade",
                   help="error correction")
    p.add_argument("--pa", choices=("toeplitz", "none"), default="toeplitz",
                   help="privacy amplification")
    p.add_argument("--seed", type=int, default=None, help="seed for a reproducible run")
    p.add_argument("--show", type=int, default=32, help="how many key bits to print")
    p.add_argument("--transcript", action="store_true",
                   help="list every classical message, not just the totals")
    args = p.parse_args()
    if args.pulses <= 0:
        p.error("--pulses must be positive")
    if not 0 <= args.error_rate <= 0.5:
        p.error("--error-rate must be in [0, 0.5]")
    if not 0 <= args.loss < 1:
        p.error("--loss must be in [0, 1)")

    auth = None
    if args.auth == "psk":
        from qkdsim.psk import PSKAuthenticator
        auth = PSKAuthenticator()
        auth.enroll("alice")
        auth.enroll("bob")
    r = run_bb84(args.pulses, seed=args.seed, eve=args.eve, error_rate=args.error_rate,
                 loss=args.loss, auth=auth, error_correction=args.ec,
                 privacy_amplification=args.pa)
    st, bst = r.alice_stats, r.bob_stats
    print(f"authentication  : {args.auth}")
    print(f"eavesdropper    : {'intercept-resend' if args.eve else 'none'}")
    print(f"fibre           : error rate {args.error_rate:.1%}, loss {args.loss:.1%}")
    print(f"pulses sent     : {r.n_pulses}")
    print(f"detected        : {r.detected_bits} ({r.detected_bits / r.n_pulses:.1%})")
    print(f"sifted bits     : {r.sifted_bits} ({r.sifted_bits / r.n_pulses:.1%} of sent)")
    print(f"QBER            : {r.qber:.1%} on {r.sample_size} sample bits "
          f"(abort above {QKDConfig.qber_threshold:.0%})")
    if "corrected_bits" in st and args.ec != "none":
        print(f"error correction: {args.ec}, {st['ec_rounds']} round trips, "
              f"{bst['ec_errors_corrected']} errors fixed, {r.leaked_bits} bits leaked")
    if "secret_bits" in st and args.pa != "none":
        print(f"privacy ampl.   : {st['corrected_bits']} -> {st['secret_bits']} bits")
    if r.aborted:
        print(f"result          : ABORT ({ABORT_TEXT.get(r.abort_reason, r.abort_reason)}), "
              "key discarded")
    else:
        print(f"final key bits  : {len(r.alice_key)} ({len(r.alice_key) / r.n_pulses:.1%} "
              "of pulses sent)")
        print(f"keys match      : {r.keys_match}")
        print(f"alice key       : {''.join(map(str, r.alice_key[: args.show]))}...")
        print(f"bob key         : {''.join(map(str, r.bob_key[: args.show]))}...")
    sizes = sum(e.size for e in r.transcript)
    print(f"classical channel (what Eve sees): {len(r.transcript)} messages, {sizes} bytes")
    if args.transcript:
        for e in r.transcript:
            print(f"  #{e.seq} {e.direction:4s} {e.phase:9s} {e.size} bytes")
    else:
        dirs = Counter(e.direction for e in r.transcript)
        print(f"  from Alice's end: {dirs['send']} sent, {dirs['recv']} received "
              "(--transcript lists them)")


if __name__ == "__main__":
    main()
