"""How large does a node's Kerberos ticket cache get? Runs inside a party container.

Logs one node in, then fetches a service ticket for one peer after the other, with the same code a
QKD session uses, and prints the size of the cache file along the way as JSON lines. No peer has to
be running: the ticket comes from the KDC. Used by qkdsim.bench.scaling.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from qkdsim.kerberos import KerberosAuthenticator


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qkdsim.ticketprobe", description=__doc__)
    p.add_argument("--id", required=True, help="the node that logs in")
    p.add_argument("--keytab", required=True)
    p.add_argument("--ccache", default="/tmp/krb5cc_probe")
    p.add_argument("--at", default="", help="report the cache size after these numbers of peers")
    args = p.parse_args(argv)
    peers = sys.stdin.read().split()
    at = {int(k) for k in args.at.split(",") if k} | {len(peers)}

    auth = KerberosAuthenticator(args.keytab, initiator=True, ccache=args.ccache,
                                 client_prefix="qkd")
    auth.login(args.id)
    print(json.dumps({"peers": 0, "cache_bytes": os.path.getsize(args.ccache)}))
    # A ticket issued in the same second as the login leaves out its start time (19 bytes less).
    # A node normally meets its peers later than that, so measure those tickets.
    time.sleep(1.1)
    for k, peer in enumerate(peers, start=1):
        auth.fetch_ticket(args.id, peer)
        if k in at:
            print(json.dumps({"peers": k, "cache_bytes": os.path.getsize(args.ccache)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
