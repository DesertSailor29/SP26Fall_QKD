"""Bob: listen for Alice and run one BB84 session per connection.

Port 5000 is the classical channel (Kerberos + MIC), port 5001 the "quantum" link.
His service key is read from the keytab named by KRB5_KTNAME; until it exists he
refuses connections with a clear message and keeps listening.
"""

import json
import os
import socket

import bb84
import gssapi
import krb

CLASSICAL_PORT = 5000
QUANTUM_PORT = 5001


def listen(port):
    server = socket.create_server(("", port))
    server.listen()
    return server


def keytab_path():
    return os.environ.get("KRB5_KTNAME", "/etc/krb5.keytab").removeprefix("FILE:")


def hang_up_waiting(qserver):
    """Close quantum connections left over from an earlier session that failed. Alice only opens
    hers after the handshake, so nothing that is waiting before it belongs to this session."""
    qserver.settimeout(0)
    try:
        while True:
            qserver.accept()[0].close()
    except BlockingIOError:
        pass


def session(sock, qserver):
    # 1. Classical channel: check Alice's Kerberos ticket
    if not os.path.exists(keytab_path()):
        print(f"No keytab at {keytab_path()} yet: cannot authenticate. "
              "Create bob's principal and keytab with kadmin.local first.")
        return
    hang_up_waiting(qserver)
    ctx = krb.accept_alice(sock, krb.bob_credentials())
    print(f"Kerberos: authenticated {ctx.initiator_name} as {ctx.target_name} "
          "(mutual authentication OK, every classical message now carries a MIC)")

    # 2. Quantum channel: receive the qubits
    qserver.settimeout(krb.TIMEOUT)
    qsock, _ = qserver.accept()
    with qsock:
        qsock.settimeout(krb.TIMEOUT)
        qubits = bb84.check_qubits(json.loads(krb.recv_frame(qsock)))
    print(f"Received {len(qubits)} qubits over the quantum link")

    # 3. Bob picks random bases and measures
    bases = bb84.random_bits(len(qubits))
    bits = bb84.bob_measure(qubits, bases)
    bb84.show("Bob bases", bases)
    bb84.show("Bob bits", bits)

    # 4. Sifting: exchange bases (signed), keep matching positions. Bob goes first, so that
    # Alice only announces hers once the pulses are measured (see alice.py)
    krb.send(sock, ctx, {"bases": bases})
    alice_bases = krb.recv(sock, ctx)["bases"]
    key = bb84.sift(alice_bases, bases, bits)
    bb84.show("Alice bases", alice_bases)
    bb84.show("Bob sifted", key)

    # 5. Error estimation on the sample Alice revealed
    sample = krb.recv(sock, ctx)
    qber = bb84.qber(sample["sample_idx"], sample["sample_bits"], key)
    decision = "ACCEPT" if qber <= bb84.QBER_THRESHOLD else "ABORT"
    krb.send(sock, ctx, {"qber": qber, "decision": decision})
    print(f"QBER on {len(sample['sample_idx'])} sample bits: {qber:.1%} "
          f"(threshold {bb84.QBER_THRESHOLD:.0%})")
    if decision != "ACCEPT":
        print("ABORT: QBER above the threshold, the quantum link was likely eavesdropped")
        return
    key = bb84.drop(key, sample["sample_idx"])
    bb84.show("Final key (Bob)", key)
    print("ACCEPT")

    # 6. Compare fingerprints (diagnostic only)
    mine = bb84.fingerprint(key)
    theirs = krb.recv(sock, ctx)["fingerprint"]
    krb.send(sock, ctx, {"fingerprint": mine, "match": mine == theirs})
    print(f"Alice key fingerprint: {theirs}")
    print(f"Bob key fingerprint:   {mine}")
    print(f"Keys match: {mine == theirs}")


def main():
    print(f"Bob ({krb.SERVICE}), keytab {keytab_path()}"
          f"{'' if os.path.exists(keytab_path()) else ' (not there yet)'}")
    with listen(CLASSICAL_PORT) as server, listen(QUANTUM_PORT) as qserver:
        print(f"Listening: classical channel on port {CLASSICAL_PORT}, "
              f"quantum link on port {QUANTUM_PORT}")
        while True:
            sock, (host, _) = server.accept()
            print(f"\n=== Alice connected from {host} ===")
            with sock:
                sock.settimeout(krb.TIMEOUT)
                try:
                    session(sock, qserver)
                except gssapi.exceptions.GSSError as err:
                    print(f"Kerberos error: {err}")
                except krb.Rejected as err:
                    print(f"ABORT: {err}")
                except OSError as err:
                    print(f"Session failed: {err}")
                except Exception as err:  # whatever was sent, Bob must stay up for the next one
                    print(f"Session failed, unexpected message: {err!r}")
            print("=== session over, listening again ===")


if __name__ == "__main__":
    main()
