"""Kerberos for the classical channel: GSSAPI handshake plus a MIC on every message.

Messages are JSON, sent as a length-prefixed frame followed by a second frame holding the MIC
(a Kerberos checksum keyed with the session key). The message is signed, not encrypted: anyone
on the wire can read it, nobody without the session key can change it. The MIC also covers a
sequence number, so an old message cannot be sent again.
"""

import json
import os
import socket
import struct

import gssapi

SERVICE = "bob/localhost@PROJECT.TEST"

# Seconds to wait on the network before giving up (the tests set it lower).
TIMEOUT = float(os.environ.get("QKD_TIMEOUT", "30"))

# The other side says how long a frame is before it has proved who it is, so there has to be a limit.
MAX_TOKEN = 64 * 1024  # a Kerberos token is about 1 KB
MAX_FRAME = 16 * 1024 * 1024  # about 2 million pulses, at 8 bytes of JSON each


class Rejected(Exception):
    """A classical message whose MIC did not verify, or that was replayed or out of order."""


# ---------------------------------------------------------------- raw frames

def send_frame(sock, data):
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_frame(sock, limit=MAX_FRAME):
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    if length > limit:
        raise ConnectionError(f"the other side announced {length} bytes, the limit is {limit}")
    return _recv_exact(sock, length)


def _recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("the other side closed the connection")
        data += chunk
    return bytes(data)


def connect(address):
    host, port = address.rsplit(":", 1)
    return socket.create_connection((host, int(port)), timeout=TIMEOUT)


# ---------------------------------------------------------------- handshake

def _service_name():
    return gssapi.Name(SERVICE, name_type=gssapi.NameType.kerberos_principal)


def authenticate_to_bob(sock):
    """Alice: use her ticket (from kinit) to get a service ticket for Bob and prove who she is.
    Mutual authentication: Bob must prove he holds the service key too.
    Replay and sequence detection make verify_signature refuse a MIC that was already seen, that
    arrives out of order or after a missing one. Without them, MIT krb5 accepts all three (see
    tests/mic_check.py); Bob's side gets the same flags from Alice's request."""
    ctx = gssapi.SecurityContext(
        name=_service_name(),
        usage="initiate",
        flags=[gssapi.RequirementFlag.mutual_authentication,
               gssapi.RequirementFlag.integrity,
               gssapi.RequirementFlag.replay_detection,
               gssapi.RequirementFlag.out_of_sequence_detection],
    )
    token = ctx.step()
    while True:
        if token:
            send_frame(sock, token)
        if ctx.complete:
            return ctx
        token = ctx.step(recv_frame(sock, MAX_TOKEN))


def bob_credentials():
    """Bob: his long-term service key, read from the keytab (KRB5_KTNAME)."""
    return gssapi.Credentials(name=_service_name(), usage="accept")


def accept_alice(sock, creds):
    """Bob: check Alice's service ticket and answer with his half of mutual authentication."""
    ctx = gssapi.SecurityContext(creds=creds, usage="accept")
    while not ctx.complete:
        token = ctx.step(recv_frame(sock, MAX_TOKEN))
        if token:
            send_frame(sock, token)
    return ctx


# ---------------------------------------------------------------- signed messages

def send(sock, ctx, msg):
    data = json.dumps(msg).encode()
    send_frame(sock, data)
    send_frame(sock, ctx.get_signature(data))


def recv(sock, ctx):
    data = recv_frame(sock)
    mic = recv_frame(sock)
    try:
        ctx.verify_signature(data, mic)
    except gssapi.exceptions.GSSError as err:
        raise Rejected(f"message rejected, MIC check failed: {err}") from None
    return json.loads(data)
