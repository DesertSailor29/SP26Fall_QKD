"""Mode "kerberos": real MIT Kerberos through GSSAPI (python-gssapi), as an Authenticator.

Who is who:

    Alice  alice<i>@REALM       initiator; gets her TGT from her client keytab (AS exchange)
    Bob    qkd/bob<i>@REALM     acceptor (service); has his service key in a keytab
    KDC    reached by libkrb5 through krb5.conf, not through our channel

Phases, each timed separately by the party processes:

    login()      AS exchange: TGT for Alice, from her keytab into a fresh credential cache
    establish()  TGS exchange (service ticket for Bob, cached for later sessions) and the AP
                 exchange with Bob over the unauthenticated channel `via` (mutual authentication)
    protect()    per message: a MIC (integrity tag only, like the PSK mode) or wrap (encrypt too)

GSSAPI's own sequence numbers reject replayed, reordered and reflected messages. Bob checks that
the authenticated initiator is the peer he expects. Enrolment (creating principals and keytabs) is
done by the KDC administrator, here the benchmark's provisioning (qkdsim.bench.provision).
"""

from __future__ import annotations

import os
import struct
import time
from pathlib import Path
from typing import Any

import gssapi
import gssapi.exceptions

from qkdsim.interfaces import AuthError, Channel, ChannelError

_LEN = struct.Struct("!I")
_RF = gssapi.RequirementFlag
_GSS_ERRORS = (gssapi.exceptions.GSSError,)


def _name(principal: str) -> gssapi.Name:
    return gssapi.Name(principal, name_type=gssapi.NameType.kerberos_principal)


class KerberosSession:
    """An established GSSAPI security context between one local node and one peer."""

    def __init__(self, ctx: gssapi.SecurityContext, protect: str) -> None:
        self._ctx: gssapi.SecurityContext | None = ctx
        self._wrap = protect == "wrap"

    def _context(self) -> gssapi.SecurityContext:
        if self._ctx is None:
            raise AuthError("session is closed")
        return self._ctx

    def protect(self, msg: bytes) -> bytes:
        ctx = self._context()
        try:
            if self._wrap:
                res = ctx.wrap(msg, True)
                if not res.encrypted:
                    raise AuthError("GSSAPI did not encrypt the message")
                return res.message
            return _LEN.pack(len(msg)) + msg + ctx.get_signature(msg)
        except _GSS_ERRORS as e:
            raise AuthError(f"protect failed: {e}") from e

    def unprotect(self, wire: bytes) -> bytes:
        ctx = self._context()
        try:
            if self._wrap:
                res = ctx.unwrap(wire)
                if not res.encrypted:
                    raise AuthError("received a message that was not encrypted")
                return res.message
            if len(wire) < _LEN.size:
                raise AuthError("message too short")
            (n,) = _LEN.unpack_from(wire)
            msg, mic = wire[_LEN.size:_LEN.size + n], wire[_LEN.size + n:]
            if len(msg) != n or not mic:
                raise AuthError("message truncated")
            ctx.verify_signature(msg, mic)   # raises on a bad tag, a replay, a gap or reordering
            return msg
        except _GSS_ERRORS as e:
            raise AuthError(f"rejected: {type(e).__name__}: {e}") from e

    def close(self) -> None:
        self._ctx = None


class KerberosAuthenticator:
    """One per node. Alice's is an initiator, Bob's an acceptor."""

    name = "kerberos"

    def __init__(self, keytab: str, *, initiator: bool, realm: str = "PROJECT.TEST",
                 protect: str = "mic", ccache: str | None = None,
                 service_prefix: str = "qkd", client_prefix: str = "") -> None:
        if protect not in ("mic", "wrap"):
            raise ValueError("protect must be 'mic' or 'wrap'")
        self.keytab = keytab
        self.initiator = initiator
        self.realm = realm
        self.protect = protect
        self.ccache = ccache
        self.service_prefix = service_prefix
        self.client_prefix = client_prefix   # "qkd": one principal per node for both roles
        self._creds: gssapi.Credentials | None = None
        self.last_handshake: dict[str, Any] = {}

    # principal names
    def client_principal(self, node: str) -> str:
        return (f"{self.client_prefix}/" if self.client_prefix else "") + f"{node}@{self.realm}"

    def service_principal(self, node: str) -> str:
        return f"{self.service_prefix}/{node}@{self.realm}"

    def enroll(self, node_id: str) -> None:
        """Nothing to do here: principals and keytabs are created at the KDC by provisioning."""

    def login(self, local: str) -> None:
        """AS exchange (initiator only): get a TGT from the keytab into a fresh cache."""
        if not self.initiator:
            raise ValueError("only the initiator logs in")
        if not self.ccache:
            raise ValueError("an initiator needs a credential cache file")
        Path(self.ccache).unlink(missing_ok=True)
        try:
            creds = gssapi.Credentials(
                name=_name(self.client_principal(local)), usage="initiate",
                store={"client_keytab": self.keytab, "ccache": f"FILE:{self.ccache}"})
            _ = creds.lifetime   # makes sure the TGT is really there now, not fetched lazily later
        except _GSS_ERRORS as e:
            raise AuthError(f"AS exchange for {local} failed: {e}") from e
        self._creds = creds

    def fetch_ticket(self, local: str, peer: str) -> None:
        """TGS exchange only: put a service ticket for `peer` into the cache, contact nobody."""
        try:
            if self._creds is None:
                self.login(local)
            gssapi.SecurityContext(name=_name(self.service_principal(peer)), creds=self._creds,
                                   usage="initiate", flags=self._flags()).step()
        except _GSS_ERRORS as e:
            raise AuthError(f"no ticket for {peer}: {e}") from e

    def establish(self, local: str, peer: str, via: Channel) -> KerberosSession:
        try:
            if self.initiator:
                ctx = self._initiate(local, peer, via)
            else:
                ctx = self._accept(local, peer, via)
        except _GSS_ERRORS as e:
            raise AuthError(f"Kerberos handshake with {peer} failed: {e}") from e
        except ChannelError as e:
            raise AuthError(f"Kerberos handshake with {peer} broke off: {e}") from e
        return KerberosSession(ctx, self.protect)

    def _flags(self) -> int:
        flags = (_RF.mutual_authentication | _RF.replay_detection
                 | _RF.out_of_sequence_detection | _RF.integrity)
        return flags | _RF.confidentiality if self.protect == "wrap" else flags

    def _initiate(self, local: str, peer: str, via: Channel) -> gssapi.SecurityContext:
        if self._creds is None:
            self.login(local)
        ctx = gssapi.SecurityContext(name=_name(self.service_principal(peer)),
                                     creds=self._creds, usage="initiate", flags=self._flags())
        t = time.perf_counter_ns()
        token = ctx.step()   # TGS exchange with the KDC (unless the ticket is cached) + AP-REQ
        tgs_ns = time.perf_counter_ns() - t
        while True:
            if token:
                via.send(token)
            if ctx.complete:
                break
            token = ctx.step(via.recv())   # AP-REP: Bob proves he holds the service key
        if not ctx.actual_flags & _RF.mutual_authentication:
            raise AuthError("the service did not authenticate itself")
        self.last_handshake = {"tgs_wall_ns": tgs_ns}
        return ctx

    def _accept(self, local: str, peer: str, via: Channel) -> gssapi.SecurityContext:
        if self._creds is None:
            self._creds = gssapi.Credentials(name=_name(self.service_principal(local)),
                                             usage="accept", store={"keytab": self.keytab})
        ctx = gssapi.SecurityContext(creds=self._creds, usage="accept")
        while not ctx.complete:
            token = ctx.step(via.recv())
            if token:
                via.send(token)
        who = str(ctx.initiator_name)
        if who != self.client_principal(peer):
            raise AuthError(f"expected {self.client_principal(peer)}, but {who} authenticated")
        needed = self._flags() & ~_RF.mutual_authentication
        if ctx.actual_flags & needed != needed:
            raise AuthError("the initiator did not agree to the required protections")
        self.last_handshake = {}
        return ctx

    def storage_bytes(self, node_id: str) -> int:
        """Keytab plus credential cache (TGT and service tickets) on disk."""
        files = [self.keytab] + ([self.ccache] if self.initiator and self.ccache else [])
        return sum(os.path.getsize(f) for f in files if os.path.exists(f))
