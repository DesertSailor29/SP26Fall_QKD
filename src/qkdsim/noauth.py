"""Mode "none": no authentication at all. The baseline every other mode is measured against.

Messages go on the wire unchanged, so an active attacker on the classical channel can change
anything. Never use this outside measurements and demos."""

from __future__ import annotations

from qkdsim.interfaces import Channel


class NullSession:
    def protect(self, msg: bytes) -> bytes:
        return msg

    def unprotect(self, wire: bytes) -> bytes:
        return wire

    def close(self) -> None:
        pass


class NullAuthenticator:
    name = "none"

    def enroll(self, node_id: str) -> None:
        pass

    def establish(self, local: str, peer: str, via: Channel) -> NullSession:
        return NullSession()

    def storage_bytes(self, node_id: str) -> int:
        return 0
