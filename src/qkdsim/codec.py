"""How BB84 post-processing messages and bit arrays become bytes.

A message is canonical JSON, {"kind": ..., "payload": ...}, so the same message always gives the
same bytes. Those bytes are what an authenticator protects. Who sent a message, and to whom, is
not part of it: every Channel joins exactly two parties, and the Session proves the sender.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import numpy as np

from qkdsim.interfaces import Channel


class ProtocolError(Exception):
    """The peer sent a malformed message, or not the one the protocol expects next."""


def encode_msg(kind: str, payload: dict[str, Any]) -> bytes:
    return json.dumps({"kind": kind, "payload": payload},
                      sort_keys=True, separators=(",", ":")).encode()


def decode_any(data: bytes, kinds: tuple[str, ...]) -> tuple[str, dict[str, Any]]:
    """Parse a message that may be any of `kinds`; return (kind, payload)."""
    try:
        msg = json.loads(data)
        got, payload = msg["kind"], msg["payload"]
    except (ValueError, KeyError, TypeError) as e:
        raise ProtocolError(f"malformed message: {e}") from e
    if got not in kinds or not isinstance(payload, dict):
        raise ProtocolError(f"expected {' or '.join(map(repr, kinds))}, got {got!r}")
    return got, payload


def decode_msg(data: bytes, kind: str) -> dict[str, Any]:
    """Parse a message and check that it is of the expected kind; return its payload."""
    return decode_any(data, (kind,))[1]


def send_msg(channel: Channel, kind: str, payload: dict[str, Any]) -> None:
    channel.send(encode_msg(kind, payload))


def recv_msg(channel: Channel, kind: str) -> dict[str, Any]:
    return decode_msg(channel.recv(), kind)


def recv_any(channel: Channel, kinds: tuple[str, ...]) -> tuple[str, dict[str, Any]]:
    return decode_any(channel.recv(), kinds)


def encode_bits(bits: np.ndarray) -> dict[str, Any]:
    """Pack a 0/1 array into a JSON-safe payload field."""
    packed = np.packbits(bits.astype(np.uint8))
    return {"n": int(len(bits)), "b64": base64.b64encode(packed.tobytes()).decode()}


def decode_bits(field_: dict[str, Any]) -> np.ndarray:
    try:
        packed = np.frombuffer(base64.b64decode(field_["b64"]), dtype=np.uint8)
        n = int(field_["n"])
    except (ValueError, KeyError, TypeError) as e:
        raise ProtocolError(f"malformed bit field: {e}") from e
    bits = np.unpackbits(packed)
    if not 0 <= n <= len(bits):
        raise ProtocolError("bit field length does not match its data")
    return bits[:n].copy()
