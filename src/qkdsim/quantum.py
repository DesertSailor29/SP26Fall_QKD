"""The simulated quantum channel, and the links that carry pulses between parties.

BB84 outcomes follow simple rules, so no quantum-state simulation is needed:
measuring in the basis the qubit was prepared in returns the prepared bit, and measuring in the
other basis returns a uniformly random bit.

Basis encoding: 0 = rectilinear (Z, +), 1 = diagonal (X, x).

The fibre (`NoisyChannel`) can lose pulses and flip bits. A lost pulse never reaches Bob's
detector: Bob announces which pulses he detected, and only those take part in sifting.
"""

import json
import queue
import socket
from dataclasses import dataclass
from typing import Protocol

import numpy as np

from qkdsim import channel
from qkdsim.codec import decode_bits, encode_bits
from qkdsim.rng import RandomSource

RECTILINEAR = 0
DIAGONAL = 1


@dataclass(frozen=True)
class Pulses:
    """A batch of qubits in flight: pulse i encodes bits[i] in bases[i].

    `lost[i]` is True if pulse i was lost on the way (None: nothing lost). Only the quantum
    channel and a measuring party may look inside. Eve interacts with pulses only by measuring
    them, which disturbs them like a real measurement.
    """

    bits: np.ndarray
    bases: np.ndarray
    lost: np.ndarray | None = None

    def __post_init__(self) -> None:
        if self.bits.shape != self.bases.shape or self.bits.ndim != 1:
            raise ValueError("bits and bases must be 1-D arrays of equal length")
        if self.lost is not None and self.lost.shape != self.bits.shape:
            raise ValueError("the loss mask must have one entry per pulse")

    def detected(self) -> np.ndarray:
        """Boolean mask of the pulses that reach the detector."""
        if self.lost is None:
            return np.ones(len(self.bits), dtype=bool)
        return ~self.lost.astype(bool)

    def __len__(self) -> int:
        return len(self.bits)


def measure(pulses: Pulses, bases: np.ndarray, rng: RandomSource) -> np.ndarray:
    """Measure each pulse in the given basis and return the outcomes."""
    if bases.shape != pulses.bases.shape:
        raise ValueError("one measurement basis is needed per pulse")
    coin = rng.bits(len(pulses))
    return np.where(bases == pulses.bases, pulses.bits, coin).astype(np.uint8)


class QuantumChannel(Protocol):
    def transmit(self, pulses: Pulses) -> Pulses:
        """Carry pulses from sender to receiver, applying any noise or eavesdropping."""
        ...


class PerfectChannel:
    """No loss, no noise, no eavesdropper. Copies arrays so sender and receiver share nothing."""

    def transmit(self, pulses: Pulses) -> Pulses:
        return Pulses(bits=pulses.bits.copy(), bases=pulses.bases.copy(),
                      lost=None if pulses.lost is None else pulses.lost.copy())


class NoisyChannel:
    """A fibre with loss and bit errors.

    Each pulse is lost with probability `loss` (fibre attenuation and detector inefficiency
    together; a fibre of L km at 0.2 dB/km transmits 10^(-0.02 L)). Each pulse that arrives has
    its bit flipped with probability `error_rate`, so the QBER on the sifted key is about
    `error_rate` (misalignment, dark counts; deployed links see 1-3%). Loss and errors are
    independent of the basis, so they leak nothing to anyone.
    """

    def __init__(self, rng: RandomSource, error_rate: float = 0.0, loss: float = 0.0) -> None:
        if not 0 <= error_rate <= 0.5:
            raise ValueError("error rate must be in [0, 0.5]")
        if not 0 <= loss < 1:
            raise ValueError("loss must be in [0, 1)")
        self.rng, self.error_rate, self.loss = rng, error_rate, loss

    def transmit(self, pulses: Pulses) -> Pulses:
        n = len(pulses)
        lost = pulses.lost.astype(bool) if pulses.lost is not None else np.zeros(n, dtype=bool)
        if self.loss:
            lost = lost | (self.rng.random(n) < self.loss)
        bits = pulses.bits.copy()
        if self.error_rate:
            bits ^= (self.rng.random(n) < self.error_rate).astype(np.uint8)
        return Pulses(bits=bits, bases=pulses.bases.copy(), lost=lost if lost.any() else None)


class ChainedChannel:
    """Several stretches of fibre one after the other (e.g. Eve near Alice, then a noisy fibre)."""

    def __init__(self, *links: QuantumChannel) -> None:
        self.links = links

    def transmit(self, pulses: Pulses) -> Pulses:
        for link in self.links:
            pulses = link.transmit(pulses)
        return pulses


class InterceptResendEve:
    """Intercept-resend attack: Eve measures every pulse in a random basis and sends Bob a fresh
    pulse encoding what she saw, in the basis she used.

    She picks the wrong basis half the time, and then Bob's matched-basis result is a coin flip, so
    she causes a QBER of about 25% on the sifted key. Her bases and results are kept for analysis.
    """

    def __init__(self, rng: RandomSource) -> None:
        self.rng = rng
        self.bases: np.ndarray | None = None
        self.results: np.ndarray | None = None

    def transmit(self, pulses: Pulses) -> Pulses:
        self.bases = self.rng.bits(len(pulses))
        self.results = measure(pulses, self.bases, self.rng)
        # A pulse lost before Eve stays lost (she has nothing to resend).
        return Pulses(bits=self.results.copy(), bases=self.bases.copy(),
                      lost=None if pulses.lost is None else pulses.lost.copy())


# --------------------------------------------------------------------------------------------
# Getting pulses from the sender to the receiver (interfaces.PulseSender / PulseReceiver)
# --------------------------------------------------------------------------------------------

class InProcessPulseLink:
    """Joins a PulseSender to a PulseReceiver in one process, through a QuantumLink (the model
    of the fibre: perfect, or with Eve). receive() waits up to `timeout` seconds."""

    def __init__(self, link: QuantumChannel | None = None, timeout: float = 30.0) -> None:
        self.link = link if link is not None else PerfectChannel()
        self._queue: queue.Queue[Pulses] = queue.Queue()
        self._timeout = timeout

    def send(self, pulses: Pulses) -> None:
        self._queue.put(self.link.transmit(pulses))

    def receive(self) -> Pulses:
        try:
            return self._queue.get(timeout=self._timeout)
        except queue.Empty:
            raise TimeoutError("no pulses arrived") from None


def encode_pulses(pulses: Pulses) -> bytes:
    body = {"bits": encode_bits(pulses.bits), "bases": encode_bits(pulses.bases)}
    if pulses.lost is not None:
        body["lost"] = encode_bits(pulses.lost)
    return json.dumps(body).encode()


def decode_pulses(data: bytes) -> Pulses:
    body = json.loads(data)
    lost = decode_bits(body["lost"]).astype(bool) if "lost" in body else None
    return Pulses(bits=decode_bits(body["bits"]), bases=decode_bits(body["bases"]), lost=lost)


def send_pulses(sock: socket.socket, pulses: Pulses) -> None:
    channel.send_frame(sock, encode_pulses(pulses))


def recv_pulses(sock: socket.socket) -> Pulses:
    return decode_pulses(channel.recv_frame(sock))


class TcpPulseSender:
    """Sends each batch of pulses over a fresh TCP connection to host:port (Bob, or Eve tapping
    the link; the sender is not told which). This models a fibre, not a quantum link: the frame
    holds the prepared bits and bases in the clear, and the receiving party may only pass them to
    measure() (see docs/SIMPLIFICATIONS.md)."""

    def __init__(self, addr: str) -> None:
        self.addr = addr
        self.bytes_sent = 0

    def send(self, pulses: Pulses) -> None:
        data = encode_pulses(pulses)
        with channel.connect(self.addr) as sock:
            channel.send_frame(sock, data)
        self.bytes_sent += len(data)


class TcpPulseReceiver:
    """Accepts one connection on a listening socket per batch of pulses."""

    def __init__(self, server: socket.socket) -> None:
        self.server = server
        self.bytes_received = 0

    def receive(self) -> Pulses:
        with channel.accept(self.server) as sock:
            data = channel.recv_frame(sock)
        self.bytes_received += len(data)
        return decode_pulses(data)


class FibreReceiver:
    """A PulseReceiver at the end of a modelled fibre: whatever arrives goes through `link`
    (e.g. a NoisyChannel) before the receiver measures it. Bob's process uses this, so loss and
    noise also apply when Eve sits between Alice and Bob."""

    def __init__(self, inner: TcpPulseReceiver, link: QuantumChannel) -> None:
        self.inner, self.link = inner, link

    @property
    def bytes_received(self) -> int:
        return self.inner.bytes_received

    def receive(self) -> Pulses:
        return self.link.transmit(self.inner.receive())
