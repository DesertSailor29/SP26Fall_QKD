"""qkdsim: a software simulation of BB84 quantum key distribution with a swappable
authenticator on the classical channel (none, pre-shared key, Kerberos) and a benchmark harness.

The quantum part covers prepare, a fibre with noise and loss, measure, sift, the QBER estimate,
error correction (Cascade) and privacy amplification (Toeplitz), with an optional
intercept-resend Eve.
"""

__all__ = ["BB84Result", "run_bb84"]


def __getattr__(name: str):
    # Imported lazily, so that `python -m qkdsim.alice` (or .bob) does not load that module once
    # through the package and then again as __main__, and so that the host-side benchmark tools
    # (qkdsim.bench) run without numpy.
    if name in __all__:
        from qkdsim import protocol
        return getattr(protocol, name)
    raise AttributeError(f"module 'qkdsim' has no attribute {name!r}")
