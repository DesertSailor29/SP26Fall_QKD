"""Generate the compose file for one benchmark run: N Alice-Bob pairs, one container per party,
plus a KDC in Kerberos mode (and Eve for the single-pair demo).

The file is written as JSON, which is valid YAML, so no YAML library is needed. Bind mounts use the
long syntax, so paths with spaces work. Every party sees only its own secrets directory.

Layout of a run directory:

    compose.yaml
    control/start          T0, written by the host when every party is ready (read-only inside)
    secrets/<node>/        psk.key or <node>.keytab (read-only inside; deleted after the run)
    results/<node>/        events.jsonl and the ready marker, written by the party
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from qkdsim.bench.docker import KDC_IMAGE, PARTY_IMAGE, REPO

CLASSICAL_PORT = 5000
QUANTUM_PORT = 5001
REALM = "PROJECT.TEST"
MODES = ("none", "psk", "kerberos")


def _host_id(name: str) -> int:
    """os.getuid() / os.getgid(), so that the files the containers write belong to the host user.
    Windows has neither; Docker Desktop lets any container user write to a bind mount there."""
    return getattr(os, name, lambda: 1000)()


@dataclass
class RunSpec:
    mode: str
    pairs: int
    run_id: str
    run_dir: Path
    pulses: int = 10_000
    rounds: int = 1
    krb_protect: str = "mic"
    eve: bool = False
    error_rate: float = 0.02   # fibre model, applied where the fibre ends (Bob)
    loss: float = 0.0
    ec: str = "cascade"
    pa: str = "toeplitz"
    repeat: int = 0
    seed: int | None = None    # same seed and repeat: the same QKD sessions in every mode
    realm: str = REALM
    extra_party_args: list[str] = field(default_factory=list)
    uid: int = field(default_factory=lambda: _host_id("getuid"))
    gid: int = field(default_factory=lambda: _host_id("getgid"))

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        if self.pairs < 1:
            raise ValueError("pairs must be at least 1")
        if self.eve and self.pairs != 1:
            raise ValueError("Eve is only supported with a single pair (the demo)")
        if not 0 <= self.error_rate <= 0.5 or not 0 <= self.loss < 1:
            raise ValueError("error_rate must be in [0, 0.5] and loss in [0, 1)")
        if self.ec not in ("cascade", "none") or self.pa not in ("toeplitz", "none"):
            raise ValueError("ec must be cascade|none and pa toeplitz|none")

    @property
    def variant(self) -> str:
        return {"none": "none", "psk": "psk-hmac",
                "kerberos": f"kerberos-{self.krb_protect}"}[self.mode]

    def pair_names(self) -> list[tuple[str, str]]:
        return [(f"alice{i}", f"bob{i}") for i in range(1, self.pairs + 1)]

    def pair_seed(self, pair: int) -> int | None:
        """Differs per repeat and pair, but not per mode."""
        return None if self.seed is None else \
            (self.seed * 10_000 + self.repeat) * 10_000 + pair

    def parties(self) -> list[str]:
        names = [n for pair in self.pair_names() for n in pair]
        return names + (["eve1"] if self.eve else [])

    def dirs(self) -> None:
        """Create the run directory tree as the host user, before Docker would as root."""
        for sub in ("control", *(f"results/{n}" for n in self.parties()),
                    *(f"secrets/{n}" for n in self.parties())):
            (self.run_dir / sub).mkdir(parents=True, exist_ok=True)


def _bind(source: Path, target: str, read_only: bool = False) -> dict[str, Any]:
    return {"type": "bind", "source": str(source), "target": target, "read_only": read_only}


def _party(spec: RunSpec, node: str, command: list[str]) -> dict[str, Any]:
    volumes = [
        _bind(spec.run_dir / "results" / node, "/results"),
        _bind(spec.run_dir / "control", "/control", read_only=True),
        _bind(spec.run_dir / "secrets" / node, "/secrets", read_only=True),
    ]
    if spec.mode == "kerberos":
        volumes.append(_bind(REPO / "krb5" / "krb5.conf", "/etc/krb5.conf", read_only=True))
    return {"image": PARTY_IMAGE, "hostname": node, "user": f"{spec.uid}:{spec.gid}",
            "command": command, "volumes": volumes, "environment": {"HOME": "/tmp"},
            "networks": ["qkd"]}


def kdc_service(spec: RunSpec, master_password: str,
                publish: str | None = None) -> dict[str, Any]:
    """The KDC, with a fresh database every run (nothing is persisted on the host)."""
    cfg = REPO / "krb5" / "kdc" / "config"
    svc: dict[str, Any] = {
        "image": KDC_IMAGE, "hostname": "kdc",
        "environment": {"KRB5_REALM": spec.realm, "KDC_MASTER_PASSWORD": master_password},
        "volumes": [_bind(cfg / "krb5.conf", "/etc/krb5.conf", True),
                    _bind(cfg / "kdc.conf", "/etc/krb5kdc/kdc.conf", True),
                    _bind(cfg / "kadm5.acl", "/etc/krb5kdc/kadm5.acl", True)],
        "networks": ["qkd"],
    }
    if publish:   # e.g. "127.0.0.1:18888" for tests that talk to the KDC from the host
        svc["ports"] = [f"{publish}:88/tcp"]
    return svc


def build(spec: RunSpec, kdc_password: str = "") -> dict[str, Any]:
    common = ["--mode", spec.mode, "--run-id", spec.run_id, "--results", "/results",
              "--start-file", "/control/start", "--rounds", str(spec.rounds),
              "--krb-protect", spec.krb_protect, "--realm", spec.realm,
              "--ec", spec.ec, "--pa", spec.pa, *spec.extra_party_args]
    services: dict[str, Any] = {}
    for i, (alice, bob) in enumerate(spec.pair_names(), start=1):
        seed = [] if spec.seed is None else ["--seed", str(spec.pair_seed(i))]
        quantum = "eve1" if spec.eve else bob
        services[bob] = _party(spec, bob, [
            "bob", "--id", bob, "--peer", alice, "--error-rate", str(spec.error_rate),
            "--loss", str(spec.loss), *seed, *common])
        services[alice] = _party(spec, alice, [
            "alice", "--id", alice, "--peer", bob, "-n", str(spec.pulses),
            "--bob", f"{bob}:{CLASSICAL_PORT}", "--quantum", f"{quantum}:{QUANTUM_PORT}",
            *seed, *common])
    if spec.eve:
        eve = _party(spec, "eve1", ["eve", "--forward", f"bob1:{QUANTUM_PORT}",
                                    "--results", "/results"])
        services["eve1"] = eve
    if spec.mode == "kerberos":
        services["kdc"] = kdc_service(spec, kdc_password)
    return {"services": services, "networks": {"qkd": {"driver": "bridge"}}}


def remove_secrets(run_dir: Path, kdc_password: str) -> None:
    """Result folders get shared, so no key material stays in them once a run is over."""
    shutil.rmtree(run_dir / "secrets", ignore_errors=True)
    path = run_dir / "compose.yaml"
    if kdc_password and path.exists():
        path.write_text(path.read_text().replace(kdc_password, "REDACTED"))


def write(spec: RunSpec, kdc_password: str = "") -> Path:
    path = spec.run_dir / "compose.yaml"
    path.write_text(json.dumps(build(spec, kdc_password), indent=1))
    return path
