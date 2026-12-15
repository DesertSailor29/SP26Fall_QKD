"""Thin wrappers around the docker CLI (no Python Docker SDK needed)."""

from __future__ import annotations

import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PARTY_IMAGE = "qkdsim-party:latest"
KDC_IMAGE = "qkdsim-kdc:latest"


class DockerError(RuntimeError):
    pass


def run(cmd: list[str], *, input: bytes | None = None, timeout: float | None = None,
        check: bool = True) -> subprocess.CompletedProcess[bytes]:
    try:
        proc = subprocess.run(cmd, input=input, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise DockerError(f"{cmd[0]} not found: is Docker installed and on the PATH?") from None
    if check and proc.returncode != 0:
        raise DockerError(f"{' '.join(cmd[:4])} ... failed ({proc.returncode}):\n"
                          f"{proc.stderr.decode(errors='replace')[-2000:]}")
    return proc


def build_images(kdc: bool) -> None:
    """Build the party image (and the KDC image). Docker's cache makes repeats cheap."""
    run(["docker", "build", "--quiet", "-t", PARTY_IMAGE, "-f", str(REPO / "Dockerfile"),
         str(REPO)], timeout=1800)
    if kdc:
        run(["docker", "build", "--quiet", "-t", KDC_IMAGE, str(REPO / "krb5" / "kdc")],
            timeout=1800)


class Compose:
    """One compose project, from one generated compose file."""

    def __init__(self, file: Path, project: str) -> None:
        self.file = file
        self.project = project

    def __call__(self, *args: str, input: bytes | None = None, timeout: float | None = 300,
                 check: bool = True) -> subprocess.CompletedProcess[bytes]:
        return run(["docker", "compose", "-p", self.project, "-f", str(self.file), *args],
                   input=input, timeout=timeout, check=check)

    def up(self, *services: str) -> None:
        self("up", "-d", "--no-build", "--quiet-pull", *services, timeout=600)

    def exec(self, service: str, *cmd: str, input: bytes | None = None,
             check: bool = True) -> bytes:
        return self("exec", "-T", service, *cmd, input=input, check=check).stdout

    def container_ids(self, *services: str) -> list[str]:
        out = self("ps", "-a", "-q", *services).stdout.decode().split()
        return out

    def logs(self, *services: str) -> str:
        return self("logs", "--no-color", "--timestamps", *services, check=False).stdout.decode(
            errors="replace")

    def down(self) -> None:
        self("down", "-v", "--remove-orphans", "--timeout", "5", timeout=300, check=False)
