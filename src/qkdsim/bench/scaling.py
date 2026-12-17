"""How stored key material grows with the number of participants n, in a full mesh (everyone may
talk to everyone). No QKD sessions run; the real key files are created and measured.

    PSK       node<i>/node<j>.key: one random 32-byte file per peer, on both nodes of the pair
    Kerberos  a real MIT KDC with one principal per node, and one keytab per node

One mesh per repeat grows through the requested sizes. At each size, one more node then really joins
(so the mesh has n+1 nodes afterwards), and the files are compared before and after. At the end one
node fetches tickets for up to n-1 peers, and its ticket cache is measured.

    scaling.csv   one row per repeat and n
    tickets.csv   one row per repeat and number of peers contacted

"Bytes" are file contents, not the disk blocks they occupy. All keys are deleted afterwards.
"""

from __future__ import annotations

import json
import math
import os
import secrets
import shutil
import struct
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from qkdsim.bench import provision
from qkdsim.bench.compose import REALM, RunSpec, _bind, kdc_service
from qkdsim.bench.docker import PARTY_IMAGE, REPO, Compose, DockerError
from qkdsim.bench.summary import write_csv

PROBE_NODE = "node0001"
PEERS_AT = (1, 2, 5, 10, 20, 50, 100, 200, 500)   # and after the last peer


def node_name(i: int) -> str:
    return f"node{i:04d}"


# --- measuring files ------------------------------------------------------------------------------

Files = dict[str, dict[str, int]]   # node -> file name -> bytes


def scan(root: Path) -> Files:
    """Every node's files as they are on disk right now."""
    out: Files = {}
    for node in os.scandir(root):
        with os.scandir(node.path) as it:
            out[node.name] = {f.name: f.stat().st_size for f in it}
    return out


def total_bytes(files: Files) -> int:
    return sum(sum(f.values()) for f in files.values())


def joined(before: Files, after: Files, new: str) -> dict[str, int]:
    """What one new node caused: files delivered anywhere, and existing nodes that got one."""
    delivered = {node: set(files) - set(before.get(node, {})) for node, files in after.items()}
    return {"files_delivered": sum(map(len, delivered.values())),
            "bytes_delivered": total_bytes(after) - total_bytes(before),
            "existing_nodes_touched": sum(bool(f) for node, f in delivered.items()
                                          if node != new)}


def keytab_keys(data: bytes) -> list[int]:
    """Key lengths in a keytab file (MIT format 0x0502): one entry per encryption type."""
    if data[:2] != b"\x05\x02":
        raise ValueError("not a version 2 keytab")
    keys, pos = [], 2
    while pos + 4 <= len(data):
        (size,) = struct.unpack_from("!i", data, pos)
        pos += 4
        if size > 0:   # negative: a deleted entry of that size
            (components,) = struct.unpack_from("!H", data, pos)
            at = pos + 2
            for _ in range(components + 1):   # the realm, then the name's components
                (n,) = struct.unpack_from("!H", data, at)
                at += 2 + n
            at += 4 + 4 + 1                   # name type, timestamp, key version
            _enctype, length = struct.unpack_from("!HH", data, at)
            keys.append(length)
        pos += abs(size)
    return keys


# --- the two meshes -------------------------------------------------------------------------------

class PskMesh:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.n = 0
        self.keys_created = 0
        root.mkdir(parents=True)

    def grow(self, n: int) -> None:
        while self.n < n:
            new = node_name(self.n + 1)
            (self.root / new).mkdir()
            for j in range(1, self.n + 1):
                peer, key = node_name(j), secrets.token_bytes(provision.PSK_BYTES)
                (self.root / new / f"{peer}.key").write_bytes(key)
                (self.root / peer / f"{new}.key").write_bytes(key)
                self.keys_created += 1
            self.n += 1


class KerberosMesh:
    """One principal per node, qkd/node<i>, used both to log in and to be contacted."""

    def __init__(self, root: Path, compose: Compose) -> None:
        self.root, self.compose = root, compose
        self.n = 0
        root.mkdir(parents=True)

    def grow(self, n: int) -> None:
        new = [node_name(i) for i in range(self.n + 1, n + 1)]
        if not new:
            return
        keytabs = provision.add_principals(self.compose, {x: f"qkd/{x}@{REALM}" for x in new})
        for node, data in keytabs.items():
            (self.root / node).mkdir()
            path = self.root / node / "node.keytab"
            path.write_bytes(data)
            path.chmod(0o600)
        self.n = n

    def kdc_bytes(self) -> dict[str, int]:
        """The database files, and the stash file with the master key that decrypts them."""
        out = self.compose.exec("kdc", "sh", "-c",
                                "cd /var/lib/krb5kdc && stat -c '%n %s' *").decode()
        sizes = {name: int(size) for name, size in (line.split() for line in out.splitlines())}
        return {"db": sum(v for k, v in sizes.items() if k.startswith("principal")),
                "stash": sizes.get("stash", 0)}

    def tickets(self, peers: list[str], at: Iterable[int] = ()) -> list[dict[str, int]]:
        """PROBE_NODE, with its keytab as it is now, gets a ticket for each peer in turn."""
        out = self.compose("run", "--rm", "-T", "--no-deps", "probe", "--id", PROBE_NODE,
                           "--keytab", f"/nodes/{PROBE_NODE}/node.keytab",
                           "--at", ",".join(map(str, at)), input="\n".join(peers).encode()).stdout
        rows = [json.loads(line) for line in out.splitlines()]
        if not rows or rows[-1]["peers"] != len(peers):
            raise DockerError("the ticket probe did not reach every peer")
        return rows


# --- the scenario ---------------------------------------------------------------------------------

def measure(psk: PskMesh, krb: KerberosMesh) -> dict[str, Any]:
    """One row of scaling.csv at the current size, then let one more node join."""
    n = psk.n
    p, k, kdc = scan(psk.root), scan(krb.root), krb.kdc_bytes()
    if {len(f) for f in p.values()} != {n - 1} or {len(f) for f in k.values()} != {1}:
        raise RuntimeError(f"incomplete mesh at n={n}")
    entries = keytab_keys((krb.root / PROBE_NODE / "node.keytab").read_bytes())
    node_bytes = [sum(f.values()) for f in k.values()]
    row: dict[str, Any] = {
        "n": n,
        "psk_node_keys": n - 1,
        "psk_node_bytes": total_bytes(p) / n,
        "psk_network_keys": psk.keys_created,
        "psk_network_bytes": total_bytes(p),
        "krb_node_keys": len(entries),
        "krb_node_key_bytes": sum(entries),   # without names, timestamps and other metadata
        "krb_node_bytes": sum(node_bytes) / n,
        "krb_node_bytes_max": max(node_bytes),
        "krb_network_keys": len(entries) * n,
        "krb_keytabs_bytes": sum(node_bytes),
        "krb_kdc_db_bytes": kdc["db"],
        "krb_kdc_stash_bytes": kdc["stash"],
        "krb_network_bytes": sum(node_bytes) + kdc["db"] + kdc["stash"],
    }
    keys_before, new = psk.keys_created, node_name(n + 1)
    psk.grow(n + 1)
    krb.grow(n + 1)
    row["psk_join_keys_created"] = psk.keys_created - keys_before
    row["krb_join_keys_created"] = len(keytab_keys((krb.root / new / "node.keytab").read_bytes()))
    row.update({f"psk_join_{a}": v for a, v in joined(p, scan(psk.root), new).items()})
    row.update({f"krb_join_{a}": v for a, v in joined(k, scan(krb.root), new).items()})
    krb.tickets([new])   # raises unless an old node, with its old keytab, can reach the new one
    return row


def _compose_file(work: Path, password: str) -> Path:
    spec = RunSpec(mode="kerberos", pairs=1, run_id="scaling", run_dir=work)
    probe = {"image": PARTY_IMAGE, "user": f"{spec.uid}:{spec.gid}",
             "entrypoint": ["python3", "-m", "qkdsim.ticketprobe"],
             "environment": {"HOME": "/tmp"}, "networks": ["qkd"],
             "volumes": [_bind(work / "krb", "/nodes", read_only=True),
                         _bind(REPO / "krb5" / "krb5.conf", "/etc/krb5.conf", read_only=True)]}
    path = work / "compose.yaml"
    path.write_text(json.dumps({"services": {"kdc": kdc_service(spec, password), "probe": probe},
                                "networks": {"qkd": {"driver": "bridge"}}}))
    return path


def run_repeat(batch: Path, sizes: list[int], repeat: int,
               log: Callable[[str], None] = print
               ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Grow one mesh through `sizes`. The work folder with every key is removed at the end."""
    work = batch / f"work-r{repeat}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    compose = Compose(_compose_file(work, secrets.token_hex(16)), f"qkdscale{os.getpid()}")
    try:
        psk = PskMesh(work / "psk")
        krb = KerberosMesh(work / "krb", compose)
        compose.up("kdc")
        provision.wait_for_kdc(compose)
        rows = []
        for n in sizes:
            psk.grow(n)
            krb.grow(n)
            rows.append({"repeat": repeat, **measure(psk, krb)})
            log(f"  repeat {repeat}, n={n}: node {rows[-1]['psk_node_bytes']:.0f} B (PSK) vs "
                f"{rows[-1]['krb_node_bytes']:.0f} B (Kerberos)")
        peers = [node_name(i) for i in range(2, sizes[-1] + 1)]
        tickets = [{"repeat": repeat, **r} for r in krb.tickets(peers, PEERS_AT)]
        return rows, tickets
    finally:
        compose.down()
        shutil.rmtree(work, ignore_errors=True)


def run(batch: Path, sizes: list[int], repeats: int,
        log: Callable[[str], None] = print) -> tuple[Path, Path]:
    sizes = sorted(set(sizes))
    if not sizes or sizes[0] < 2 or sizes[-1] > 9998:
        raise ValueError("the numbers of nodes must be between 2 and 9998")
    if any(b == a + 1 for a, b in zip(sizes, sizes[1:], strict=False)):
        raise ValueError("leave a gap between sizes: one node joins after each of them")
    rows: list[dict[str, Any]] = []
    tickets: list[dict[str, Any]] = []
    for repeat in range(repeats):
        r, t = run_repeat(batch, sizes, repeat, log)
        rows += r
        tickets += t
        write_csv(rows, batch / "scaling.csv")
        write_csv(tickets, batch / "tickets.csv")
    return batch / "scaling.csv", batch / "tickets.csv"


# --- reading the results --------------------------------------------------------------------------

def break_even_peers(n: int, keytab: float, tgt_cache: float, ticket: float) -> int:
    """With n participants: the most peers a node can hold tickets for and still store less than
    the n-1 pre-shared keys. -1 if it stores more even without any ticket."""
    room = (n - 1) * provision.PSK_BYTES - keytab - tgt_cache
    return min(n - 1, math.ceil(room / ticket) - 1) if room > 0 else -1
