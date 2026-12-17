"""Out-of-band provisioning before a run, and reading the KDC's load afterwards.

psk:       one random 32-byte key per pair, installed for both nodes of the pair
kerberos:  a principal and a keytab per node at a fresh KDC: alice<i>@REALM (client) and
           qkd/bob<i>@REALM (service). The keytabs are copied out of the KDC container to the
           host as the host user, then each is mounted into its node's container only.
"""

from __future__ import annotations

import io
import secrets
import tarfile
import time

from qkdsim.bench.compose import RunSpec
from qkdsim.bench.docker import Compose, DockerError

PSK_BYTES = 32


def psk(spec: RunSpec) -> None:
    for alice, bob in spec.pair_names():
        key = secrets.token_bytes(PSK_BYTES)
        for node in (alice, bob):
            path = spec.run_dir / "secrets" / node / "psk.key"
            path.write_bytes(key)
            path.chmod(0o600)


def wait_for_kdc(compose: Compose, timeout: float = 90.0) -> None:
    """Until the database exists and the krb5kdc daemon runs."""
    check = ("kadmin.local -q listprincs >/dev/null 2>&1 && "
             "for p in /proc/[0-9]*; do [ \"$(cat $p/comm 2>/dev/null)\" = krb5kdc ] "
             "&& exit 0; done; exit 1")
    deadline = time.monotonic() + timeout
    while compose("exec", "-T", "kdc", "sh", "-c", check, check=False).returncode != 0:
        if time.monotonic() > deadline:
            raise DockerError("KDC not ready:\n" + compose.logs("kdc")[-2000:])
        time.sleep(0.5)


def principals(spec: RunSpec) -> dict[str, str]:
    """node -> principal."""
    out: dict[str, str] = {}
    for alice, bob in spec.pair_names():
        out[alice] = f"{alice}@{spec.realm}"
        out[bob] = f"qkd/{bob}@{spec.realm}"
    return out


def add_principals(compose: Compose, princs: dict[str, str]) -> dict[str, bytes]:
    """Create principals (node -> principal) with random keys; return each node's keytab."""
    commands = "".join(f"addprinc -randkey {p}\nktadd -k /tmp/kt/{node}.keytab {p}\n"
                       for node, p in princs.items())
    compose.exec("kdc", "sh", "-c", "rm -rf /tmp/kt && mkdir -p /tmp/kt")
    compose.exec("kdc", "kadmin.local", input=commands.encode())   # one process for all
    tar = compose.exec("kdc", "tar", "-C", "/tmp/kt", "-cf", "-", ".")
    keytabs: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
        for node in princs:
            member = tf.extractfile(f"./{node}.keytab")
            data = member.read() if member else b""
            if not data:
                raise DockerError(f"no keytab exported for {node}")
            keytabs[node] = data
    compose.exec("kdc", "rm", "-rf", "/tmp/kt")
    return keytabs


def kerberos(compose: Compose, spec: RunSpec) -> None:
    for node, data in add_principals(compose, principals(spec)).items():
        path = spec.run_dir / "secrets" / node / f"{node}.keytab"
        path.write_bytes(data)
        path.chmod(0o600)


_STATS = r"""
pid=
for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = krb5kdc ] && pid=${p#/proc/}; done
echo "hwm_kib=$(sed -n 's/^VmHWM:[[:space:]]*\([0-9]*\).*/\1/p' /proc/$pid/status)"
echo "rss_kib=$(sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\).*/\1/p' /proc/$pid/status)"
echo "ticks=$(cut -d' ' -f14,15 /proc/$pid/stat | tr ' ' '+')"
echo "clk_tck=$(getconf CLK_TCK)"
echo "sched_ns=$(cut -d' ' -f1 /proc/$pid/schedstat 2>/dev/null)"
echo "as_req=$(grep -c 'AS_REQ' /var/log/krb5kdc.log 2>/dev/null)"
echo "tgs_req=$(grep -c 'TGS_REQ' /var/log/krb5kdc.log 2>/dev/null)"
echo "db_bytes=$(cat /var/lib/krb5kdc/principal* 2>/dev/null | wc -c)"
echo "principals=$(kadmin.local -q listprincs 2>/dev/null | grep -c @)"
"""


def kdc_stats(compose: Compose) -> dict[str, int]:
    """The krb5kdc daemon's peak memory and CPU so far, the requests it has served, and the
    size of its database. CPU is in ns; take the difference of two readings for a run."""
    raw = compose.exec("kdc", "sh", "-c", _STATS).decode()
    kv = dict(line.split("=", 1) for line in raw.split() if "=" in line)

    def num(key: str) -> int:
        try:
            return int(kv.get(key, "") or 0)
        except ValueError:
            return 0

    utime, _, stime = kv.get("ticks", "0+0").partition("+")
    tck = num("clk_tck") or 100
    # schedstat counts CPU time in ns; /proc/<pid>/stat only in clock ticks (usually 10 ms)
    cpu_ns = num("sched_ns") or (int(utime or 0) + int(stime or 0)) * 1_000_000_000 // tck
    return {
        "kdc_peak_rss_bytes": num("hwm_kib") * 1024,
        "kdc_rss_bytes": num("rss_kib") * 1024,
        "kdc_cpu_ns": cpu_ns,
        "kdc_as_req": num("as_req"),
        "kdc_tgs_req": num("tgs_req"),
        "kdc_db_bytes": num("db_bytes"),
        "kdc_principals": num("principals"),
    }
