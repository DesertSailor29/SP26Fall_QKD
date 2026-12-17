"""The storage scenario (bench/scaling.py), without Docker except for the last test, which runs it
against a real KDC when QKDSIM_DOCKER_TESTS=1."""

import os
import struct

import pytest

from qkdsim.bench import scaling
from qkdsim.bench.summary import read_csv


def entry(key_len, principal=("qkd", "node0001"), realm="PROJECT.TEST"):
    body = struct.pack("!H", len(principal))
    for part in (realm, *principal):
        body += struct.pack("!H", len(part)) + part.encode()
    body += struct.pack("!IIBHH", 1, 0, 2, 18, key_len) + bytes(key_len) + struct.pack("!I", 2)
    return struct.pack("!i", len(body)) + body


def test_keytab_parser_counts_keys_and_skips_deleted_entries():
    hole = struct.pack("!i", -10) + bytes(10)
    data = b"\x05\x02" + entry(32) + hole + entry(16)
    assert scaling.keytab_keys(data) == [32, 16]
    assert len(b"\x05\x02" + entry(32) + entry(16)) == 154   # what MIT writes for such a node
    with pytest.raises(ValueError):
        scaling.keytab_keys(b"\x05\x01")


def test_psk_mesh_gives_both_ends_the_same_key_and_every_pair_its_own(tmp_path):
    mesh = scaling.PskMesh(tmp_path / "psk")
    mesh.grow(2)
    mesh.grow(6)
    files = scaling.scan(mesh.root)
    assert len(files) == 6 and all(len(f) == 5 for f in files.values())
    assert mesh.keys_created == 15 and scaling.total_bytes(files) == 6 * 5 * 32
    keys = set()
    for a in files:
        for b in files:
            if a < b:
                key = (mesh.root / a / f"{b}.key").read_bytes()
                assert key == (mesh.root / b / f"{a}.key").read_bytes()
                keys.add(key)
    assert len(keys) == 15


def test_joining_a_psk_mesh_touches_every_node(tmp_path):
    mesh = scaling.PskMesh(tmp_path / "psk")
    mesh.grow(4)
    before = scaling.scan(mesh.root)
    mesh.grow(5)
    assert scaling.joined(before, scaling.scan(mesh.root), "node0005") == {
        "files_delivered": 8, "bytes_delivered": 8 * 32, "existing_nodes_touched": 4}


def test_joining_with_one_file_touches_nobody():
    before = {"node0001": {"node.keytab": 154}}
    after = {**before, "node0002": {"node.keytab": 154}}
    assert scaling.joined(before, after, "node0002") == {
        "files_delivered": 1, "bytes_delivered": 154, "existing_nodes_touched": 0}


def test_break_even_peers():
    # 10 * 32 = 320 B of keys against 100 + 50 + 50 k: equal at 3.4
    assert scaling.break_even_peers(11, 100, 50, 50) == 3
    assert scaling.break_even_peers(11, 100, 70, 50) == 2   # 320 == 170 + 3 * 50 is not less
    assert scaling.break_even_peers(3, 100, 50, 50) == -1
    assert scaling.break_even_peers(5, 0, 0, 1) == 4        # never more peers than there are


@pytest.mark.parametrize("sizes", [[], [1, 5], [5, 6], [2, 10_000]])
def test_sizes_are_checked(tmp_path, sizes):
    with pytest.raises(ValueError):
        scaling.run(tmp_path, sizes, 1)


@pytest.mark.skipif(os.environ.get("QKDSIM_DOCKER_TESTS") != "1",
                    reason="set QKDSIM_DOCKER_TESTS=1 to run the Docker tests")
def test_against_a_real_kdc(tmp_path):
    from qkdsim.bench.docker import build_images
    build_images(kdc=True)
    scaling_csv, tickets_csv = scaling.run(tmp_path, [2, 6], 1, log=lambda s: None)
    small, large = read_csv(scaling_csv)
    for r in (small, large):
        n = int(r["n"])
        assert float(r["psk_node_bytes"]) == 32 * (n - 1)
        assert int(r["psk_network_bytes"]) == 32 * n * (n - 1)
        assert float(r["krb_node_bytes"]) == float(r["krb_node_bytes_max"]) == 154
        assert r["krb_node_keys"] == "2" and r["krb_node_key_bytes"] == "48"
        assert int(r["krb_kdc_db_bytes"]) >= 8192 and int(r["krb_kdc_stash_bytes"]) > 0
        assert int(r["psk_join_existing_nodes_touched"]) == n
        assert r["krb_join_files_delivered"] == "1" and r["krb_join_existing_nodes_touched"] == "0"
    size = {int(r["peers"]): int(r["cache_bytes"]) for r in read_csv(tickets_csv)}
    assert sorted(size) == [0, 1, 2, 5]
    assert size[2] - size[1] == size[1] - size[0] > 32      # a ticket costs more than a key
    assert sorted(p.name for p in tmp_path.iterdir()) == ["scaling.csv", "tickets.csv"]
