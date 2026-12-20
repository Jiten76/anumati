"""Merkle trees: published RFC 6962 reference roots, a recursive reference, and the SPEC path sizes."""

from __future__ import annotations

import hashlib
import random

from anumati.merkle import EMPTY_ROOT, Tree, node, verify_inclusion

# Certificate Transparency's RFC 6962 reference inputs and the tree roots it
# publishes for the first n of them (n = 1..8).
INPUTS = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43", bytes(range(0x50, 0x58)), bytes(range(0x60, 0x70))]
ROOTS = {
    1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}


def _leaf(d: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + d).digest()


def _mth(d: list[bytes]) -> bytes:  # RFC 6962 section 2.1, literally
    if len(d) == 1:
        return d[0]
    k = 1
    while k * 2 < len(d):
        k *= 2
    return node(_mth(d[:k]), _mth(d[k:]))


def _path(m: int, d: list[bytes]) -> list[bytes]:  # RFC 6962 section 2.1.1, literally
    if len(d) == 1:
        return []
    k = 1
    while k * 2 < len(d):
        k *= 2
    return _path(m, d[:k]) + [_mth(d[k:])] if m < k else _path(m - k, d[k:]) + [_mth(d[:k])]


def test_rfc6962_reference_roots() -> None:
    leaves = [_leaf(x) for x in INPUTS]
    for n, want in ROOTS.items():
        assert Tree(leaves[:n]).root.hex() == want, n


def test_empty_tree_root_is_hash_of_empty_string() -> None:
    assert Tree([]).root == EMPTY_ROOT == hashlib.sha256(b"").digest()


def test_matches_the_recursive_definition_and_every_path_verifies() -> None:
    rng = random.Random(6962)
    for n in list(range(1, 66)) + [3600]:
        leaves = [_leaf(rng.randbytes(8)) for _ in range(n)]
        t = Tree(leaves)
        assert t.root == _mth(leaves), n
        for m in range(n) if n < 66 else rng.sample(range(n), 50):
            p = t.path(m)
            assert p == _path(m, leaves), (n, m)
            assert verify_inclusion(leaves[m], m, n, p, t.root)


def test_wrong_index_size_path_or_leaf_is_rejected() -> None:
    rng = random.Random(9162)
    for n in range(2, 40):
        leaves = [_leaf(rng.randbytes(8)) for _ in range(n)]
        t = Tree(leaves)
        for m in range(n):
            p = t.path(m)
            assert not verify_inclusion(leaves[m], (m + 1) % n, n, p, t.root)
            assert not verify_inclusion(leaves[(m + 1) % n], m, n, p, t.root)
            assert not verify_inclusion(leaves[m], m, n, p[:-1], t.root)
            assert not verify_inclusion(leaves[m], m, n, p + [t.root], t.root)
            assert not verify_inclusion(leaves[m], n, n, p, t.root)


def test_a_path_alone_does_not_fix_the_tree_size() -> None:
    # RFC 9162 property: the tree size is authenticated by the signed tree head,
    # not by the path. Leaf 0 of a 3-leaf tree also verifies under a claimed size of 4.
    # The evidence layer therefore binds every size: region count in the
    # region-root leaf, regions and seconds in the signed hour statement
    # (see tests/test_evidence.py::test_editing_any_size_fails).
    leaves = [_leaf(bytes([i])) for i in range(3)]
    t = Tree(leaves)
    assert verify_inclusion(leaves[0], 0, 4, t.path(0), t.root)


def test_path_sizes_match_the_spec_table() -> None:
    # SPEC Part C: 16 hashes at 50,000 leaves, 12 for the hour, 4 across 12 regions (decision 0001 C6).
    x = _leaf(b"x")
    assert max(len(Tree([x] * 50_000).path(i)) for i in (0, 49_999, 32_767)) == 16
    assert max(len(Tree([x] * 3600).path(i)) for i in range(0, 3600, 7)) == 12
    assert max(len(Tree([x] * 12).path(i)) for i in range(12)) == 4
