"""Merkle trees with RFC 6962 / RFC 9162 shape, hashing and inclusion proofs.

* Leaf hash = SHA-256(0x00 || data); interior node = SHA-256(0x01 || left || right).
* Tree shape: split at the largest power of two below n (RFC 6962 section 2.1).
  Built bottom-up here by pairing neighbours and carrying a lone last node up
  unchanged, which gives the same tree.
* Empty tree root = SHA-256 of the empty string.
* An inclusion path lists sibling hashes from the leaf up to the root.
* ``verify_inclusion`` is the RFC 9162 section 2.1.3.2 algorithm, step for step.

Leaves here are already hashed (32 bytes each); callers make them with
``anumati.canonical.leaf_hash``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

EMPTY_ROOT = hashlib.sha256(b"").digest()


def node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class Tree:
    """All levels of one tree, so every inclusion path is cheap to read off."""

    def __init__(self, leaves: Sequence[bytes]) -> None:
        for h in leaves:
            if len(h) != 32:
                raise ValueError("leaves must be 32-byte hashes")
        self.levels: list[list[bytes]] = [list(leaves)]
        while len(self.levels[-1]) > 1:
            cur = self.levels[-1]
            nxt = [node(cur[i], cur[i + 1]) for i in range(0, len(cur) - 1, 2)]
            if len(cur) % 2:
                nxt.append(cur[-1])
            self.levels.append(nxt)

    @property
    def size(self) -> int:
        return len(self.levels[0])

    @property
    def root(self) -> bytes:
        return self.levels[-1][0] if self.size else EMPTY_ROOT

    def path(self, index: int) -> list[bytes]:
        if not 0 <= index < self.size:
            raise IndexError("leaf index out of range")
        out: list[bytes] = []
        i = index
        for level in self.levels[:-1]:
            sib = i ^ 1
            if sib < len(level):
                out.append(level[sib])
            i >>= 1
        return out

    def consistency(self, m: int) -> list[bytes]:
        """RFC 9162 section 2.1.4.1: proof that the first ``m`` leaves are a prefix of this tree."""
        if not 0 < m <= self.size:
            raise IndexError("earlier size out of range")
        return self._subproof(m, 0, self.size, True)

    def _node(self, lo: int, hi: int) -> bytes:
        # Every range asked for starts on a multiple of its own height, so it is one stored node
        # (a short right edge is carried up unchanged, see __init__).
        h = (hi - lo - 1).bit_length()
        return self.levels[h][lo >> h]

    def _subproof(self, m: int, lo: int, hi: int, whole: bool) -> list[bytes]:
        n = hi - lo
        if m == n:
            return [] if whole else [self._node(lo, hi)]
        k = 1 << ((n - 1).bit_length() - 1)  # largest power of two below n
        if m <= k:
            return [*self._subproof(m, lo, lo + k, whole), self._node(lo + k, hi)]
        return [*self._subproof(m - k, lo + k, hi, False), self._node(lo, lo + k)]


def root(leaves: Sequence[bytes]) -> bytes:
    return Tree(leaves).root


def verify_inclusion(leaf: bytes, index: int, size: int, path: Sequence[bytes], expected_root: bytes) -> bool:
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root
