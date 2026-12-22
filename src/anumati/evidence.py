"""Evidence: per-second region trees, a per-second cross-region tree, a signed hour tree (SPEC Part C, decision 0001 C6).

Three layers, all Merkle trees of RFC 6962 shape (``anumati.merkle``):

1. **Region tree, one per region per second.** Leaves are the receipt ids
   (each already the leaf hash of the receipt body), in the order the region
   decided them. An empty second has the empty-tree root.
2. **Cross-region tree, one per second.** Twelve leaves, r01 to r12 in order.
   Each leaf is the leaf hash of ``{schema, region, second, root, count}``, so a
   region root cannot be moved to another region, another second, or claim a
   different receipt count.
3. **Hour tree.** 3,600 leaves, one per second of the hour, in order. Each leaf
   is the leaf hash of ``{schema, second, root}`` where root is that second's
   cross-region root. Every second has a leaf, even an idle one, so the hour
   tree always has exactly 3,600 leaves and a missing second cannot be hidden.

The hour root goes into a statement signed with the hour signer's Ed25519 key.
That key is a **harness key**: derived from the public seed in
``anumati.grants`` and pinned in ``keys/hour-signer.json``. Verifying needs
no secret. Because the private half is reproducible, a signature proves the
evidence is intact relative to the published key, not who produced it; a real
deployment would hold the key in an HSM (parking lot).

**Faster signing (decision 0011).** ``close_periods`` signs every 60 seconds or
every second instead. The third tree then covers that period's seconds, and the
statement (``anumati.period/0``) also carries ``prev``, the leaf hash of the
statement before it, so a dropped period shows. Hourly output is unchanged.

A proof for one receipt is the receipt (with ``root_ref`` filled), the
cross-region path, the hour path, the signed statement and the signature.
``anumati/verify.py`` checks it with no access to anything else.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from anumati.canonical import canonical_bytes, leaf_hash
from anumati.grants import harness_private_key
from anumati.merkle import Tree
from anumati.receipt import verify_leaf

REGIONS = tuple(f"r{i:02d}" for i in range(1, 13))
SECONDS_PER_HOUR = 3600
HOUR_SIGNER = "signer:hour-root"
HOUR_SIGNING_CONTEXT = b"anumati.hour/0\x00"
PROOF_SCHEMA = "anumati.proof/0"
HOUR_SCHEMA = "anumati.hour/0"
REGION_ROOT_SCHEMA = "anumati.region-root/0"
SECOND_ROOT_SCHEMA = "anumati.second-root/0"

# Faster signing, decision 0011
PERIODS = (3600, 60, 1)
PERIOD_SIGNER = "signer:period-root"
PERIOD_SIGNING_CONTEXT = b"anumati.period/0\x00"
PERIOD_SCHEMA = "anumati.period/0"
PERIOD_PROOF_SCHEMA = "anumati.proof/1"
GENESIS_PREV = "0" * 64


def hour_signer_key() -> Ed25519PrivateKey:
    return harness_private_key(HOUR_SIGNER)


def period_signer_key() -> Ed25519PrivateKey:
    return harness_private_key(PERIOD_SIGNER)


def public_key_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def key_id(public_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()


def region_root_leaf(region: str, second: int, root_hex: str, count: int) -> bytes:
    return bytes.fromhex(leaf_hash({"schema": REGION_ROOT_SCHEMA, "region": region, "second": second, "root": root_hex, "count": count}))


def second_root_leaf(second: int, root_hex: str) -> bytes:
    return bytes.fromhex(leaf_hash({"schema": SECOND_ROOT_SCHEMA, "second": second, "root": root_hex}))


def receipt_second(receipt: dict[str, Any]) -> int:
    return int(receipt["decided_at"]["t_us"]) // 1_000_000


@dataclass
class HourEvidence:
    hour_start: int
    statement: dict[str, Any]
    signature: str
    proofs: list[dict[str, Any]] = field(default_factory=list)
    region_counts: dict[str, int] = field(default_factory=dict)


@dataclass
class ClosedHour:
    """One closed, signed hour. ``proofs()`` yields a proof per receipt without holding them all."""

    hour_start: int
    statement: dict[str, Any]
    signature: str
    receipts: Sequence[dict[str, Any]]
    regions: tuple[str, ...]
    cells: dict[tuple[int, str], list[int]]
    region_trees: dict[tuple[int, str], Tree]
    cross_trees: dict[int, Tree]
    hour: Tree

    def proofs(self) -> Iterator[tuple[int, dict[str, Any]]]:
        """(receipt position, proof), grouped by second then region."""
        for (sec, region), positions in sorted(self.cells.items()):
            rt, ct = self.region_trees[(sec, region)], self.cross_trees[sec]
            ridx = self.regions.index(region)
            cross = {"index": ridx, "size": ct.size, "root": ct.root.hex(), "path": [h.hex() for h in ct.path(ridx)]}
            hour = {"index": sec - self.hour_start, "size": self.hour.size, "path": [h.hex() for h in self.hour.path(sec - self.hour_start)]}
            for i, pos in enumerate(positions):
                receipt = dict(self.receipts[pos])
                receipt["root_ref"] = {"region": region, "second": sec, "index": i, "size": rt.size, "root": rt.root.hex(), "path": [h.hex() for h in rt.path(i)]}
                yield pos, {"schema": PROOF_SCHEMA, "receipt": receipt, "cross": cross, "hour": hour, "statement": self.statement, "signature": self.signature}

    def region_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for (_, region), positions in self.cells.items():
            out[region] = out.get(region, 0) + len(positions)
        return dict(sorted(out.items()))


def _second_layers(
    receipts: Sequence[dict[str, Any]], start: int, seconds: int, regions: tuple[str, ...], check_leaves: bool
) -> tuple[dict[tuple[int, str], list[int]], dict[tuple[int, str], Tree], dict[int, Tree], list[bytes]]:
    """The two lower layers for ``seconds`` seconds from ``start``: cells, region trees, cross trees, second leaves."""
    cells: dict[tuple[int, str], list[int]] = defaultdict(list)  # (second, region) -> receipt positions
    for pos in range(len(receipts)):
        r = receipts[pos]
        if check_leaves:
            problems = verify_leaf(r)
            if problems:
                raise ValueError(f"receipt {pos} does not verify: {problems}")
        sec = receipt_second(r)
        if not start <= sec < start + seconds:
            raise ValueError(f"receipt {pos} is outside the {seconds} seconds from {start}")
        if r["region"] not in regions:
            raise ValueError(f"receipt {pos} names unknown region {r['region']}")
        cells[(sec, r["region"])].append(pos)

    region_trees: dict[tuple[int, str], Tree] = {}
    cross_trees: dict[int, Tree] = {}
    second_leaves: list[bytes] = []
    for sec in range(start, start + seconds):
        leaves = []
        for region in regions:
            t = Tree([bytes.fromhex(receipts[p]["receipt_id"]) for p in cells.get((sec, region), [])])
            if t.size:
                region_trees[(sec, region)] = t
            leaves.append(region_root_leaf(region, sec, t.root.hex(), t.size))
        cross = Tree(leaves)
        if any((sec, region) in region_trees for region in regions):
            cross_trees[sec] = cross
        second_leaves.append(second_root_leaf(sec, cross.root.hex()))
    return dict(cells), region_trees, cross_trees, second_leaves


def close_hour(
    receipts: Sequence[dict[str, Any]],
    hour_start: int,
    key: Ed25519PrivateKey | None = None,
    regions: Sequence[str] = REGIONS,
    check_leaves: bool = True,
) -> ClosedHour:
    """Build every tree for one hour and sign its root.

    ``check_leaves=False`` skips re-hashing each receipt here. Only for callers
    that verify every resulting proof independently anyway (the canary suite
    does, with the standalone verifier, which re-hashes every receipt).
    """
    if hour_start % SECONDS_PER_HOUR:
        raise ValueError("hour_start must be on an hour boundary")
    key = key or hour_signer_key()
    regions = tuple(regions)
    cells, region_trees, cross_trees, second_leaves = _second_layers(receipts, hour_start, SECONDS_PER_HOUR, regions, check_leaves)
    hour = Tree(second_leaves)

    pub = public_key_hex(key)
    statement = {
        "schema": HOUR_SCHEMA,
        "hour_start_s": hour_start,
        "seconds": SECONDS_PER_HOUR,
        "regions": list(regions),
        "root": hour.root.hex(),
        "receipts": len(receipts),
        "signer": key_id(pub),
    }
    signature = key.sign(HOUR_SIGNING_CONTEXT + canonical_bytes(statement)).hex()
    return ClosedHour(hour_start, statement, signature, receipts, regions, cells, region_trees, cross_trees, hour)


@dataclass
class ClosedPeriods:
    """A run of consecutive signed periods: one linked statement each, idle ones included."""

    period: int
    signed: list[dict[str, Any]]  # {"statement", "signature"}, in time order
    receipts: Sequence[dict[str, Any]]
    regions: tuple[str, ...]
    cells: dict[tuple[int, str], list[int]]
    region_trees: dict[tuple[int, str], Tree]
    cross_trees: dict[int, Tree]
    trees: list[Tree]

    def proofs(self) -> Iterator[tuple[int, dict[str, Any]]]:
        """(receipt position, proof), grouped by second then region."""
        first = self.signed[0]["statement"]["start_s"]
        for (sec, region), positions in sorted(self.cells.items()):
            rt, ct = self.region_trees[(sec, region)], self.cross_trees[sec]
            ridx = self.regions.index(region)
            n, offset = divmod(sec - first, self.period)
            cross = {"index": ridx, "size": ct.size, "root": ct.root.hex(), "path": [h.hex() for h in ct.path(ridx)]}
            layer = {"index": offset, "size": self.period, "path": [h.hex() for h in self.trees[n].path(offset)]}
            for i, pos in enumerate(positions):
                receipt = dict(self.receipts[pos])
                receipt["root_ref"] = {"region": region, "second": sec, "index": i, "size": rt.size, "root": rt.root.hex(), "path": [h.hex() for h in rt.path(i)]}
                yield pos, {"schema": PERIOD_PROOF_SCHEMA, "receipt": receipt, "cross": cross, "period": layer, **self.signed[n]}


def sign_period(
    start: int, period: int, regions: Sequence[str], root_hex: str, count: int, prev: str, key: Ed25519PrivateKey | None = None
) -> dict[str, Any]:
    """One signed period statement, linked to the one before it."""
    key = key or period_signer_key()
    statement = {
        "schema": PERIOD_SCHEMA, "start_s": start, "seconds": period, "regions": list(regions), "root": root_hex,
        "receipts": count, "prev": prev, "signer": key_id(public_key_hex(key)),
    }
    return {"statement": statement, "signature": key.sign(PERIOD_SIGNING_CONTEXT + canonical_bytes(statement)).hex()}


def close_periods(
    receipts: Sequence[dict[str, Any]],
    start: int,
    seconds: int,
    period: int,
    prev: str = GENESIS_PREV,
    key: Ed25519PrivateKey | None = None,
    regions: Sequence[str] = REGIONS,
    check_leaves: bool = True,
) -> ClosedPeriods:
    """Sign every ``period`` seconds from ``start`` for ``seconds`` seconds. Idle periods are signed too.

    ``prev`` is the leaf hash of the last statement already issued, so a later run continues the same chain.
    For hourly signing use ``close_hour``: its format is frozen.
    """
    if period not in PERIODS or period == SECONDS_PER_HOUR:
        raise ValueError(f"period must be one of {PERIODS[1:]} seconds; hourly signing is close_hour")
    if seconds <= 0 or start % period or seconds % period:
        raise ValueError("start and length must be whole periods")
    regions = tuple(regions)
    key = key or period_signer_key()
    cells, region_trees, cross_trees, leaves = _second_layers(receipts, start, seconds, regions, check_leaves)
    counts = [0] * (seconds // period)
    for (sec, _), positions in cells.items():
        counts[(sec - start) // period] += len(positions)
    trees, signed = [], []
    for n, count in enumerate(counts):
        tree = Tree(leaves[n * period:(n + 1) * period])
        one = sign_period(start + n * period, period, regions, tree.root.hex(), count, prev, key)
        prev = leaf_hash(one["statement"])
        trees.append(tree)
        signed.append(one)
    return ClosedPeriods(period, signed, receipts, regions, cells, region_trees, cross_trees, trees)


def build_hour(receipts: Sequence[dict[str, Any]], hour_start: int, key: Ed25519PrivateKey | None = None, regions: Sequence[str] = REGIONS) -> HourEvidence:
    """Close one hour and return every proof (small runs; large runs use ``close_hour`` and stream)."""
    closed = close_hour(receipts, hour_start, key, regions)
    return HourEvidence(hour_start, closed.statement, closed.signature, [p for _, p in closed.proofs()], closed.region_counts())


def build_evidence(receipts: Iterable[dict[str, Any]], key: Ed25519PrivateKey | None = None) -> list[HourEvidence]:
    """Group receipts by hour (keeping each region's decision order) and close every hour."""
    by_hour: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for r in receipts:
        sec = receipt_second(r)
        by_hour[sec - sec % SECONDS_PER_HOUR].append(r)
    return [build_hour(rs, h, key) for h, rs in sorted(by_hour.items())]


def pinned_key_document(key: Ed25519PrivateKey | None = None) -> dict[str, Any]:
    pub = public_key_hex(key or hour_signer_key())
    return {
        "schema": "anumati.pubkey/0",
        "name": HOUR_SIGNER,
        "alg": "ed25519",
        "public_key_hex": pub,
        "key_id": key_id(pub),
        "signing_context_hex": HOUR_SIGNING_CONTEXT.hex(),
        "note": "Harness key. The private half is derived from the public seed in src/anumati/grants.py, so a valid signature proves the evidence matches this published key, not who signed it.",
    }


def pinned_period_key_document(key: Ed25519PrivateKey | None = None) -> dict[str, Any]:
    return pinned_key_document(key or period_signer_key()) | {"name": PERIOD_SIGNER, "signing_context_hex": PERIOD_SIGNING_CONTEXT.hex()}
