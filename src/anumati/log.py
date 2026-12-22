"""The operator's append-only log of signed statements, and its checkpoints (M8, decision 0012).

One log per signing period. Leaves are the statements' leaf hashes, in time
order; statement ``n`` starts at ``first_s + n * period``. The operator signs a
checkpoint (size and root) and sends each witness a consistency proof from the
last size that witness signed. Verifying is ``anumati/verify.py``.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anumati.canonical import canonical_bytes, leaf_hash
from anumati.evidence import SECONDS_PER_HOUR, key_id, public_key_hex
from anumati.grants import harness_private_key
from anumati.merkle import Tree

OPERATOR = "signer:log-checkpoint"
WITNESSES = ("witness:w1", "witness:w2", "witness:w3")
NEEDED = 2
CHECKPOINT_CONTEXT = b"anumati.checkpoint/0\x00"
COSIGNATURE_CONTEXT = b"anumati.cosignature/0\x00"


class StatementLog:
    def __init__(self, name: str, first_s: int, period: int, key: Ed25519PrivateKey | None = None) -> None:
        self.name, self.first_s, self.period = name, first_s, period
        self.key = key or harness_private_key(OPERATOR)
        self.leaves: list[bytes] = []
        self._trees: dict[int, Tree] = {}

    @property
    def identity(self) -> dict[str, Any]:
        return {"log": self.name, "first_s": self.first_s, "period": self.period}

    def append(self, statement: dict[str, Any], check_place: bool = True) -> int:
        """Add the next statement. ``check_place=False`` is for the harness, which plants gaps."""
        start = statement["hour_start_s" if self.period == SECONDS_PER_HOUR else "start_s"]
        if check_place and (statement["seconds"] != self.period or start != self.first_s + len(self.leaves) * self.period):
            raise ValueError(f"statement starting {start} is not the next one in this log")
        self.leaves.append(bytes.fromhex(leaf_hash(statement)))
        return len(self.leaves) - 1

    def _tree(self, size: int) -> Tree:
        if not 0 < size <= len(self.leaves):
            raise ValueError("the log has no such size")
        if size not in self._trees:
            self._trees[size] = Tree(self.leaves[:size])
        return self._trees[size]

    def checkpoint(self, size: int | None = None) -> dict[str, Any]:
        """The signed checkpoint at ``size`` (default: now)."""
        size = len(self.leaves) if size is None else size
        cp = {"schema": "anumati.checkpoint/0", **self.identity, "size": size, "root": self._tree(size).root.hex(), "signer": key_id(public_key_hex(self.key))}
        return {"checkpoint": cp, "signature": self.key.sign(CHECKPOINT_CONTEXT + canonical_bytes(cp)).hex()}

    def consistency(self, m: int, n: int) -> list[str]:
        return [h.hex() for h in self._tree(n).consistency(m)]

    def witnessed(self, index: int, signed: dict[str, Any], cosignatures: list[dict[str, Any]]) -> dict[str, Any]:
        """What a receipt holder keeps beside the proof: the statement's place in a co-signed checkpoint."""
        return {"schema": "anumati.witnessed/0", "statement_hash": self.leaves[index].hex(), "index": index,
                "path": [h.hex() for h in self._tree(signed["checkpoint"]["size"]).path(index)], **signed, "cosignatures": cosignatures}


def pins_document() -> dict[str, Any]:
    def one(name: str) -> dict[str, str]:
        pub = public_key_hex(harness_private_key(name))
        return {"name": name, "public_key_hex": pub, "key_id": key_id(pub)}

    return {
        "schema": "anumati.witness-pins/0", "alg": "ed25519", "operator": one(OPERATOR), "witnesses": [one(w) for w in WITNESSES], "needed": NEEDED,
        "checkpoint_context_hex": CHECKPOINT_CONTEXT.hex(), "cosignature_context_hex": COSIGNATURE_CONTEXT.hex(),
        "note": "Harness keys. Every private half is derived from the public seed in src/anumati/grants.py, and all three witnesses run on the same machine, so co-signatures here show the protocol working, not independence.",
    }
