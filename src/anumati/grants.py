"""Signed delegation grants (SPEC Part A).

A grant is a signed statement: "grantor gives grantee this scope, these limits,
for this window, as a narrowing of that parent grant." Its identity is the leaf
hash of its canonical body, so a grant cannot be edited without changing its id,
and a child names its parent by that id.

Signatures are Ed25519 over the canonical body bytes, prefixed by a fixed
context string so a grant signature can never be replayed as some other kind
of signed message.

Harness keys are derived deterministically from a committed seed and the
principal's name. That is only for synthetic principals in this reference
build: the private keys are reproducible on purpose, so anyone can regenerate
the recordings. A real deployment would hold keys elsewhere (out of scope).
"""

from __future__ import annotations

import copy
import functools
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from anumati.canonical import canonical_bytes, leaf_hash
from anumati.limits import Problem, grant_problems

SIGNING_CONTEXT = b"anumati.grant/0\x00"
HARNESS_KEY_SEED = b"anumati-harness-keys-v1"

GRANT_FIELDS = (
    "grantor",
    "grantee",
    "parent",
    "rails",
    "scope",
    "limits",
    "region_shares_minor",
    "not_before_us",
    "expires_us",
    "nonce",
)


class GrantRefused(ValueError):
    """Decision 0025: a grant that says something nobody will enforce is not signed and not loaded. The message names it."""

    def __init__(self, problems: list[Problem]) -> None:
        super().__init__(" ".join(p.text for p in problems))
        self.problems = problems

    def __reduce__(self) -> tuple[Any, ...]:  # so that it can cross from a worker process
        return GrantRefused, (self.problems,)


def refuse_unread(problems: Sequence[Problem]) -> None:
    if problems:
        raise GrantRefused(list(problems))


@functools.lru_cache(maxsize=8192)
def harness_private_key(principal: str) -> Ed25519PrivateKey:
    """Deterministic Ed25519 key for a synthetic principal (harness only)."""
    seed = hashlib.sha256(HARNESS_KEY_SEED + b"\x00" + principal.encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


@dataclass(frozen=True)
class Grant:
    """A grant body plus its signature. ``grant_hash`` is the grant's identity."""

    body: Mapping[str, Any]
    signature: bytes

    def __post_init__(self) -> None:
        # The grant keeps its own copy of the body, so a caller who later edits the
        # dict it passed in cannot change the grant, and the identity hash is
        # computed once. Recomputing it on every read made each ledger scan in
        # check() re-hash the grant per ledger entry (found by the revocation harness).
        object.__setattr__(self, "body", copy.deepcopy(dict(self.body)))
        object.__setattr__(self, "_hash", leaf_hash(self.body))
        object.__setattr__(self, "_problems", tuple(grant_problems(self.body)))

    @property
    def grant_hash(self) -> str:
        return self._hash  # type: ignore[attr-defined, no-any-return]

    @property
    def problems(self) -> tuple[Problem, ...]:
        """What it says that nobody will enforce, or that cannot be read. Read once, like the hash."""
        return self._problems  # type: ignore[attr-defined, no-any-return]

    @property
    def grantor(self) -> str:
        return str(self.body["grantor"])

    @property
    def grantee(self) -> str:
        return str(self.body["grantee"])

    @property
    def parent(self) -> str | None:
        p = self.body["parent"]
        return None if p is None else str(p)


def _message(body: Mapping[str, Any]) -> bytes:
    missing = [f for f in GRANT_FIELDS if f not in body]
    extra = [f for f in body if f not in GRANT_FIELDS]
    if missing or extra:
        raise ValueError(f"grant body fields wrong: missing {missing}, unknown {extra}")
    return SIGNING_CONTEXT + canonical_bytes(dict(body))


def sign_grant(body: Mapping[str, Any], key: Ed25519PrivateKey) -> Grant:
    """Sign a grant whose every limit will be enforced. Any other raises ``GrantRefused`` before the key is used."""
    refuse_unread(grant_problems(body))
    return Grant(body=dict(body), signature=key.sign(_message(body)))


def signature_ok(grant: Grant, public_key: Ed25519PublicKey | None) -> bool:
    """True only if the grantor's key verifies the signature over this exact body."""
    if public_key is None:
        return False
    try:
        public_key.verify(grant.signature, _message(grant.body))
    except (InvalidSignature, ValueError):
        return False
    return True


class Registry:
    """What one region knows: grants by hash, and each principal's public key."""

    def __init__(self) -> None:
        self.grants: dict[str, Grant] = {}
        self.keys: dict[str, Ed25519PublicKey] = {}

    def add_key(self, principal: str, key: Ed25519PublicKey) -> None:
        self.keys[principal] = key

    def add(self, grant: Grant) -> str:
        """Load a grant, whoever signed it. One that would not be signed here is refused (``GrantRefused``) and changes nothing."""
        grant = Grant(grant.body, grant.signature)  # read again: the caller may have edited the body since
        refuse_unread(grant.problems)
        h = grant.grant_hash
        self.grants[h] = grant
        return h

    def chain(self, leaf_hash_hex: str) -> tuple[list[Grant], bool]:
        """Walk from a leaf grant to its root. Returns (root-first chain, complete).

        ``complete`` is False when a parent id names a grant this region does not
        hold, or the walk loops. The partial chain is still returned so the
        receipt can show how far it got.
        """
        out: list[Grant] = []
        seen: set[str] = set()
        cur: str | None = leaf_hash_hex
        while cur is not None:
            if cur in seen or cur not in self.grants:
                out.reverse()
                return out, False
            seen.add(cur)
            g = self.grants[cur]
            out.append(g)
            cur = g.parent
        out.reverse()
        return out, True
