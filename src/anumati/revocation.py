"""Revocation records and one region's revocation view (SPEC B6 to B8, decision 0002).

A single revocation authority issues a stream of signed records, each with a
sequence number and a strictly increasing ``issued_at``:

    {"schema": "anumati.revocation-record/0", "seq", "issued_at_us", "kind", "grant"}

``kind`` is "revoke" (``grant`` names the grant hash) or "heartbeat" (``grant``
is null). Heartbeats let a region's watermark advance when nothing is revoked.

A region applies records strictly in sequence order. Its watermark W is the
``issued_at`` of the last record of the contiguous prefix it holds, so W means
exactly what decision 0002 says: every revocation issued at or before W is
known here. A record that arrives early waits in a buffer; one that fails its
signature is rejected and does not count as received; a duplicate sequence
number is ignored.

Everything here is local to one region: nothing reads another region's state.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from anumati.canonical import canonical_bytes as canonical
from anumati.grants import harness_private_key

SCHEMA = "anumati.revocation-record/0"
SIGNING_CONTEXT = b"anumati.revocation/0\x00"
AUTHORITY = "signer:revocation-authority"


@functools.lru_cache(maxsize=1)
def authority_key() -> Ed25519PrivateKey:
    """Synthetic harness key; a real deployment holds it in an HSM."""
    return harness_private_key(AUTHORITY)


def make_record(seq: int, issued_at_us: int, kind: str, grant: str | None, key: Ed25519PrivateKey | None = None) -> dict[str, Any]:
    if kind not in ("revoke", "heartbeat") or (kind == "revoke") != (grant is not None):
        raise ValueError(f"bad record kind {kind!r} for grant {grant!r}")
    body = {"schema": SCHEMA, "seq": seq, "issued_at_us": issued_at_us, "kind": kind, "grant": grant}
    sig = (key or authority_key()).sign(SIGNING_CONTEXT + canonical(body))
    return {"body": body, "signature": sig.hex()}


def record_ok(rec: Any, pub: Ed25519PublicKey) -> bool:
    try:
        body, sig = rec["body"], rec["signature"]
        if body["schema"] != SCHEMA or not isinstance(sig, str) or len(sig) != 128 or sig != sig.lower():
            return False
        if type(body["seq"]) is not int or type(body["issued_at_us"]) is not int:
            return False
        if (body["kind"] == "revoke") != isinstance(body["grant"], str) or body["kind"] not in ("revoke", "heartbeat"):
            return False
        pub.verify(bytes.fromhex(sig), SIGNING_CONTEXT + canonical(body))
        return True
    except Exception:  # any malformed or unverifiable record is simply not received
        return False


class Issuer:
    """The revocation authority: sequence numbers and strictly increasing issue times."""

    def __init__(self, key: Ed25519PrivateKey | None = None) -> None:
        self.key = key or authority_key()
        self.seq = 0
        self.last_us = -1

    def issue(self, now_us: int, kind: str, grant: str | None = None) -> dict[str, Any]:
        t = max(now_us, self.last_us + 1)
        self.last_us = t
        self.seq += 1
        return make_record(self.seq, t, kind, grant, self.key)


@dataclass
class RegionView:
    """One region's revocation state, fed records in whatever order the network delivers them."""

    pub: Ed25519PublicKey
    watermark_us: int = -1
    next_seq: int = 1
    revocations: dict[str, int] = field(default_factory=dict)  # grant hash -> issued_at_us
    pending: dict[int, dict[str, Any]] = field(default_factory=dict)
    rejected: int = 0
    duplicates: int = 0
    # Harness-only switches, used to prove the harness notices a broken region.
    # Never set outside tools/revocation_harness.py --weaken and its tests.
    weaken_contiguity: bool = False
    weaken_signature: bool = False

    def receive(self, rec: Any) -> list[dict[str, Any]]:
        """Take one delivered record. Returns the bodies newly applied, in order."""
        if not self.weaken_signature and not record_ok(rec, self.pub):
            self.rejected += 1
            return []
        body = rec["body"]
        seq = body["seq"]
        if seq < self.next_seq or seq in self.pending:
            self.duplicates += 1
            return []
        if self.weaken_contiguity:
            # Broken on purpose: trust the newest record and jump over gaps.
            self._apply(body)
            self.next_seq = max(self.next_seq, seq + 1)
            return [body]
        self.pending[seq] = body
        applied = []
        while self.next_seq in self.pending:
            b = self.pending.pop(self.next_seq)
            self._apply(b)
            applied.append(b)
            self.next_seq += 1
        return applied

    def _apply(self, body: dict[str, Any]) -> None:
        if body["kind"] == "revoke":
            self.revocations.setdefault(body["grant"], body["issued_at_us"])
        self.watermark_us = max(self.watermark_us, body["issued_at_us"])
