"""Signing with a key this process does not hold (M14, decision 0021).

``RemoteKey`` stands where an ``Ed25519PrivateKey`` stood: ``sign_grant``, ``close_hour``,
``close_periods`` and ``make_record`` use it unchanged. It sends the statement, never raw bytes,
to a signer process (``anumati/signer.py``) over a local socket, and checks the answer against the
public key it was pinned to. If the signer is down or refuses, it raises. There is no fallback.

This module also holds the rules for what a statement is, shared by both sides. It never loads a
PKCS#11 library: only ``anumati/hsm.py`` does, and only the signer uses that.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from anumati import evidence as E
from anumati import grants, revocation
from anumati.canonical import canonical_bytes

MAX_REQUEST = 64 * 1024
ROLES: dict[str, tuple[str, ...]] = {"human": ("grant",), "evidence": ("hour", "period"), "revoker": ("revocation",)}
CONTEXTS = {"grant": grants.SIGNING_CONTEXT, "hour": E.HOUR_SIGNING_CONTEXT, "period": E.PERIOD_SIGNING_CONTEXT, "revocation": revocation.SIGNING_CONTEXT}
_SCHEMAS = {E.HOUR_SCHEMA: "hour", E.PERIOD_SCHEMA: "period", revocation.SCHEMA: "revocation"}
_TREE = {"schema", "seconds", "regions", "root", "receipts", "signer"}


class SignerDown(Exception):
    """No signature, because no signer answered."""


class SignerRefused(Exception):
    """No signature, because the signer said no. ``reason`` is its code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def kind_of(statement: Any) -> str | None:
    """What kind of statement this is, or None. Only the kind: ``shape_error`` checks the rest."""
    if not isinstance(statement, dict):
        return None
    if "schema" not in statement:
        return "grant" if set(statement) == set(grants.GRANT_FIELDS) else None
    schema = statement["schema"]
    return _SCHEMAS.get(schema) if isinstance(schema, str) else None


def _int(v: Any, low: int = 0) -> bool:
    return type(v) is int and v >= low


def _hash(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and set(v) <= set("0123456789abcdef")


def _regions(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(r, str) and r for r in v) and 0 < len(v) == len(set(v))


def shape_error(kind: str, s: dict[str, Any], key_id: str) -> str | None:
    """Why the signer must not sign this statement as ``kind``, or None. A grant is judged by ``check()``, not here."""
    if kind in ("hour", "period"):
        start, extra = ("hour_start_s", set()) if kind == "hour" else ("start_s", {"prev"})
        if set(s) != _TREE | {start} | extra:
            return "fields"
        if s["seconds"] not in ((3600,) if kind == "hour" else (60, 1)) or type(s["seconds"]) is not int:
            return "seconds"
        if not _int(s[start]) or s[start] % s["seconds"]:
            return "start is not on a boundary"  # else an hour could be signed again, shifted by a second
        if not _int(s["receipts"]) or not _hash(s["root"]) or not _regions(s["regions"]) or (extra and not _hash(s["prev"])):
            return "values"
        return None if s["signer"] == key_id else "names another signer"
    if kind == "revocation":
        if set(s) != {"schema", "seq", "issued_at_us", "kind", "grant"} or not _int(s["seq"], 1) or not _int(s["issued_at_us"]):
            return "fields"
        good = s["grant"] is None if s["kind"] == "heartbeat" else s["kind"] == "revoke" and _hash(s["grant"])
        return None if good else "kind"
    return None


def slot(kind: str, s: dict[str, Any]) -> str | None:
    """The stretch of time that may be signed only once, or None for kinds without one."""
    if kind == "hour":
        return f"hour:{s['hour_start_s']}"
    return f"period:{s['seconds']}:{s['start_s']}" if kind == "period" else None


def ends(kind: str, s: dict[str, Any]) -> int:
    """When the time a statement covers is over, in seconds. 0 for kinds that cover none."""
    if kind == "hour":
        return int(s["hour_start_s"]) + 3600
    return int(s["start_s"]) + int(s["seconds"]) if kind == "period" else 0


def message(kind: str, statement: dict[str, Any]) -> bytes:
    return CONTEXTS[kind] + canonical_bytes(statement)


def ask(path: str | Path, line: bytes, timeout: float = 10.0) -> dict[str, Any]:
    """One request, one answer. Any failure to get an answer is ``SignerDown``."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(path))
            s.sendall(line)
            with s.makefile("rb") as f:
                answer = f.readline(MAX_REQUEST)
        doc = json.loads(answer)
    except (OSError, ValueError) as e:
        raise SignerDown(f"no answer from the signer: {type(e).__name__}") from e
    if not isinstance(doc, dict):
        raise SignerDown("the signer's answer is not an object")
    return doc


class RemoteKey(Ed25519PrivateKey):
    """A key held by a signer process, pinned here by its public half."""

    def __init__(self, path: str | Path, public_hex: str, timeout: float = 10.0, pin: str | None = None) -> None:
        self.path, self.timeout, self.public_hex, self._pin = Path(path), timeout, public_hex, pin
        self._public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))

    def with_pin(self, pin: str) -> RemoteKey:
        """The same key for one use, for a signer that wants the person's PIN with every request (M15)."""
        return RemoteKey(self.path, self.public_hex, self.timeout, pin)

    def public_key(self) -> Ed25519PublicKey:
        return self._public

    def sign(self, data: Any) -> bytes:
        data = bytes(data)
        context, _, body = data.partition(b"\x00")
        if context + b"\x00" not in CONTEXTS.values():
            raise SignerRefused("unknown_statement")
        try:
            line = canonical_bytes({"statement": json.loads(body)} | ({} if self._pin is None else {"pin": self._pin})) + b"\n"
        except (ValueError, RecursionError) as e:
            raise SignerRefused("bad_request") from e
        if len(line) > MAX_REQUEST:
            raise SignerRefused("bad_request")  # said here, since a signer that hangs up looks like one that is down
        answer = ask(self.path, line, self.timeout)
        if answer.get("ok") is not True:
            raise SignerRefused(str(answer.get("reason", "no reason given")))
        try:
            signature = bytes.fromhex(answer["signature"])
            self._public.verify(signature, data)  # over the bytes asked for, with the pinned key
        except (InvalidSignature, KeyError, TypeError, ValueError) as e:
            raise SignerRefused("the answer does not verify with the pinned key") from e
        return signature

    def private_bytes(self, encoding: Any, format: Any, encryption_algorithm: Any) -> bytes:
        raise TypeError("this process does not hold the private key")

    def private_bytes_raw(self) -> bytes:
        raise TypeError("this process does not hold the private key")

    def __copy__(self) -> RemoteKey:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> RemoteKey:  # abstract in newer releases of cryptography
        return self
