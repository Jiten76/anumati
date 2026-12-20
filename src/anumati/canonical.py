"""Canonical encoding and the hashes built on it (docs/receipt-encoding.md).

A third party must be able to recompute every hash byte for byte from the
documented rule alone, so the rule is deliberately small:

* JSON, keys sorted, separators ``,`` and ``:`` with no spaces, ASCII only
  (non-ASCII escaped as ``\\uXXXX``), UTF-8 bytes.
* Values may be objects with string keys, arrays, strings, integers, booleans
  and null. **Floats are refused**: amounts are integer minor units and times
  are integer microseconds since the Unix epoch, because float formatting
  differs across languages. Integers must lie within +/- (2^53 - 1) so every
  JSON decoder reads them exactly; microsecond timestamps fit until year 2255
  (nanoseconds would not).
* Leaf hash = SHA-256(0x00 || canonical bytes). Interior node hash =
  SHA-256(0x01 || left || right). The prefixes keep a leaf from ever posing
  as an interior node (the RFC 6962 domain separation).

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

# JSON integers beyond this lose precision in many decoders; refuse them.
_MAX_SAFE_INT = 2**53 - 1


class EncodingError(ValueError):
    """The value cannot be canonically encoded."""


def _check(value: Any, path: str) -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise EncodingError(f"{path}: integer {value} exceeds 2^53-1")
        return
    if isinstance(value, float):
        raise EncodingError(f"{path}: floats are not allowed (use integer minor units or microseconds)")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise EncodingError(f"{path}: object key {key!r} is not a string")
            _check(item, f"{path}.{key}")
        return
    raise EncodingError(f"{path}: type {type(value).__name__} is not encodable")


def canonical_bytes(value: Any) -> bytes:
    """The one byte encoding every hash in Anumati is computed over."""
    _check(value, "$")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def leaf_hash(value: Any) -> str:
    """Hex SHA-256 of 0x00 followed by the canonical bytes of ``value``."""
    return hashlib.sha256(LEAF_PREFIX + canonical_bytes(value)).hexdigest()


def node_hash(left_hex: str, right_hex: str) -> str:
    """Hex SHA-256 of 0x01 || left || right, over the raw 32-byte digests."""
    return hashlib.sha256(NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def principal_ref(salt: bytes, principal_id: str) -> str:
    """Salted hash of a human principal, so no receipt carries PII.

    The salt is per deployment and secret in production. Recordings made by
    the synthetic harness use a committed salt, because their principals are
    synthetic. Recomputing a leaf hash never needs the salt: the receipt
    already carries the salted value.
    """
    return hashlib.sha256(salt + b"\x00" + principal_id.encode("utf-8")).hexdigest()
