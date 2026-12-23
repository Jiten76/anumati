"""The action id: one spelling, derived, never minted (owner decision, 2026-12-22).

Receipt schema v1 accepts an ``action_id`` only as 64 lowercase hex characters, and
``check()`` refuses any other form before deciding. The id is derived, so it carries
neither the raw principal nor the agent's raw idempotency key: receipts hold only a
salted ``principal_ref``, and the second line reads ``action_id`` from every receipt.

* :func:`derive_action_id` is the gateway rule (gateway contract, interface section 9):
  SHA-256 over ``anumati.action-id/0`` and a ``0x00`` byte, then the canonical JSON of
  ``{key, principal}``.
* :func:`synthetic_action_id` is the same rule under one fixed synthetic principal. The
  harness uses it to turn a frozen scenario's short label (``a1``) or a generator's
  counter into an id. Equal labels give equal ids and different labels give different
  ids, so every frozen replay outcome is unchanged and the frozen files stay sealed.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from anumati.canonical import canonical_bytes

ACTION_ID_CONTEXT = b"anumati.action-id/0\x00"
SYNTHETIC_PRINCIPAL = "harness:synthetic"
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")


def derive_action_id(principal: str, key: str) -> str:
    """64 lowercase hex. Neither the principal nor the raw key appears in it."""
    return hashlib.sha256(ACTION_ID_CONTEXT + canonical_bytes({"key": key, "principal": principal})).hexdigest()


def synthetic_action_id(label: str) -> str:
    """The id for a synthetic label (frozen scenario step, generator counter)."""
    return derive_action_id(SYNTHETIC_PRINCIPAL, label)


def is_action_id(v: Any) -> bool:
    return isinstance(v, str) and bool(_HEX64.match(v))


SHORT_ID_CHARS = 32


def short_client_id(action_id: str) -> str:
    """The part of an ``action_id`` sent to a venue whose order ids are too short for all 64 characters (decision 0017)."""
    if not is_action_id(action_id):
        raise ValueError("not an action_id")
    return action_id[:SHORT_ID_CHARS]
