"""The delegation receipt (addendum "Delegation receipt"; SPEC Part C).

Every decision at a money-moving boundary, allow or deny, produces one receipt.
A receipt has a **body** (everything the decision committed to) and three
derived fields:

* ``leaf_hash``: :func:`anumati.canonical.leaf_hash` of the body, computed at
  decision time.
* ``receipt_id``: equal to ``leaf_hash``. Content-derived, so two different
  bodies can never share an id and the same body always gets the same id.
* ``root_ref``: ``None`` at decision time; filled when the window closes with
  the region, window, Merkle root and inclusion proof. It is **not** part of
  the hashed body (it cannot be: it depends on the leaf hash).

Schema ``anumati.receipt/1`` is frozen (milestone M6, 2026-12-22): the field lists,
the closed enums and the encoding below are pinned by ``schema/receipt-v1.json`` and
its SHA-256 in ``schema/receipt-v1.sha256``; any change is v2. v1 differs from the
draft ``/0`` in one rule: ``action.action_id`` must be 64 lowercase hex (``anumati.ids``).

Card receipts, and only card receipts, are schema v2 (decision 0018): the same body with
the merchant's category and country, and the link from an increase to its first
authorization. The rail decides the schema, and a rail under the wrong one is refused.
v2 was a draft while M13 was built and froze at its sign-off, 2026-12-23.
"""

from __future__ import annotations

import re
from typing import Any

from anumati.canonical import EncodingError, canonical_bytes, leaf_hash
from anumati.codes import V1_RAILS, V1_REASONS, Decision, Rail, ReasonCode, consistent

SCHEMA_ID = "anumati.receipt/1"
SCHEMA_V2 = "anumati.receipt/2"

_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_CATEGORY = re.compile(r"^[0-9]{4}\Z")
_COUNTRY = re.compile(r"^[A-Z]{2}\Z")
_REGION = re.compile(r"^r(0[1-9]|1[0-2])\Z")  # r01 .. r12: the twelve simulated regions

BODY_FIELDS = (
    "schema",
    "principal_ref",
    "delegation_chain",
    "scope_evaluated",
    "action",
    "decision",
    "reason_code",
    "policy_ref",
    "control_refs",
    "decided_at",
    "region",
    "revocation_watermark_us",
    "check_version",
)
DERIVED_FIELDS = ("receipt_id", "leaf_hash", "root_ref")

ACTION_REQUIRED = ("action_id", "rail", "venue", "amount_minor", "currency")
ACTION_OPTIONAL = ("instrument_class", "market", "payee", "payee_class", "side", "quantity", "direction")
CARD_REQUIRED = (*ACTION_REQUIRED, "payee", "merchant_category", "merchant_country", "authorization_kind")
CARD_OPTIONAL = ("original_action_id",)  # required for an increment, forbidden otherwise
AUTHORIZATION_KINDS = ("initial", "increment")
DECIDED_AT_FIELDS = ("t_us", "clock_source", "skew_tolerance_ms")
ROOT_REF_FIELDS = ("region", "second", "index", "size", "root", "path")  # as written by evidence.py


def schema_for(rail: Any) -> str:
    """The rail decides the schema: card receipts are v2, every other rail stays v1."""
    return SCHEMA_V2 if rail == Rail.CARD else SCHEMA_ID


def action_fields(rail: Any) -> tuple[str, ...]:
    return CARD_REQUIRED + CARD_OPTIONAL if rail == Rail.CARD else ACTION_REQUIRED + ACTION_OPTIONAL


def _is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(_HEX64.match(v))


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_body(body: Any) -> list[str]:
    """Every problem with a receipt body, as plain sentences. Empty means valid."""
    if not isinstance(body, dict):
        return ["body is not an object"]
    problems: list[str] = []
    missing = [f for f in BODY_FIELDS if f not in body]
    extra = [f for f in body if f not in BODY_FIELDS]
    if missing:
        problems.append(f"missing fields: {', '.join(missing)}")
    if extra:
        problems.append(f"unknown fields: {', '.join(sorted(extra))}")
    if missing:
        return problems

    v2 = body["schema"] == SCHEMA_V2
    if body["schema"] not in (SCHEMA_ID, SCHEMA_V2):
        problems.append(f"schema is {body['schema']!r}, expected {SCHEMA_ID!r} or {SCHEMA_V2!r}")
    if not _is_hex64(body["principal_ref"]):
        problems.append("principal_ref is not a 64-char lowercase hex hash")

    chain = body["delegation_chain"]
    if not isinstance(chain, list) or not all(_is_hex64(h) for h in chain):
        problems.append("delegation_chain is not a list of grant hashes")

    scopes = body["scope_evaluated"]
    if not isinstance(scopes, list) or not all(isinstance(s, dict) for s in scopes):
        problems.append("scope_evaluated is not a list of objects")
    elif isinstance(chain, list) and len(scopes) != len(chain):
        problems.append("scope_evaluated must hold one effective scope per hop in delegation_chain")

    problems.extend(_validate_card(body["action"]) if v2 else _validate_action(body["action"]))

    try:
        decision = Decision(body["decision"])
    except ValueError:
        problems.append(f"decision {body['decision']!r} is not allow or deny")
        decision = None
    try:
        reason = ReasonCode(body["reason_code"])
        if reason not in V1_REASONS and not v2:
            raise ValueError
    except ValueError:
        problems.append(f"reason_code {body['reason_code']!r} is not in the closed enum")
        reason = None
    if decision is not None and reason is not None and not consistent(decision, reason):
        problems.append(f"{decision.value} cannot carry reason_code {reason.value!r}")

    if not _is_hex64(body["policy_ref"]):
        problems.append("policy_ref is not a 64-char lowercase hex hash")
    refs = body["control_refs"]
    if not isinstance(refs, list) or not all(isinstance(r, str) and r for r in refs):
        problems.append("control_refs is not a list of control ids")

    dat = body["decided_at"]
    if not isinstance(dat, dict) or set(dat) != set(DECIDED_AT_FIELDS):
        problems.append(f"decided_at must hold exactly {', '.join(DECIDED_AT_FIELDS)}")
    else:
        if not _is_int(dat["t_us"]) or dat["t_us"] < 0:
            problems.append("decided_at.t_us is not a non-negative integer")
        if not isinstance(dat["clock_source"], str) or not dat["clock_source"]:
            problems.append("decided_at.clock_source is empty")
        if not _is_int(dat["skew_tolerance_ms"]) or dat["skew_tolerance_ms"] < 0:
            problems.append("decided_at.skew_tolerance_ms is not a non-negative integer")

    if not isinstance(body["region"], str) or not _REGION.match(body["region"]):
        problems.append(f"region {body['region']!r} is not one of r01..r12")
    if not _is_int(body["revocation_watermark_us"]) or body["revocation_watermark_us"] < 0:
        problems.append("revocation_watermark_us is not a non-negative integer")
    if not isinstance(body["check_version"], str) or not body["check_version"]:
        problems.append("check_version is empty")

    if not problems:
        try:
            canonical_bytes(body)
        except EncodingError as exc:
            problems.append(f"not canonically encodable: {exc}")
    return problems


def action_problems(action: dict[str, Any]) -> list[str]:
    """Why a receipt could not hold this action, for ``check()`` to ask before it decides."""
    return _validate_card(action) if action.get("rail") == Rail.CARD else _validate_action(action)


def _validate_action(action: Any) -> list[str]:
    if not isinstance(action, dict):
        return ["action is not an object"]
    problems: list[str] = []
    missing = [f for f in ACTION_REQUIRED if f not in action]
    extra = [f for f in action if f not in ACTION_REQUIRED + ACTION_OPTIONAL]
    if missing:
        problems.append(f"action missing fields: {', '.join(missing)}")
    if extra:
        problems.append(f"action has unknown fields: {', '.join(sorted(extra))}")
    if missing:
        return problems
    if not _is_hex64(action["action_id"]):
        problems.append("action.action_id is not 64 lowercase hex")
    try:
        if Rail(action["rail"]) not in V1_RAILS:
            raise ValueError
    except ValueError:
        problems.append(f"action.rail {action['rail']!r} is not order, wallet_spend or ach")
    if not _is_int(action["amount_minor"]) or action["amount_minor"] < 0:
        problems.append("action.amount_minor is not a non-negative integer (minor units)")
    if not isinstance(action["currency"], str) or not action["currency"]:
        problems.append("action.currency is empty")
    if "quantity" in action and (not _is_int(action["quantity"]) or action["quantity"] < 0):
        problems.append("action.quantity is not a non-negative integer")
    return problems


def _validate_card(action: Any) -> list[str]:
    """The v2 action: a card authorization or an increase of one (decision 0018)."""
    if not isinstance(action, dict):
        return ["action is not an object"]
    missing = [f for f in CARD_REQUIRED if f not in action]
    extra = [f for f in action if f not in CARD_REQUIRED + CARD_OPTIONAL]
    problems = [f"action missing fields: {', '.join(missing)}"] if missing else []
    if extra:
        problems.append(f"action has unknown fields: {', '.join(sorted(extra))}")
    if missing:
        return problems
    if not _is_hex64(action["action_id"]):
        problems.append("action.action_id is not 64 lowercase hex")
    if action["rail"] != "card":
        problems.append(f"action.rail {action['rail']!r} is not card, the only v2 rail")
    if not _is_int(action["amount_minor"]) or action["amount_minor"] < 0:
        problems.append("action.amount_minor is not a non-negative integer (minor units)")
    for f in ("venue", "currency", "payee"):
        if not isinstance(action[f], str) or not action[f]:
            problems.append(f"action.{f} is empty")
    if not isinstance(action["merchant_category"], str) or not _CATEGORY.match(action["merchant_category"]):
        problems.append("action.merchant_category is not four digits")
    if not isinstance(action["merchant_country"], str) or not _COUNTRY.match(action["merchant_country"]):
        problems.append("action.merchant_country is not two capital letters")
    kind = action["authorization_kind"]
    if kind not in AUTHORIZATION_KINDS:
        problems.append(f"action.authorization_kind {kind!r} is not initial or increment")
    elif (kind == "increment") != ("original_action_id" in action):
        problems.append("action.original_action_id goes with an increment and only with one")
    if "original_action_id" in action and not _is_hex64(action["original_action_id"]):
        problems.append("action.original_action_id is not 64 lowercase hex")
    return problems


class ReceiptError(ValueError):
    """A receipt body failed validation."""


def seal(body: dict[str, Any]) -> dict[str, Any]:
    """Validate a body and return the full receipt with its derived fields.

    Refuses an invalid body: an unsealable decision must stop the action
    (SPEC B5, "no record, no action"), so the caller sees an exception, not a
    receipt with holes in it.
    """
    problems = validate_body(body)
    if problems:
        raise ReceiptError("; ".join(problems))
    h = leaf_hash(body)
    return {**body, "receipt_id": h, "leaf_hash": h, "root_ref": None}


def body_of(receipt: dict[str, Any]) -> dict[str, Any]:
    """The hashed body of a full receipt: every field except the derived ones."""
    return {k: v for k, v in receipt.items() if k not in DERIVED_FIELDS}


def verify_leaf(receipt: dict[str, Any]) -> list[str]:
    """Recompute a receipt's leaf hash from its body. Empty list means it matches."""
    problems = validate_body(body_of(receipt))
    if problems:
        return problems
    h = leaf_hash(body_of(receipt))
    out = []
    if receipt.get("leaf_hash") != h:
        out.append("leaf_hash does not match the recomputed hash of the body")
    if receipt.get("receipt_id") != h:
        out.append("receipt_id does not match the recomputed hash of the body")
    return out
