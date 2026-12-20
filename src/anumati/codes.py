"""The closed vocabularies every receipt uses (SPEC B4a, decision 0001 C4).

Both enums are closed on purpose: a reason code outside this list is a defect,
so a receipt carrying one fails validation instead of being read as "other".
"""

from __future__ import annotations

from enum import StrEnum


class Decision(StrEnum):
    """The inline check returns only these two. There is no "ask a human" path inline."""

    ALLOW = "allow"
    DENY = "deny"


class ReasonCode(StrEnum):
    """Why the check decided what it did. ``OK`` is the only code an allow may carry."""

    OK = "ok"
    OVER_NOTIONAL = "over_notional"
    VELOCITY = "velocity"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    REVOKED = "revoked"
    STALE_REVOCATION_VIEW = "stale_revocation_view"
    SCOPE_WIDENED = "scope_widened"
    SCOPE_NOT_GRANTED = "scope_not_granted"
    WRONG_PRINCIPAL = "wrong_principal"
    NON_HUMAN_ROOT = "non_human_root"
    CHAIN_BROKEN = "chain_broken"
    BAD_SIGNATURE = "bad_signature"
    MISSING_DELEGATION = "missing_delegation"
    REPLAYED = "replayed"
    CLOCK_SKEW = "clock_skew"
    ANCESTOR_CAP_EXHAUSTED = "ancestor_cap_exhausted"
    REGION_SHARE_EXHAUSTED = "region_share_exhausted"
    PAYEE_NOT_ALLOWED = "payee_not_allowed"
    OVER_MARKET_CAP = "over_market_cap"
    POLICY_VERSION_MISMATCH = "policy_version_mismatch"


class Rail(StrEnum):
    """The three money-moving boundaries in scope (decision 0001 C2)."""

    ORDER = "order"
    WALLET_SPEND = "wallet_spend"
    ACH = "ach"


def consistent(decision: Decision, reason: ReasonCode) -> bool:
    """An allow carries ``ok``; a deny carries a specific reason, never ``ok``."""
    return (decision is Decision.ALLOW) == (reason is ReasonCode.OK)
