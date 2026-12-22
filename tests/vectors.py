"""A fixed receipt body and its expected hashes: the known-answer test vector
published in docs/receipt-encoding.md, so a third party can check an
independent implementation against ours."""

from __future__ import annotations

from typing import Any

VECTOR_BODY: dict[str, Any] = {
    "schema": "anumati.receipt/1",
    "principal_ref": "0" * 63 + "1",
    "delegation_chain": ["a" * 64, "b" * 64],
    "scope_evaluated": [
        {"rails": ["order"], "order": {"instrument_classes": ["us_equity"], "sides": ["buy", "sell"]}},
        {"rails": ["order"], "order": {"instrument_classes": ["us_equity"], "sides": ["buy"]}},
    ],
    "action": {
        "action_id": "e6531c0f6e581e3c0f46e18a9f63d00e33b546ad299657b2bf6b75ce2b19ae23",  # synthetic_action_id("a1")
        "rail": "order",
        "venue": "sim",
        "instrument_class": "us_equity",
        "side": "buy",
        "quantity": 10,
        "amount_minor": 50000,
        "currency": "USD",
    },
    "decision": "allow",
    "reason_code": "ok",
    "policy_ref": "c" * 64,
    "control_refs": ["PRA.PM.CN02", "PRA.TR.CN01"],
    "decided_at": {"t_us": 1766242801000000, "clock_source": "harness-monotonic", "skew_tolerance_ms": 500},
    "region": "r01",
    "revocation_watermark_us": 1766242800000000,
    "check_version": "0.0.1",
}
