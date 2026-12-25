"""Receipt schema v2, frozen at the M13 sign-off, for card receipts only (decision 0018): pinned, agrees with the code, and leaves v1 alone."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from test_schema_v1 import errors
from vectors import VECTOR_BODY

from anumati.codes import ReasonCode
from anumati.receipt import (
    AUTHORIZATION_KINDS,
    BODY_FIELDS,
    CARD_OPTIONAL,
    CARD_REQUIRED,
    SCHEMA_V2,
    body_of,
    seal,
    validate_body,
    verify_leaf,
)

ROOT = Path(__file__).resolve().parents[1]
EXP = json.loads((ROOT / "expectations" / "cards.json").read_text())
DOC: dict[str, Any] = json.loads((ROOT / "schema" / "receipt-v2.json").read_text())
V1: dict[str, Any] = json.loads((ROOT / "schema" / "receipt-v1.json").read_text())

CARD_BODY: dict[str, Any] = {
    "schema": "anumati.receipt/2",
    "principal_ref": "0" * 63 + "1",
    "delegation_chain": ["a" * 64],
    "scope_evaluated": [{"rails": ["card"], "card": {"merchant_categories": ["5942"], "any_merchant_categories": ["5942"], "merchant_countries": ["US"]}}],
    "action": {
        "action_id": "e6531c0f6e581e3c0f46e18a9f63d00e33b546ad299657b2bf6b75ce2b19ae23",
        "rail": "card",
        "venue": "sim",
        "amount_minor": 500,
        "currency": "USD",
        "payee": "ANUMATI-M-0002",
        "merchant_category": "5942",
        "merchant_country": "US",
        "authorization_kind": "increment",
        "original_action_id": "d" * 64,
    },
    "decision": "allow",
    "reason_code": "ok",
    "policy_ref": "c" * 64,
    "control_refs": ["PRA.PM.CN02", "PRA.TR.CN01"],
    "decided_at": {"t_us": 1798038005000000, "clock_source": "harness-monotonic", "skew_tolerance_ms": 500},
    "region": "r01",
    "revocation_watermark_us": 1798038004000000,
    "check_version": "0.0.1",
}


def test_v1_is_exactly_what_it_was() -> None:
    want = EXP["unchanged"]
    assert hashlib.sha256((ROOT / "schema" / "receipt-v1.json").read_bytes()).hexdigest() == want["receipt_v1_sha256"]
    # The gateway contract moved once since, on purpose: decision 0025 split its grant by currency and changed no verdict. Its own pin is the .sha256 file.
    now = hashlib.sha256((ROOT / "contract" / "gateway-contract.json").read_bytes()).hexdigest()
    assert now == (ROOT / "contract" / "gateway-contract.sha256").read_text().split()[0] != want["gateway_contract_sha256"]
    assert "gateway_contract" in json.loads((ROOT / "expectations" / "no-silent-limits.json").read_text())["changed"]
    assert seal(VECTOR_BODY)["receipt_id"] == want["receipt_v1_known_answer"]


def test_the_v2_file_is_pinned_and_agrees_with_the_code() -> None:
    raw = (ROOT / "schema" / "receipt-v2.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == (ROOT / "schema" / "receipt-v2.sha256").read_text().split()[0]
    b = DOC["body"]["properties"]
    assert DOC["$id"] == SCHEMA_V2 == EXP["receipt_schema"].removesuffix("-draft") == b["schema"]["const"]
    assert DOC["frozen"]["date"] == "2026-12-23"
    assert list(b) == list(BODY_FIELDS)
    a = b["action"]
    assert a["required"] == list(CARD_REQUIRED) and list(a["properties"]) == list(CARD_REQUIRED + CARD_OPTIONAL)
    assert a["properties"]["rail"]["enum"] == ["card"] and a["properties"]["authorization_kind"]["enum"] == list(AUTHORIZATION_KINDS)
    assert b["reason_code"]["enum"] == [r.value for r in ReasonCode]


def test_v2_differs_from_v1_only_where_it_says() -> None:
    a, b = copy.deepcopy(V1), copy.deepcopy(DOC)
    for d in (a, b):
        for k in ("$id", "title", "frozen", "known_answer", "changes_from_draft_0", "changes_from_v1"):
            d.pop(k, None)
        p = d["body"]["properties"]
        for k in ("schema", "action", "reason_code"):
            del p[k]
    assert a == b


def test_the_known_answer_holds() -> None:
    assert errors(CARD_BODY, DOC["body"]) == [] == validate_body(CARD_BODY)
    assert seal(CARD_BODY)["receipt_id"] == DOC["known_answer"]["leaf_hash"]
    raw = json.dumps(CARD_BODY, sort_keys=True, separators=(",", ":")).encode()  # a second route to the same hash
    assert len(raw) == DOC["known_answer"]["canonical_bytes"]
    assert hashlib.sha256(b"\x00" + raw).hexdigest() == DOC["known_answer"]["leaf_hash"]


@pytest.mark.parametrize("change", [
    {"rail": "wallet_spend"}, {"rail": "order"}, {"merchant_category": "594"}, {"merchant_category": 5942},
    {"merchant_country": "us"}, {"merchant_country": "USA"}, {"payee": ""}, {"authorization_kind": "partial"}, {"original_action_id": "D" * 64},
    {"amount_minor": -1}, {"amount_minor": 5.0}, {"market": "MKT"}, {"action_id": "x"},
])
def test_both_validators_refuse_bad_card_actions(change: dict[str, Any]) -> None:
    body = copy.deepcopy(CARD_BODY)
    body["action"].update(change)
    assert errors(body, DOC["body"]), change
    assert validate_body(body), change


def test_a_trailing_newline_is_refused() -> None:
    # only our validator: Python's "$" matches before a final newline, JSON Schema's does not
    for field, value in (("merchant_category", "5942\n"), ("merchant_country", "US\n"), ("original_action_id", "d" * 64 + "\n")):
        body = copy.deepcopy(CARD_BODY)
        body["action"][field] = value
        assert validate_body(body), field


@pytest.mark.parametrize("field", CARD_REQUIRED)
def test_every_required_field_is_required(field: str) -> None:
    body = copy.deepcopy(CARD_BODY)
    del body["action"][field]
    assert errors(body, DOC["body"]) and validate_body(body)


def test_an_increase_names_its_first_authorization_and_nothing_else_does() -> None:
    body = copy.deepcopy(CARD_BODY)
    del body["action"]["original_action_id"]
    assert validate_body(body)
    body["action"]["authorization_kind"] = "initial"
    assert validate_body(body) == []
    body["action"]["original_action_id"] = "d" * 64
    assert validate_body(body)


def test_the_card_reason_and_rail_do_not_exist_in_v1() -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body.update(decision="deny", reason_code="merchant_category_not_allowed")
    assert errors(body, V1["body"]) and validate_body(body)
    card = {**copy.deepcopy(CARD_BODY), "schema": "anumati.receipt/1"}
    assert errors(card, V1["body"]) and validate_body(card)
    old = {**copy.deepcopy(VECTOR_BODY), "schema": SCHEMA_V2}
    assert errors(old, DOC["body"]) and validate_body(old)


def test_a_changed_merchant_changes_the_receipt() -> None:
    r = seal(CARD_BODY)
    assert verify_leaf(r) == [] and body_of(r) == CARD_BODY
    r = copy.deepcopy(r)
    r["action"]["payee"] = "ANUMATI-M-0003"
    assert verify_leaf(r)
