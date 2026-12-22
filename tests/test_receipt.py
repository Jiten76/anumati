"""Receipt validation, sealing and leaf recomputation."""

from __future__ import annotations

import copy

import pytest
from vectors import VECTOR_BODY

from anumati.codes import Decision, ReasonCode, consistent
from anumati.receipt import ReceiptError, body_of, seal, validate_body, verify_leaf


def test_vector_body_is_valid_and_seals() -> None:
    assert validate_body(VECTOR_BODY) == []
    r = seal(VECTOR_BODY)
    assert r["receipt_id"] == r["leaf_hash"]
    assert r["root_ref"] is None
    assert body_of(r) == VECTOR_BODY
    assert verify_leaf(r) == []


def test_reason_codes_are_closed() -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body["decision"], body["reason_code"] = "deny", "other"
    assert any("closed enum" in p for p in validate_body(body))


@pytest.mark.parametrize("decision,reason", [("allow", "over_notional"), ("deny", "ok")])
def test_decision_and_reason_must_agree(decision: str, reason: str) -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body["decision"], body["reason_code"] = decision, reason
    assert any("cannot carry" in p for p in validate_body(body))


def test_only_ok_goes_with_allow() -> None:
    for code in ReasonCode:
        assert consistent(Decision.ALLOW, code) == (code is ReasonCode.OK)
        assert consistent(Decision.DENY, code) == (code is not ReasonCode.OK)


def test_unknown_and_missing_fields_are_problems() -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body["surprise"] = 1
    del body["region"]
    problems = validate_body(body)
    assert any("missing fields: region" in p for p in problems)
    assert any("unknown fields: surprise" in p for p in problems)


def test_one_scope_per_hop() -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body["scope_evaluated"] = body["scope_evaluated"][:1]
    assert any("one effective scope per hop" in p for p in validate_body(body))


def test_region_must_be_one_of_twelve() -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body["region"] = "r13"
    assert any("r01..r12" in p for p in validate_body(body))


def test_seal_refuses_an_invalid_body() -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body["action"]["amount_minor"] = 12.5
    with pytest.raises(ReceiptError):
        seal(body)


def test_any_body_edit_breaks_the_leaf() -> None:
    r = seal(VECTOR_BODY)
    r["action"] = {**r["action"], "amount_minor": 50001}
    assert verify_leaf(r)
