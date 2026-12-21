"""The gateway contract file is what the real checker produces now, and its rules hold."""

from __future__ import annotations

import hashlib
import json
import re

from anumati import contract as C
from anumati.receipt import verify_leaf


def test_committed_contract_matches_the_checker() -> None:
    data = C.render(C.build())
    assert C.OUT.read_bytes() == data, "run: PYTHONPATH=src python3 -m anumati.contract, and tell the gateway the new hash"
    assert C.OUT.with_suffix(".sha256").read_text().split()[0] == hashlib.sha256(data).hexdigest()


def test_action_id_hides_principal_and_key() -> None:
    a = C.derive_action_id("agent:gw-bot1", "k-001")
    assert re.fullmatch(r"[0-9a-f]{64}", a)
    assert a != C.derive_action_id("agent:gw-bot2", "k-001")  # one agent cannot replay another's key
    assert "gw-bot1" not in a and "k-001" not in a


def test_non_bmp_key_is_hashed_over_its_surrogate_pair() -> None:
    expect = hashlib.sha256(C.ACTION_ID_CONTEXT + b'{"key":"k-\\ud83d\\ude00","principal":"agent:gw-bot1"}').hexdigest()
    assert C.derive_action_id("agent:gw-bot1", "k-\U0001F600") == expect
    assert len(json.loads(C.OUT.read_text())["action_id"]["vectors"]) == 4


def test_cases_are_sealed_receipts_with_the_rules_they_claim() -> None:
    doc = json.loads(C.OUT.read_text())
    by = {c["name"]: c for c in doc["cases"]}
    for c in doc["cases"]:
        assert verify_leaf(c["receipt"]) == []
        assert c["expect"] == {"decision": c["receipt"]["decision"], "reason_code": c["receipt"]["reason_code"]}
        assert c["action"]["action_id"] == C.derive_action_id(c["action"]["by"], c["idempotency_key"])
    assert by["retry_same_key_after_allow"]["expect"]["reason_code"] == "replayed"
    assert by["retry_same_key_after_deny"]["expect"]["reason_code"] == "replayed"
    assert by["new_key_same_intent_is_a_new_decision"]["expect"]["decision"] == "allow"
    assert by["retry_lost_answer_after_restart"]["expect"]["reason_code"] == "replayed"
    assert "Recovered 15 records" in by["new_call_after_restart_before_feed"]["rule"]
    assert by["deny_null_grant"]["action"]["grant"] is None
