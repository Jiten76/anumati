"""Receipt schema v1 is frozen (M6): its file is pinned, agrees with the code, and real receipts satisfy it.

The schema file is checked by a second, deliberately small validator written here
(a subset of JSON Schema: type, const, enum, pattern, required, properties,
additionalProperties, items, minimum, minLength). It shares no code with
``anumati.receipt.validate_body``, so the two implementations must agree.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from vectors import VECTOR_BODY

from anumati.codes import V1_RAILS, V1_REASONS, Decision
from anumati.harness import run_all
from anumati.ids import derive_action_id, synthetic_action_id
from anumati.receipt import (
    ACTION_OPTIONAL,
    ACTION_REQUIRED,
    BODY_FIELDS,
    DECIDED_AT_FIELDS,
    DERIVED_FIELDS,
    ROOT_REF_FIELDS,
    SCHEMA_ID,
    body_of,
    seal,
    validate_body,
)

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "schema" / "receipt-v1.json"
PIN = ROOT / "schema" / "receipt-v1.sha256"
DOC: dict[str, Any] = json.loads(FILE.read_text())


def _ok_type(v: Any, t: str) -> bool:
    return {
        "object": isinstance(v, dict), "array": isinstance(v, list), "string": isinstance(v, str),
        "integer": isinstance(v, int) and not isinstance(v, bool), "null": v is None,
    }[t]


def errors(v: Any, s: dict[str, Any], at: str = "$") -> list[str]:
    out: list[str] = []
    if "type" in s:
        ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_ok_type(v, t) for t in ts):
            return [f"{at}: type"]
        if v is None:
            return []
    if "const" in s and v != s["const"]:
        out.append(f"{at}: const")
    if "enum" in s and v not in s["enum"]:
        out.append(f"{at}: enum")
    if "pattern" in s and not (isinstance(v, str) and re.search(s["pattern"], v)):
        out.append(f"{at}: pattern")
    if "minLength" in s and isinstance(v, str) and len(v) < s["minLength"]:
        out.append(f"{at}: minLength")
    if "minimum" in s and isinstance(v, int) and v < s["minimum"]:
        out.append(f"{at}: minimum")
    if isinstance(v, dict):
        out += [f"{at}.{k}: required" for k in s.get("required", []) if k not in v]
        props = s.get("properties", {})
        if s.get("additionalProperties") is False:
            out += [f"{at}.{k}: additional" for k in v if k not in props]
        for k, sub in props.items():
            if k in v:
                out += errors(v[k], sub, f"{at}.{k}")
    if isinstance(v, list) and "items" in s:
        for i, x in enumerate(v):
            out += errors(x, s["items"], f"{at}[{i}]")
    return out


def test_schema_file_is_pinned() -> None:
    pinned = PIN.read_text().split()[0]
    assert hashlib.sha256(FILE.read_bytes()).hexdigest() == pinned, "schema v1 changed: that is v2, not an edit"


def test_schema_file_agrees_with_the_code() -> None:
    b = DOC["body"]
    assert DOC["$id"] == SCHEMA_ID == "anumati.receipt/1"
    assert b["properties"]["schema"]["const"] == SCHEMA_ID
    assert b["required"] == list(BODY_FIELDS) == list(b["properties"])
    a = b["properties"]["action"]
    assert a["required"] == list(ACTION_REQUIRED)
    assert list(a["properties"]) == list(ACTION_REQUIRED + ACTION_OPTIONAL)
    assert b["properties"]["decided_at"]["required"] == list(DECIDED_AT_FIELDS)
    assert b["properties"]["decision"]["enum"] == [d.value for d in Decision]
    assert b["properties"]["reason_code"]["enum"] == [r.value for r in V1_REASONS]
    assert a["properties"]["rail"]["enum"] == [r.value for r in V1_RAILS]
    assert DOC["derived_fields"] == list(DERIVED_FIELDS)
    assert DOC["root_ref"]["required"] == list(ROOT_REF_FIELDS)


def test_known_answer_vector_satisfies_v1() -> None:
    assert errors(VECTOR_BODY, DOC["body"]) == []
    assert validate_body(VECTOR_BODY) == []
    assert seal(VECTOR_BODY)["receipt_id"] == DOC["known_answer"]["leaf_hash"]


def test_every_frozen_scenario_receipt_satisfies_v1() -> None:
    outcomes = run_all()
    assert outcomes
    for o in outcomes:
        assert errors(body_of(o.receipt), DOC["body"]) == [], o.scenario
        assert errors(o.receipt["root_ref"], DOC["root_ref"]) == []


@pytest.mark.parametrize("bad_id", ["a1", "A" * 64, "a" * 63, "g" * 64, "0x" + "a" * 62, 7])
def test_both_validators_refuse_a_non_hex_action_id(bad_id: Any) -> None:
    body = copy.deepcopy(VECTOR_BODY)
    body["action"]["action_id"] = bad_id
    assert errors(body, DOC["body"]), bad_id
    assert any("action_id" in p for p in validate_body(body)), bad_id


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(schema="anumati.receipt/0"),
    lambda b: b.update(extra=1),
    lambda b: b.pop("region"),
    lambda b: b.update(reason_code="nope"),
    lambda b: b["action"].update(rail="card"),
    lambda b: b["action"].update(amount_minor=-1),
    lambda b: b.update(principal_ref="X" * 64),
])
def test_both_validators_refuse_the_same_bad_bodies(mutate: Any) -> None:
    body = copy.deepcopy(VECTOR_BODY)
    mutate(body)
    assert errors(body, DOC["body"])
    assert validate_body(body)


def test_ids_are_derived_and_label_equality_is_kept() -> None:
    assert synthetic_action_id("a1") == synthetic_action_id("a1") != synthetic_action_id("a2")
    assert derive_action_id("agent:x", "k") != derive_action_id("agent:y", "k")
    assert re.fullmatch("[0-9a-f]{64}", synthetic_action_id("a1"))
