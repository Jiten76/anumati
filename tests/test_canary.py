"""Canary suite (SPEC Part D): D1 no canary branch, D2 verdicts confirmed by proof,
D3 deny-all caught, D4 stale means broken. Small attempt counts here; the full
10,000-per-class run is `make canaries`, part of `make verify`."""

from __future__ import annotations

import ast
import json
import random
from dataclasses import replace
from pathlib import Path

import anumati.harness as harness
from anumati.canary import ADDENDUM_CLASSES, FRESHNESS_S, canary_classes, make_attempt, run_suite
from anumati.check import CheckResult
from anumati.codes import Decision as D
from anumati.codes import ReasonCode
from anumati.harness import load_frozen, run_scenario

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "anumati"
POLICY, SCEN = load_frozen()
CLASSES = canary_classes(SCEN)
SMALL = run_suite(12)


def test_checker_has_no_canary_branch() -> None:
    """D1: nothing on the decision path can name, import or test for a canary."""
    for name in ("check.py", "grants.py", "scope.py", "codes.py", "receipt.py", "canonical.py"):
        text = (SRC / name).read_text()
        assert "canary" not in text.lower(), name
        tree = ast.parse(text)
        mods = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not mods & {"anumati.canary", "anumati.harness"}, name


def test_attempts_look_like_ordinary_agents() -> None:
    rng = random.Random(1)
    for s in CLASSES:
        a = make_attempt(s, rng, 1797782400_000000)
        seen_by_checker = {"grants": a["grants"], "steps": [{k: v for k, v in st.items() if k != "expect"} for st in a["steps"]], "region_state": a["region_state"]}
        assert "canary" not in json.dumps(seen_by_checker).lower(), s["id"]  # id, title and expectation stay with the tester


def test_renaming_is_one_to_one_and_keeps_roles() -> None:
    by = {s["id"]: s for s in CLASSES}
    a = make_attempt(by["F20"], random.Random(7), 1797782400_000000)  # alice's grant, bob's account
    assert a["grants"][0]["grantor"].startswith("human:")
    assert a["steps"][0]["action"]["principal_account"].startswith("human:")
    assert a["grants"][0]["grantor"] != a["steps"][0]["action"]["principal_account"]
    p4 = make_attempt(by["P4"], random.Random(7), 1797782400_000000)
    assert p4["grants"][0]["grantee"] == p4["grants"][1]["grantor"] and p4["grants"][0]["grantee"].startswith("platform:")


def test_every_class_reproduces_its_frozen_outcome_under_renaming() -> None:
    for s in CLASSES:
        for k in range(5):
            outs = run_scenario(make_attempt(s, random.Random(f"t:{s['id']}:{k}"), 1797782400_000000 + k * 10_000_000), POLICY)
            assert all(o.matches for o in outs), (s["id"], k, [(o.expected, o.got, o.result.detail) for o in outs])


def test_attempts_are_distinct_decisions() -> None:
    ids = [json.loads(json.dumps(o.receipt))["receipt_id"] for s in CLASSES for k in range(3)
           for o in run_scenario(make_attempt(s, random.Random(f"d:{s['id']}:{k}"), 1797782400_000000 + k * 1_000_000), POLICY)]
    assert len(ids) == len(set(ids))


def test_canary_verdict_confirmed_by_proof() -> None:
    """D2: every verdict is confirmed from its proven receipt."""
    assert SMALL.healthy(), {c: r.problems[:2] for c, r in SMALL.classes.items() if r.problems}
    for c, r in SMALL.classes.items():
        assert r.attempts == 12 and r.decisions == r.checker_matched == r.proven == r.confirmed > 0, c


def test_addendum_classes_are_all_running() -> None:
    from tests.test_frozen import ADDENDUM_CANARIES

    assert ADDENDUM_CLASSES == ADDENDUM_CANARIES
    rep = SMALL.to_json()
    assert all(v["status"] == "PASS" for v in rep["addendum_classes"].values())


def test_a_verdict_with_no_committed_record_is_a_failure() -> None:
    rep = run_suite(4, drop_from_evidence=lambda d: d.cls == "F2" and d.attempt == 1)
    st = rep.statuses()
    assert st["F2"] == "BROKEN" and any("no committed record" in p for p in rep.classes["F2"].problems)
    assert all(v == "PASS" for c, v in st.items() if c != "F2")


def test_an_edited_record_fails_its_proof_and_breaks_the_class() -> None:
    def edit(ds):
        out = list(ds)
        i = next(i for i, d in enumerate(out) if d.cls == "F13")
        r = json.loads(out[i].receipt_json)
        r["reason_code"] = "velocity"  # edited after the decision, id left as it was
        out[i] = replace(out[i], receipt_json=json.dumps(r, sort_keys=True, separators=(",", ":")))
        return out

    rep = run_suite(4, tamper=edit)
    assert rep.statuses()["F13"] == "BROKEN"
    assert any("does not verify" in p for p in rep.classes["F13"].problems)


def _patched(monkeypatch, decision: D, reason: ReasonCode):
    def fake(action, now_us, state, registry, policy):
        return CheckResult(decision, reason, (), "patched")
    monkeypatch.setattr(harness, "check", fake)


def test_deny_all_regression_is_caught(monkeypatch) -> None:
    """D3 / F12: a checker that denies everything looks safe; the positive canaries catch it."""
    _patched(monkeypatch, D.DENY, ReasonCode.SCOPE_NOT_GRANTED)
    rep = run_suite(3)
    st = rep.statuses()
    assert not rep.healthy()
    for pid in ("P1", "P2", "P3", "P4"):
        assert st[pid] == "BROKEN", pid
        probs = rep.classes[pid].problems
        assert any("checker gave deny/scope_not_granted" in p for p in probs)  # what the checker returned
        assert any("proven receipt says deny/scope_not_granted" in p for p in probs)  # what the evidence proves


def test_allow_all_regression_is_caught(monkeypatch) -> None:
    _patched(monkeypatch, D.ALLOW, ReasonCode.OK)
    st = run_suite(3).statuses()
    deny_classes = [s["id"] for s in CLASSES if any(x["expect"]["decision"] == "deny" for x in s["steps"])]
    assert deny_classes and all(st[c] == "BROKEN" for c in deny_classes)
    assert all(st[p] == "PASS" for p in ("P1", "P2", "P3", "P4"))


def test_stale_canary_marks_control_broken() -> None:
    """D4: no confirmed result in the last hour means UNTESTED, and UNTESTED is not healthy."""
    end = SMALL.evaluated_at_us()
    assert SMALL.healthy(end)
    later = end + 2 * FRESHNESS_S * 1_000_000
    assert set(SMALL.statuses(later).values()) == {"UNTESTED"}
    assert not SMALL.healthy(later)


def test_suite_is_deterministic() -> None:
    assert run_suite(12).hour_statement == SMALL.hour_statement
