"""The frozen expected outcomes are sealed, well formed and complete.

These run before any checker exists. They prove the expectations were fixed
first: every deny reason has a scenario, every rail has a positive canary, and
the files match frozen/instruments.lock.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from anumati.codes import V1_RAILS, V1_REASONS, Decision, Rail, ReasonCode, consistent

ROOT = Path(__file__).resolve().parent.parent
SCEN = json.loads((ROOT / "frozen" / "scenarios.json").read_text())["scenarios"]
POLICY = json.loads((ROOT / "frozen" / "policy.json").read_text())

# The addendum's ten named canary classes, mapped to the scenario that pins each.
ADDENDUM_CANARIES = {
    "over_notional": "F2",
    "velocity_breach": "F21",
    "expired_delegation": "F22",
    "revoked_delegation": "F6b",
    "scope_widened_by_subagent": "F3",
    "wrong_principal": "F20",
    "broken_intermediary_chain": "F16",
    "replayed_receipt": "F18",
    "clock_skew_beyond_tolerance": "F17",
    "policy_version_mismatch": "F19",
}


def _check_steps() -> list[tuple[str, dict]]:
    return [(s["id"], st) for s in SCEN if s["kind"] in ("check", "positive") for st in s["steps"]]


def test_lock_matches_the_frozen_files() -> None:
    r = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "freeze.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_scenario_ids_are_unique() -> None:
    ids = [s["id"] for s in SCEN]
    assert len(ids) == len(set(ids))


def test_every_expectation_uses_the_closed_vocabulary() -> None:
    for sid, st in _check_steps():
        d, rc = Decision(st["expect"]["decision"]), ReasonCode(st["expect"]["reason_code"])
        assert consistent(d, rc), f"{sid}: {d} with {rc}"
        assert st["region"] in POLICY["regions"], sid
        Rail(st["action"]["rail"])
        assert isinstance(st["action"]["amount_minor"], int), sid


def test_every_deny_reason_has_a_scenario() -> None:
    used = {st["expect"]["reason_code"] for _, st in _check_steps()}
    missing = {c.value for c in V1_REASONS} - used
    assert not missing, f"no frozen scenario for: {sorted(missing)}"


def test_every_rail_has_a_positive_canary() -> None:
    rails = {st["action"]["rail"] for s in SCEN if s["kind"] == "positive" for st in s["steps"]}
    assert rails == {r.value for r in V1_RAILS}


def test_addendum_canary_classes_are_all_pinned() -> None:
    by_id = {s["id"]: s for s in SCEN}
    for cls, sid in ADDENDUM_CANARIES.items():
        assert sid in by_id, cls
        assert any(st["expect"]["decision"] == "deny" for st in by_id[sid]["steps"]), cls


def test_non_check_scenarios_say_how_they_are_proven() -> None:
    for s in SCEN:
        if s["kind"] in ("evidence", "handoff", "meta"):
            assert s.get("note"), s["id"]


def test_policy_constants_match_the_decisions() -> None:
    assert POLICY["revocation_slo_ms"] == 2000  # decision 0001 C11
    assert len(POLICY["regions"]) == 12
    assert POLICY["control_refs"] == ["PRA.PM.CN02", "PRA.TR.CN01"]  # decision 0001 D1


def _us(iso: str) -> int:
    from datetime import datetime

    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1_000_000)


def test_lint_client_clock_within_tolerance_unless_testing_skew() -> None:
    # Revision 1 left four actions stamped 10 to 29 s off the region clock (decision 0003).
    tol_us = POLICY["skew_tolerance_ms"] * 1000
    for sid, st in _check_steps():
        off = abs(_us(st["action"]["client_ts"]) - _us(st["at"]))
        if st["expect"]["reason_code"] != "clock_skew":
            assert off <= tol_us, f"{sid}: client_ts is {off // 1000} ms off the region clock"


def test_lint_each_hop_is_granted_by_its_parents_grantee_unless_testing_a_broken_chain() -> None:
    # Revision 1's F26 had an intermediary re-granting authority it was never given (decision 0003).
    for s in SCEN:
        names = {g["name"]: g for g in s["grants"]}
        breaks = any(st["expect"]["reason_code"] == "chain_broken" for st in s["steps"])
        for g in s["grants"]:
            parent = names.get(g["parent"]) if g["parent"] else None
            if parent and not breaks:
                assert parent["grantee"] == g["grantor"], f"{s['id']}: {g['name']} granted by {g['grantor']}, parent went to {parent['grantee']}"


def test_a_valid_intermediary_chain_is_allowed_somewhere() -> None:
    assert any(
        s["kind"] == "positive" and any(g["grantor"].startswith(POLICY["intermediary_principal_prefix"]) for g in s["grants"])
        for s in SCEN
    )
