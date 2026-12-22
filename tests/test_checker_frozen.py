"""The checker against the signed frozen expectations, plus purity and determinism."""

from __future__ import annotations

import copy

from anumati.check import Policy, check
from anumati.harness import _region_states, build_registry, iso_to_us, load_frozen, run_all, run_scenario
from anumati.ids import synthetic_action_id
from anumati.receipt import body_of, validate_body, verify_leaf


def test_every_frozen_step_matches() -> None:
    bad = [(o.scenario, o.step, o.expected, o.got, o.result.detail) for o in run_all() if not o.matches]
    assert not bad, bad


def test_every_decision_yields_a_valid_sealed_receipt() -> None:
    for o in run_all():
        assert validate_body(body_of(o.receipt)) == [], (o.scenario, o.step)
        assert verify_leaf(o.receipt) == [], (o.scenario, o.step)
        assert len(o.receipt["delegation_chain"]) == len(o.receipt["scope_evaluated"])


def test_runs_are_deterministic() -> None:
    a = [o.receipt["leaf_hash"] for o in run_all()]
    b = [o.receipt["leaf_hash"] for o in run_all()]
    assert a == b


def test_receipt_ids_are_content_derived() -> None:
    # Ids are unique within a scenario run, and identical inputs give identical ids:
    # F1, P1 and F18's first step are byte-identical decisions, so they share one id.
    by_scenario: dict[str, list[str]] = {}
    for o in run_all():
        by_scenario.setdefault(o.scenario, []).append(o.receipt["receipt_id"])
    for sid, ids in by_scenario.items():
        assert len(ids) == len(set(ids)), sid
    assert by_scenario["F1"][0] == by_scenario["P1"][0] == by_scenario["F18"][0]
    assert by_scenario["F1"][0] != by_scenario["F2"][0]


def test_check_does_not_change_region_state() -> None:
    policy_doc, scenarios = load_frozen()
    policy = Policy.from_frozen(policy_doc)
    for s in scenarios:
        if s["kind"] not in ("check", "positive"):
            continue
        reg, names = build_registry(s["grants"])
        states = _region_states(s, policy_doc, names, reg)
        st = s["steps"][0]
        state = states[st["region"]]
        now = iso_to_us(st["at"])
        if state.revocation_watermark_us < 0:
            state.revocation_watermark_us = now
        a = dict(st["action"])
        a["action_id"] = synthetic_action_id(a["action_id"])
        a["grant"] = names.get(a["grant"], "0" * 64)
        a["client_ts_us"] = iso_to_us(a.pop("client_ts"))
        before = copy.deepcopy(state)
        check(a, now, state, reg, policy)
        assert state == before, s["id"]


def test_partial_chain_is_recorded_on_a_broken_chain() -> None:
    policy_doc, scenarios = load_frozen()
    f16 = next(s for s in scenarios if s["id"] == "F16")
    (o,) = run_scenario(f16, policy_doc)
    assert o.receipt["decision"] == "deny"
    assert len(o.receipt["delegation_chain"]) == 1  # the agent grant; its parent is unknown


def test_no_allow_after_effective_time_in_frozen_corpus() -> None:
    # Decision 0002 / SPEC B8: across every frozen step, no allow lands at or after a
    # known revocation's effective time for any hop in its chain.
    policy_doc, scenarios = load_frozen()
    slo = policy_doc["revocation_slo_ms"] * 1000
    for s in scenarios:
        if s["kind"] not in ("check", "positive"):
            continue
        _, names = build_registry(s["grants"])
        revs = {names.get(rv["grant"]): iso_to_us(rv["issued_at"]) for cfg in s["region_state"].values() if isinstance(cfg, dict) for rv in cfg.get("revocations", [])}
        for o in run_scenario(s, policy_doc):
            if o.receipt["decision"] == "allow":
                t = o.receipt["decided_at"]["t_us"]
                for h in o.receipt["delegation_chain"]:
                    assert not (h in revs and revs[h] + slo <= t), (s["id"], o.step)
