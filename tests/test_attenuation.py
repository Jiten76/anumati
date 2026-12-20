"""Attenuation properties (SPEC A2, A7). The full 100,000-chain run is `make attenuation`,
part of `make verify`; here a smaller seeded run plus checks on the oracles themselves."""

from __future__ import annotations

import ast
import copy
import importlib.util
import inspect
import random
from pathlib import Path

import pytest

from anumati.harness import load_frozen, run_scenario

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("attenuation_tool", ROOT / "tools" / "attenuation.py")
A = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(A)


def test_properties_hold_on_a_seeded_sample() -> None:
    st, viol = A.run_range(0, 4000, seed=7)
    assert not viol, viol[:5]
    assert st["allow"] > 300 and sum(v for k, v in st.items() if k.startswith("widened_")) > 600


def test_every_widening_kind_is_generated() -> None:
    st, _ = A.run_range(0, 4000, seed=11)
    assert {k[len("widened_"):] for k in st if k.startswith("widened_")} == set(A.MUTATIONS)


def test_oracles_do_not_use_the_field_rule() -> None:
    for fn in (A.admits, A.semantic_witness, A._contexts, A._total, A._max_single, A._count_in):
        assert "widenings" not in inspect.getsource(fn), fn.__name__
    tree = ast.parse((ROOT / "tools" / "attenuation.py").read_text())
    imported = {(n.module, a.name) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert ("anumati.scope", "widenings") in imported  # only as the thing under test
    assert not any(m == "anumati.scope" and name != "widenings" for m, name in imported)


def test_semantic_oracle_finds_planted_widenings() -> None:
    r = random.Random(3)
    found, tried = 0, 0
    for _ in range(400):
        p = A.root_grant(r)
        p["not_before_us"], p["expires_us"] = A.NOW - 3600 * A.S, A.NOW + 3600 * A.S
        c = copy.deepcopy(p)
        assert A.semantic_witness(c, p) is None  # identical grants: nothing extra
        if A.widen(r, c, p) is not None:
            tried += 1
            found += A.semantic_witness(c, p) is not None
    assert tried > 300 and found / tried > 0.5


def test_admits_follows_the_spec_text() -> None:
    g = {"rails": ["order"], "scope": {"order": {"venues": ["v"], "instrument_classes": ["us_equity"], "sides": ["buy"], "market_caps_minor": {"M": 50}}},
         "limits": {"notional_cap_minor": 100, "per_action_cap_minor": 80, "velocity": {"max_actions": 1, "per_seconds": 60}},
         "region_shares_minor": {"r01": 90}, "not_before_us": 0, "expires_us": 10}
    a = {"rail": "order", "venue": "v", "instrument_class": "us_equity", "side": "buy", "amount_minor": 50, "currency": "USD", "market": "M"}
    assert A.admits(g, a, "r01", 5)
    for edit, region, t in ((dict(amount_minor=51), "r01", 5), (dict(side="sell"), "r01", 5), (dict(venue="w"), "r01", 5), ({}, "r02", 5), ({}, "r01", 10), ({}, "r01", -1)):
        assert not A.admits(g, {**a, **edit}, region, t), (edit, region, t)


_POLICY, _SCEN = load_frozen()


@pytest.mark.xfail(strict=True, reason="decision 0005 (proposed): per-market caps can be skipped; strict, so a fix flips this to a failure that asks for the marker to go")
def test_a6_event_contract_must_name_a_capped_market() -> None:
    f15 = next(s for s in _SCEN if s["id"] == "F15")
    for edit in (lambda a: a.pop("market"), lambda a: a.__setitem__("market", "MKT-Z")):
        s = copy.deepcopy(f15)
        edit(s["steps"][-1]["action"])
        assert run_scenario(s, _POLICY)[-1].got[0] == "deny"
