"""Decision 0025: a signed limit is enforced or refused, never ignored. The full run is `make silent-limits`."""

from __future__ import annotations

import ast
import copy
import pickle
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from anumati import limits as L
from anumati import silent_limits as X
from anumati.grants import GRANT_FIELDS, GrantRefused, Registry, harness_private_key, sign_grant
from anumati.handoff import _dims
from anumati.review import request_problems
from anumati.scope import widenings

ROOT = Path(__file__).resolve().parents[1]
HEAD = {"grantor": X.HUMAN, "grantee": "agent:a0", "parent": None, "nonce": "n"}


def test_a_sample_with_every_written_case() -> None:
    c, failed = X.part(0, 600, 7, None)
    assert X.wrong(c, failed) == [] and all(c[k] for k in X.REACHED)


@pytest.mark.parametrize("weaken", sorted(X.BROKEN))
def test_each_broken_checker_is_caught(weaken: str) -> None:
    assert X.wrong(*X.part(0, 150, 7, weaken))


def test_the_run_covers_what_was_frozen() -> None:
    assert set(X.EXPECTED["broken_checkers_must_be_caught"]) == set(X.BROKEN)
    named = {x["id"] for k in ("signing_and_loading", "payments") for x in X.EXPECTED[k]}
    assert set(X.written_cases()) == named
    assert all(isinstance(Counter()[k], int) for k in X.ZERO) and len(X.ZERO) == 6


def test_the_table_of_rules_matches_the_one_written_from_the_spec() -> None:
    assert {r: set(k) for r, k in L.KNOWN.items()} == X.ENFORCED and set(L.FIELDS) == set(GRANT_FIELDS)


def test_every_rule_in_the_table_is_read_by_the_checker() -> None:
    """A rule added to the table and forgotten in check.py would be ignored again. Taking a value out of each rule must deny the payment."""
    for rail in X.ENFORCED:
        base = X.dollars([rail])
        if rail == "order":
            base["scope"]["order"] |= {"instruments": ["VTI", "RAIN"], "currencies": ["USD"], "instrument_classes": ["event_contract"], "market_caps_minor": {"RAIN": 5_000}}
        if rail == "ach":
            base["scope"]["ach"] |= {"payee_allowlist": ["acct-1"], "currencies": ["USD"]}
        ask = X.payment(base, rail, **({"instrument_class": "event_contract", "market": "RAIN"} if rail == "order" else {}))
        if rail == "card":
            base["scope"]["card"] |= {"payee_allowlist": [], "any_merchant_categories": ["5942"]}
        for key in (None, *sorted(X.ENFORCED[rail])):
            b = copy.deepcopy(base)
            if rail == "card" and key == "payee_allowlist":
                b["scope"]["card"] |= {"any_merchant_categories": [], "payee_allowlist": ["acct-1"]}
                assert _allowed(b, ask)  # on the list
            if key is not None:
                b["scope"][rail][key] = {} if key == L.CAPS else []
            assert _allowed(b, ask) is (key is None), (rail, key)


def _allowed(b: dict[str, Any], ask: dict[str, Any]) -> bool:
    w = X.World()
    (_, g), = w.bodies([b], "one")
    return w.ask(X.plant_grant(w.reg, g), 1, ask).allowed


def test_a_refusal_names_the_limit_and_what_to_use_instead_and_crosses_processes() -> None:
    b = X.edit(X.dollars(["order"]), "scope", "order", "symbols", to=["VTI"]) | HEAD
    with pytest.raises(GrantRefused, match=r"symbols.*use instruments") as e:
        sign_grant(b, harness_private_key(X.HUMAN))
    again = pickle.loads(pickle.dumps(e.value))
    assert str(again) == str(e.value) and again.problems == e.value.problems


def test_only_test_code_can_go_around_the_refusal() -> None:
    """``sign_anyway``, ``plant_grant`` and ``load_anyway`` are for tests. No adapter, page, log or gateway code may use them or write to a registry directly."""
    allowed = {"harness.py", "silent_limits.py", "region_limits.py"}
    for p in (ROOT / "src" / "anumati").rglob("*.py"):
        if p.name in allowed:
            continue
        for n in ast.walk(ast.parse(p.read_text())):
            name = n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else n.name if isinstance(n, ast.alias) else ""
            assert name not in ("sign_anyway", "plant_grant", "load_anyway"), (p.name, name)
            if isinstance(n, ast.Assign) and p.name != "grants.py":
                assert not any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute) and t.value.attr == "grants" for t in n.targets), p.name


def test_leaving_out_the_currency_under_a_euro_grant_widens() -> None:
    euro, plain = X.dollars(["order"], "EUR"), X.dollars(["order"])
    assert widenings(plain, euro) == ["scope.order.currencies"] == widenings(euro, plain)
    assert widenings(X.edit(plain, "scope", "order", "currencies", to=["USD"]), plain) == [] == widenings(plain, X.edit(plain, "scope", "order", "currencies", to=["USD"]))


def test_the_page_offers_what_signing_accepts() -> None:
    mixed = X.signing_cases()["S07"][0][0]
    lists = X.edit(X.edit(X.dollars(["order", "ach"]), "scope", "ach", "payee_allowlist", to=["acct-1"]), "scope", "order", "instruments", to=["VTI"])
    for b in (mixed, lists, X.dollars(["order"], "EUR"), X.dollars(["card"], "EUR")):
        sign_grant({**b, **HEAD}, harness_private_key(X.HUMAN))
        assert request_problems({**b, **HEAD}, X.HUMAN, X.NOW, {}) == []


def test_yukti_sees_a_dropped_list_and_not_an_added_one() -> None:
    open_, listed = X.dollars(["ach", "order"]), X.edit(X.dollars(["ach", "order"]), "scope", "ach", "payee_allowlist", to=["acct-1"])
    more = lambda c, p: {k: set(v) - set(_dims(p)[k]) for k, v in _dims(c, p).items() if set(v) - set(_dims(p)[k])}  # noqa: E731
    assert more(open_, listed) == {"capability_grant": {"ach.payee_allowlist:any"}} and more(listed, open_) == {} == more(listed, listed)


def test_loading_keeps_what_was_there() -> None:
    reg, key = Registry(), harness_private_key(X.HUMAN)
    h = reg.add(sign_grant({**X.dollars(["order"]), **HEAD}, key))
    bad = X.sign_anyway({**X.edit(X.dollars(["order"]), "limits", "daily_cap_minor", to=1), **HEAD, "nonce": "m"}, key)
    with pytest.raises(GrantRefused, match="daily_cap_minor"):
        reg.add(bad)
    assert list(reg.grants) == [h]
