"""Decision 0025: a signed limit is enforced or refused, never ignored. The full run is `make silent-limits`."""

from __future__ import annotations

import ast
import copy
import pickle
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from anumati import limits as L
from anumati import silent_limits as X
from anumati.grants import GRANT_FIELDS, GrantRefused, Registry, harness_private_key, sign_grant
from anumati.handoff import _dims
from anumati.review import most_in_total, request_problems
from anumati.review_html import Pages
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
    with pytest.raises(GrantRefused, match=r"symbols.*Use instruments") as e:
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
            if p.name == "grants.py":
                continue
            grants = lambda x: isinstance(x, ast.Attribute) and x.attr == "grants"  # noqa: E731
            if isinstance(n, ast.Assign | ast.AugAssign | ast.AnnAssign):
                assert not grants(n.value), (p.name, n.lineno, "another name for a registry's grants")
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    assert not grants(t) and not (isinstance(t, ast.Subscript) and grants(t.value)), (p.name, n.lineno)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and grants(n.func.value):
                # append: a list of grants to send, not a registry
                assert n.func.attr in ("get", "items", "values", "keys", "append"), (p.name, n.lineno, n.func.attr)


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
    assert more(open_, listed) == {"capability_grant": {"ach.payee_allowlist=any"}} and more(listed, open_) == {} == more(listed, listed)


def test_loading_keeps_what_was_there() -> None:
    reg, key = Registry(), harness_private_key(X.HUMAN)
    h = reg.add(sign_grant({**X.dollars(["order"]), **HEAD}, key))
    bad = X.sign_anyway({**X.edit(X.dollars(["order"]), "limits", "daily_cap_minor", to=1), **HEAD, "nonce": "m"}, key)
    with pytest.raises(GrantRefused, match="daily_cap_minor"):
        reg.add(bad)
    assert list(reg.grants) == [h]
    late = sign_grant({**X.dollars(["order"]), **HEAD, "nonce": "late"}, key)
    late.body["limits"]["daily_cap_minor"] = 1
    with pytest.raises(GrantRefused, match="daily_cap_minor"):
        reg.add(late)


@pytest.mark.parametrize(("rail", "key", "use"), [("order", "symbols", "instruments"), ("ach", "payees", "payee_allowlist"), ("wallet_spend", "currency", "assets"), ("card", "currency", "currencies"),
                                                 ("order", "payees", None), ("ach", "symbols", None)])
def test_the_advice_names_a_rule_that_kind_of_payment_has(rail: str, key: str, use: str | None) -> None:
    (p,) = L.grant_problems({**X.edit(X.dollars([rail]), "scope", rail, key, to=["x"]), **HEAD})
    assert (f"Use {use} for that." if use else "Take it out.") in p.text


def test_a_kind_of_payment_cannot_be_named_like_the_whole_grant() -> None:
    for name in ("*", "", "the whole grant"):
        b = X.edit(X.edit(X.dollars(["order"]), "rails", to=["order", name]), "scope", name, to={"venues": ["sim"]})
        assert not name or _allowed(b, X.payment(b, "order")), name


def test_the_page_does_not_promise_what_the_checker_denies() -> None:
    order = X.dollars(["order"])
    events = X.edit(X.edit(order, "scope", "order", "instrument_classes", to=["event_contract"]), "scope", "order", "market_caps_minor", to={"RAIN": 5_000})
    for b in (X.edit(order, "scope", "order", "instruments", to=[]), X.edit(order, "scope", "order", "venues", to=[]), X.edit(events, "scope", "order", "instruments", to=["VTI"])):
        assert most_in_total({**b, **HEAD}) == 0
    assert most_in_total({**order, **HEAD}) == 100_000 and most_in_total({**events, **HEAD}) == 5_000
    assert request_problems({**X.edit(order, "scope", "order", to={}), **HEAD}, X.HUMAN, X.NOW, {})


def test_the_page_says_when_a_payee_list_is_not_the_whole_answer() -> None:
    page = Pages(SimpleNamespace(weaken=None), "")  # type: ignore[arg-type]
    card = X.dollars(["card"])
    assert "and any merchant" not in page.facts({**card, **HEAD}) and "and any merchant" in page.facts({**X.edit(card, "scope", "card", "any_merchant_categories", to=["5942"]), **HEAD})
    named_any = X.edit(X.dollars(["ach"]), "scope", "ach", "payee_allowlist", to=["any"])
    assert "No list: any is allowed" in page.facts({**X.dollars(["ach"]), **HEAD}) and "No list" not in page.facts({**named_any, **HEAD})


def test_a_region_survives_a_refused_grant_and_a_malformed_call(tmp_path: Path) -> None:
    """The real region loop, in a thread: what it will not take is reported, and the next good call is answered."""
    import multiprocessing
    import threading
    import time

    from anumati import regions as R
    good, bad = ({**b, **HEAD, "nonce": n, "not_before_us": 0, "expires_us": L.LARGEST - 1} for b, n in ((X.dollars(["order"]), "g"), (X.edit(X.dollars(["order"]), "limits", "daily_cap_minor", to=1), "b")))
    key = harness_private_key(X.HUMAN)
    g, b = sign_grant(good, key), X.sign_anyway(bad, key)
    here, there = multiprocessing.Pipe()
    t0 = time.monotonic_ns()
    t = threading.Thread(target=R.region_main, args=("r01", there, t0, [b, g], {X.HUMAN: key.public_key().public_bytes_raw()}, X.DOC, "watermark", str(tmp_path / "log")), daemon=True)
    t.start()
    assert here.poll(20) and here.recv()[0] == "ready"

    def call(n: int, **change: object) -> dict[str, Any]:
        return {**X.payment(X.dollars(["order"]), "order"), "action_id": X.synthetic_action_id(f"loop-{n}"), "by": "agent:a0", "grant": g.grant_hash, "principal_account": X.HUMAN,
                "client_ts_us": R.harness_clock(t0), "policy_version": X.POLICY.version, **change}
    for m in (("grant", b, {}), ("check", call(1, amount_minor=-1)), ("check", call(2, quantity=-5)), ("check", call(3, market=["VTI"])), ("check", call(4)), ("stop",)):
        here.send(m)
    assert here.poll(20)
    done = here.recv()[2]
    t.join(5)
    assert len(done["refused"]) == 5 and [r["decision"] for r in done["receipts"]] == ["allow"]


def test_nothing_the_caller_sends_is_ignored() -> None:
    b = X.dollars(["order", "ach", "card"])
    for rail, change in (("order", {"symbol": "GME"}), ("ach", {"account_number": "999"}), ("card", {"note": "x"}), ("order", {"market": ["VTI"]}), ("ach", {"payee": {"a": 1}}),
                         ("order", {"quantity": -5}), ("order", {"client_ts_us": float("nan")}), ("order", {"client_ts_us": "now"}), ("order", {"by": ["agent:a0"]})):
        with pytest.raises(ValueError, match=next(iter(change))):
            _allowed(b, X.payment(b, rail, **change))
    for rail, gone in (("card", "merchant_country"), ("card", "currency"), ("order", "currency"), ("ach", "currency")):
        ask = X.payment(b, rail)
        del ask[gone]
        with pytest.raises(ValueError, match=gone):
            _allowed(b, ask)
