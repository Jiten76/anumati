"""Decision 0026: a card payee list that narrows nothing is refused. Expected results: expectations/card-payee-list.json."""

from __future__ import annotations

import copy
import json
from itertools import combinations, product
from typing import Any

import pytest

from anumati import limits as L
from anumati import silent_limits as X
from anumati.grants import GrantRefused, harness_private_key, sign_grant
from anumati.harness import ROOT

EXP = json.loads((ROOT / "expectations" / "card-payee-list.json").read_text())
OPEN, NAMED_ONLY, OTHER, NEVER = "5942", "5943", "5944", "7995"
HEAD = {"grantor": X.HUMAN, "grantee": "agent:a0", "parent": None, "nonce": "n"}
PLAIN = X.dollars(["card", "order"])  # only to write payments from


def card(granted: list[str], open_: list[str], payees: list[str] | None, rails: tuple[str, ...] = ("card",)) -> dict[str, Any]:
    b = copy.deepcopy(X.dollars(list(rails)))
    b["scope"]["card"] |= {"merchant_categories": granted, "any_merchant_categories": open_, "payee_allowlist": payees}
    if payees is None:
        del b["scope"]["card"]["payee_allowlist"]
    return b


def buys(bodies: list[dict[str, Any]], merchants: tuple[str, ...] = ("m-1", "m-2", "m-3"), categories: tuple[str, ...] = (OPEN, NAMED_ONLY, OTHER, NEVER)) -> set[tuple[str, str]]:
    """What the checker allows, past signing and loading."""
    w = X.World()
    hashes = [X.plant_grant(w.reg, g) for _, g in w.bodies(bodies, "buys")]
    return {(m, c) for m, c in product(merchants, categories) if w.ask(hashes[-1], len(bodies), X.payment(PLAIN, "card", payee=m, merchant_category=c)).allowed}


def accepted(body: dict[str, Any]) -> bool:
    try:
        sign_grant({**body, **HEAD}, harness_private_key(X.HUMAN))
    except GrantRefused:
        return False
    return True


def test_a_list_that_narrows_nothing_is_refused_and_says_why() -> None:
    """L01"""
    body = {**card([OPEN], [OPEN], ["m-1"]), **HEAD}
    with pytest.raises(GrantRefused, match=r"payee_allowlist.*any_merchant_categories.*Take the payee_allowlist out"):
        sign_grant(body, harness_private_key(X.HUMAN))
    w = X.World()
    with pytest.raises(GrantRefused, match="payee_allowlist"):
        w.reg.add(X.sign_anyway(body, harness_private_key(X.HUMAN)))


@pytest.mark.parametrize(("open_", "payees", "allowed"), [
    ([OPEN], ["m-1"], {("m-1", OPEN), ("m-2", OPEN), ("m-1", NAMED_ONLY)}),  # L02
    ([OPEN, NAMED_ONLY], [], {(m, c) for m in ("m-1", "m-2") for c in (OPEN, NAMED_ONLY)}),  # L03
    ([OPEN, NAMED_ONLY], None, {(m, c) for m in ("m-1", "m-2") for c in (OPEN, NAMED_ONLY)}),  # L03
    ([], ["m-1"], {("m-1", OPEN), ("m-1", NAMED_ONLY)}),  # L04
])
def test_every_other_card_grant_works_as_before(open_: list[str], payees: list[str] | None, allowed: set[tuple[str, str]]) -> None:
    b = card([OPEN, NAMED_ONLY], open_, payees)
    assert accepted(b) and buys([b], ("m-1", "m-2")) == allowed


@pytest.mark.parametrize("above", [False, True])
def test_the_backstop_stops_card_payments_only(above: bool) -> None:
    """L05"""
    bad, fine = card([OPEN], [OPEN], ["m-1"], ("card", "order")), card([OPEN], [OPEN], [], ("card", "order"))
    chain = [bad, fine] if above else [bad]
    w = X.World()
    hashes = [X.plant_grant(w.reg, g) for _, g in w.bodies(chain, "stop")]
    res = w.ask(hashes[-1], len(chain), X.payment(PLAIN, "card", payee="m-1"))
    assert not res.allowed and res.reason.value == "scope_not_granted"
    assert w.ask(hashes[-1], len(chain), X.payment(PLAIN, "order")).allowed


def test_an_agent_may_pass_on_only_the_open_category() -> None:
    """L06"""
    parent = card([OPEN, NAMED_ONLY], [OPEN], ["m-1"])
    for payees in (None, []):
        child = card([OPEN], [OPEN], payees)
        assert accepted(child) and buys([parent, child], ("m-1", "m-2")) == {("m-1", OPEN), ("m-2", OPEN)}


def subsets(xs: tuple[str, ...]) -> list[list[str]]:
    return [list(c) for n in range(len(xs) + 1) for c in combinations(xs, n)]


def wrong(small: list[tuple[dict[str, Any], bool]]) -> int:
    return sum(accepted(b) == pointless for b, pointless in small)


@pytest.fixture(scope="module")
def small() -> list[tuple[dict[str, Any], bool]]:
    """All 512 grants, each with whether its list is pointless: names are listed, a category is granted, and the checker decides the same without the list."""
    out = []
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(L, "list_narrows_nothing", lambda _: False)  # ask what the payment rules do, not what the backstop does
        for granted, open_, payees in product(subsets((OPEN, NAMED_ONLY, OTHER)), subsets((OPEN, NAMED_ONLY, OTHER, NEVER)), subsets(("m-1", "m-2"))):
            b = card(granted, open_, payees)
            out.append((b, bool(payees and granted) and buys([b]) == buys([card(granted, open_, [])])))
    return out


def test_every_small_card_grant(small: list[tuple[dict[str, Any], bool]]) -> None:
    want = EXP["every_small_grant"]
    assert wrong(small) == 0
    assert (sum(p for _, p in small), sum(not p for _, p in small)) == (want["refused"], want["accepted"])


@pytest.mark.parametrize("rule", [lambda _: False, lambda c: bool(c.get("payee_allowlist") and set(c["merchant_categories"]) & set(c["any_merchant_categories"]))], ids=["L-B1", "L-B2"])
def test_a_broken_rule_is_caught(rule: Any, small: list[tuple[dict[str, Any], bool]], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(L, "list_narrows_nothing", rule)
    assert wrong(small) > 0
