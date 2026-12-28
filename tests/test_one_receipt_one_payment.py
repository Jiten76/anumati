"""One allow receipt covers one payment. A second record under the same receipt is money nobody allowed.

An outside review (2026-12-27) sent two orders with one receipt through the shared matching rules and got
"0 without a proven allow": the matches were counted in a set, so the second one vanished.
"""

from __future__ import annotations

from typing import Any

import pytest

from anumati.adapters import alpaca, increase, kalshi, options, withdraw, x402
from anumati.adapters.base import reconcile_records

A1 = "a" * 64


def _ok(o: Any, a: Any) -> tuple[list[str], bool]:
    return [], False


def _order(oid: str | None, cid: str = A1, **kw: Any) -> dict[str, Any]:
    return {"order_id": oid, "client_order_id": cid, **kw}


def _rec(orders: list[dict[str, Any]], fills: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return reconcile_records(orders, fills or [], {A1: {"action": {}}}, {A1}, _ok)


def test_the_reported_case_two_orders_and_two_fills_on_one_receipt() -> None:
    rec = _rec([_order("X1"), _order("X2")], [{"fill_id": "f1", "order_id": "X1"}, {"fill_id": "f2", "order_id": "X2"}])
    assert rec["orders_matched_to_proven_allow"] == 1
    assert [(o["order_id"], o["problems"]) for o in rec["orders_without_proven_allow"]] == [("X2", ["a second order for one receipt; order X1 used it"])]
    assert rec["fills_without_proven_allow"] == ["f2"]
    assert rec["executed_without_proven_allow"] == 2


def test_every_extra_order_is_counted() -> None:
    assert _rec([_order(f"X{i}") for i in range(5)])["executed_without_proven_allow"] == 4


def test_the_same_record_listed_twice_is_one_order() -> None:
    """A venue's pages can overlap. An identical record is the same order; one that differs is not."""
    assert _rec([_order("X1"), _order("X1")])["executed_without_proven_allow"] == 0
    assert _rec([_order("X1", at=1), _order("X1", at=2)])["executed_without_proven_allow"] == 1


def test_two_records_without_an_order_id_are_never_taken_for_one() -> None:
    assert _rec([_order(None), _order(None)])["executed_without_proven_allow"] == 1


def test_an_order_that_differs_from_its_receipt_does_not_use_it_up() -> None:
    def judge(o: Any, a: Any) -> tuple[list[str], bool]:
        return (["amount differs"] if o.get("bad") else []), False

    rec = reconcile_records([_order("X1", bad=True), _order("X2")], [], {A1: {"action": {}}}, {A1}, judge)
    assert [o["order_id"] for o in rec["orders_without_proven_allow"]] == ["X1"] and rec["orders_matched_to_proven_allow"] == 1


PAYEE = "0x" + "11" * 20
VENUES: dict[str, tuple[Any, dict[str, Any], dict[str, Any], str]] = {
    "alpaca": (alpaca.reconcile, {"market": "SPY", "quantity": 1, "side": "buy", "amount_minor": 51_000},
               {"symbol": "SPY", "qty": "1", "side": "buy", "type": "limit", "limit_price": "5.10"}, "id"),
    "kalshi": (kalshi.reconcile, {"market": "M", "quantity": 1, "side": "buy", "amount_minor": 100},
               {"ticker": "M", "book_side": "bid", "outcome_side": "yes", "yes_price_dollars": "0.5000", "initial_count_fp": "1.00"}, "order_id"),
    "increase": (increase.reconcile, {"rail": "ach", "venue": increase.VENUE, "direction": "credit", "payee": "ext", "amount_minor": 100},
                 {"amount": 100, "external_account_id": "ext"}, "id"),
    "x402": (x402.reconcile, {"rail": "wallet_spend", "venue": x402.VENUE, "payee": PAYEE, "amount_minor": 100, "currency": "USDC"},
             {"to": PAYEE, "value": 100}, "id"),
    "withdraw": (withdraw.reconcile, {"rail": "wallet_spend", "venue": withdraw.VENUE, "amount_minor": 100, "currency": "USDC",
                                      "payee": f"{x402.NETWORK}:{withdraw.evm.checksum(PAYEE)}"}, {"to": PAYEE, "value": 100}, "id"),
}


@pytest.mark.parametrize("venue", VENUES)
def test_each_venue_reports_a_double_payment(venue: str) -> None:
    reconcile, action, record, key = VENUES[venue]
    one = {**record, "client_order_id": A1, key: "p1"}
    two = {**one, key: "p2"}
    proven = {A1: {"action": action}}
    assert reconcile([one], [], proven, {A1})["executed_without_proven_allow"] == 0
    assert reconcile([one, two], [], proven, {A1})["executed_without_proven_allow"] == 1


def test_a_second_option_order_does_not_explain_a_second_contract_held() -> None:
    order = {"id": "o1", "client_order_id": A1, "symbol": "SPY270120C00600000", "qty": "1", "side": "buy", "type": "limit",
             "limit_price": "5.10", "position_intent": "buy_to_open", "order_class": "simple"}
    proven = {A1: {"action": {"market": order["symbol"], "quantity": 1, "side": "buy", "amount_minor": 51_000}}}
    held = {"symbol": order["symbol"], "asset_class": "us_option", "side": "long", "qty": "2"}
    rec = options.reconcile([order, {**order, "id": "o2"}], [], [held], proven, {A1})
    assert [p["problem"] for p in rec["positions_without_proven_allow"]] == ["2 held, 1 proven bought"]
    assert rec["executed_without_proven_allow"] == 2  # the second order and what it bought
