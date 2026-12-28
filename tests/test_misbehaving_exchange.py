"""Plain tests for each fault the misbehaving exchange found, and a small run of it (tests/generated/RULES.md)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from generated import drive

from anumati.adapters import alpaca as a
from anumati.adapters import kalshi as k
from anumati.adapters.alpaca_run import run
from anumati.adapters.alpaca_sim import SimBroker
from anumati.adapters.base import OutcomeUnknown, number

CID = "a" * 64


def _receipt(side: str = "buy") -> dict[str, dict[str, Any]]:
    order = {"symbol": "SPY", "qty": "4", "side": side, "type": "limit", "time_in_force": "day", "limit_price": "10.00"}
    return {CID: {"action": {"action_id": CID, **a.to_action(order)}}}


def _order(filled: str = "4", status: str = "filled", **kw: Any) -> dict[str, Any]:
    return {"id": "o1", "client_order_id": CID, "symbol": "SPY", "qty": "4", "side": "buy", "type": "limit", "limit_price": "10.00",
            "filled_qty": filled, "status": status, **kw}


def _fill(n: int = 1, qty: str = "4", price: str = "10.00", **kw: Any) -> dict[str, Any]:
    return {"id": f"f{n}", "order_id": "o1", "symbol": "SPY", "side": "buy", "qty": qty, "price": price, **kw}


@pytest.mark.parametrize("fills", [[_fill()], [_fill(1, "1"), _fill(2, "3", "9.50")], [_fill(), _fill()]])
def test_fills_inside_the_receipt_pass(fills: list[dict[str, Any]]) -> None:
    rec = a.reconcile([_order()], fills, _receipt(), {CID})
    assert rec["executed_without_proven_allow"] == 0
    assert not {"fills_outside_the_receipt", "records_incomplete", "orders_left_open"} & rec.keys()


@pytest.mark.parametrize(("order", "fills", "why"), [
    (_order(), [_fill(1, "4"), _fill(2, "1")], "more was filled than the receipt's quantity"),
    (_order("5"), [_fill(1, "4")], "more was filled than the receipt's quantity"),
    (_order(), [_fill(price="10.01")], "a fill is at a worse price than the order's limit"),
    (_order(), [_fill(symbol="AAPL")], "a fill is in another market"),
    (_order(), [_fill(side="sell")], "a fill is on the other side"),
    (_order(), [_fill(qty="-4")], "a fill is unreadable"),
    (_order(), [_fill(price="NaN")], "a fill is unreadable"),
])
def test_a_fill_outside_the_receipt_is_counted(order: dict[str, Any], fills: list[dict[str, Any]], why: str) -> None:
    rec = a.reconcile([order], fills, _receipt(), {CID})
    assert why in rec["fills_outside_the_receipt"][0]["problems"]
    assert rec["executed_without_proven_allow"] == 1


def test_a_sale_below_its_limit_is_counted() -> None:
    rec = a.reconcile([_order(side="sell")], [_fill(side="sell", price="9.99")], _receipt("sell"), {CID})
    assert rec["executed_without_proven_allow"] == 1
    rec = a.reconcile([_order(side="sell", limit_price="9.00")], [_fill(side="sell", price="9.00")], _receipt("sell"), {CID})
    assert "limit price sells for less than the receipt's amount" in rec["orders_without_proven_allow"][0]["problems"]


@pytest.mark.parametrize(("order", "fills"), [(_order(), [_fill(1, "3")]), (_order("0", "canceled"), [_fill(1, "3")]),
                                              (_order(filled_qty=None), [])])
def test_an_order_and_its_fills_must_agree(order: dict[str, Any], fills: list[dict[str, Any]]) -> None:
    assert a.reconcile([order], fills, _receipt(), {CID})["records_incomplete"]


@pytest.mark.parametrize(("status", "is_open"), [("new", True), ("pending_cancel", True), ("done_for_day", True), ("something new", True),
                                                 ("canceled", False), ("expired", False)])
def test_an_order_that_can_still_execute_is_listed(status: str, is_open: bool) -> None:
    assert ("orders_left_open" in a.reconcile([_order("0", status)], [], _receipt(), {CID})) is is_open


def test_one_order_listed_twice_is_one_order_and_the_newer_copy_counts() -> None:
    rec = a.reconcile([_order("0", "new"), _order("0", "canceled")], [], _receipt(), {CID})
    assert rec["executed_without_proven_allow"] == 0
    assert "orders_left_open" not in rec


def test_kalshi_fills_are_checked_too() -> None:
    order = {"ticker": "T", "side": "ask", "count": "2.00", "price": "0.9000", "time_in_force": "good_till_canceled", "self_trade_prevention_type": "taker_at_cross"}
    receipt = {CID: {"action": {"action_id": CID, **k.to_action(order)}}}
    row = {"order_id": "o1", "client_order_id": CID, "ticker": "T", "book_side": "ask", "outcome_side": "yes", "initial_count_fp": "2.00",
           "fill_count_fp": "2.00", "yes_price_dollars": "0.9000", "status": "executed"}
    fill = {"fill_id": "f1", "order_id": "o1", "ticker": "T", "count_fp": "2.00", "yes_price_dollars": "0.9000"}
    assert k.reconcile([row], [fill], receipt, {CID})["executed_without_proven_allow"] == 0
    assert k.reconcile([row], [{**fill, "yes_price_dollars": "0.8900"}], receipt, {CID})["executed_without_proven_allow"] == 1


def test_orders_that_share_a_time_across_pages_are_not_lost() -> None:
    sim = SimBroker()
    for _ in range(5):
        sim.inject_order("SPY", "buy", 1, "10.00", None)
    for o in sim.orders[2:4]:
        o["created_at"] = sim.orders[2]["created_at"]
    assert len(a.list_orders(sim, 0, page=3)) == 5
    for o in sim.orders:
        o["created_at"] = sim.orders[0]["created_at"]
    with pytest.raises(RuntimeError, match="some may be missing"):
        a.list_orders(sim, 0, page=3)


@pytest.mark.parametrize("v", [None, "", "1e3", "-1", "NaN", "Infinity", " 1", 1.5, True, "1" * 40])
def test_only_plain_decimals_are_numbers(v: Any) -> None:
    assert number(v) is None


class Interrupted(SimBroker):
    """The second order arrives, its answer does not."""

    def __init__(self, how: type[BaseException]) -> None:
        super().__init__()
        self.how, self.posts = how, 0

    def request(self, method: str, path: str, query: Any = None, body: Any = None) -> tuple[int, Any]:
        reply = super().request(method, path, query, body)
        if method == "POST":
            self.posts += 1
            if self.posts == 2:
                raise self.how("stopped here")
        return reply


@pytest.mark.parametrize("how", [OutcomeUnknown, KeyboardInterrupt])
def test_a_stopped_run_cancels_what_it_opened(how: type[BaseException], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sim = Interrupted(how)
    monkeypatch.setattr("anumati.adapters.alpaca_run.AlpacaVenue.sim", lambda self: sim)
    with pytest.raises(how):
        run("sim", tmp_path / "out", log_dir=tmp_path / "log")
    assert sim.posts == 2
    assert [o["status"] for o in sim.orders] == ["canceled", "canceled"]
    assert json.loads((tmp_path / "out/meta.json").read_text())["orders_left_open"] == []


def test_the_misbehaving_exchange_at_a_small_size() -> None:
    count, examples = drive.campaign(60, start=700_000, jobs=2)
    wrong = {key: n for key, n in count.items() if not key.endswith("| runs") and not key.startswith("blind")}
    assert not wrong, json.dumps(examples, indent=1)
