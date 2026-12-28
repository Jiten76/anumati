"""The payment audit reads records other people write: a venue and a gateway. Whatever is in
them, it must give an answer that names the order, and never pass what it could not check.

Found 2026-12-28 by one attack through the whole stack (reference-stack, prodlab/whole): an
order that went around the gateway carried no id of ours, and the audit crashed on it."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from anumati.payment_audit import audit
from tests.test_decider_service import Service


@pytest.fixture(scope="module")
def paid(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Three real payments, decided by the real service, and the three records of them."""
    from anumati.decider import load_grants

    s = Service(tmp_path_factory.mktemp("audit"))
    try:
        s.start("authority")
        s.start("decider")
        for k in "abc":
            assert s.reason(k) == "ok"
    finally:
        for p in s.procs.values():
            p.kill()
            p.wait()
    receipts = s.logged()
    orders = [{"order_id": f"v-{i}", "client_order_id": r["action"]["action_id"], "market": "M", "side": "buy",
               "qty": 1, "cost_minor": 1_000} for i, r in enumerate(receipts)]
    lines = [{"outcome": "forwarded", "anumati": {"action_id": r["action"]["action_id"], "receipt_id": r["receipt_id"]}} for r in receipts]
    return {"log": Path(s.d / "r01.log").read_bytes(), "reg": load_grants(s.d / "grants"), "orders": orders, "lines": lines}


def check(paid: dict[str, Any], change: Any) -> dict[str, Any]:
    orders, lines = copy.deepcopy(paid["orders"]), copy.deepcopy(paid["lines"])
    change(orders, lines)
    report = audit(paid["log"], paid["reg"], orders, lines)
    json.dumps(report)
    return report


def test_three_payments_that_agree_pass(paid: dict[str, Any]) -> None:
    assert check(paid, lambda o, g: None)["pass"]


@pytest.mark.parametrize("cid", [None, "", 7, ["x"], {"a": 1}, "nobody"])
def test_an_order_without_an_id_of_ours_is_named(paid: dict[str, Any], cid: Any) -> None:
    report = check(paid, lambda o, g: o.append({**o[0], "order_id": "v-9", "client_order_id": cid}))
    assert not report["pass"]
    assert "v-9" in json.dumps(report["orders_without_proven_allow"])
    assert len(report["orders_the_gateway_did_not_log"]) == 1
    assert cid == "nobody" or "v-9" in report["orders_the_gateway_did_not_log"][0]


def test_an_order_with_no_id_field_at_all(paid: dict[str, Any]) -> None:
    report = check(paid, lambda o, g: o.append({"order_id": "v-9", "market": "M"}))
    assert report["orders_the_gateway_did_not_log"] == ["venue order v-9"] and not report["pass"]


@pytest.mark.parametrize("cost", [None, "1000", 1000.0, True, "missing"])
def test_a_cost_that_cannot_be_read_is_reported(paid: dict[str, Any], cost: Any) -> None:
    def change(o: list[dict[str, Any]], g: list[dict[str, Any]]) -> None:
        if cost == "missing":
            del o[1]["cost_minor"]
        else:
            o[1]["cost_minor"] = cost
    report = check(paid, change)
    assert not report["pass"]
    assert "v-1" in json.dumps(report["orders_without_proven_allow"])


def test_an_order_that_copies_the_id_of_a_real_one(paid: dict[str, Any]) -> None:
    report = check(paid, lambda o, g: o.append({**o[0], "order_id": "v-9"}))
    assert not report["pass"] and "v-9" in json.dumps(report["orders_without_proven_allow"])


@pytest.mark.parametrize("first", [True, False])
def test_two_lines_for_one_payment_are_both_compared(paid: dict[str, Any], first: bool) -> None:
    """The wrong one was missed when the right one came after it."""
    def change(o: list[dict[str, Any]], g: list[dict[str, Any]]) -> None:
        g.insert(0 if first else len(g), {"outcome": "forwarded", "anumati": {**g[0]["anumati"], "receipt_id": "another"}})
    report = check(paid, change)
    assert not report["pass"] and report["gateway_lines_without_that_receipt"] == [paid["orders"][0]["client_order_id"]]


def test_a_payment_the_gateway_sent_twice_is_named(paid: dict[str, Any]) -> None:
    """One order at the venue, two calls sent: the venue may have paid twice and shown one."""
    report = check(paid, lambda o, g: g.append(dict(g[0])))
    assert not report["pass"] and report["sent_more_than_once"] == [paid["orders"][0]["client_order_id"]]


def test_a_forwarded_line_with_no_receipt_in_it(paid: dict[str, Any]) -> None:
    def change(o: list[dict[str, Any]], g: list[dict[str, Any]]) -> None:
        g[0]["anumati"] = {"action_id": g[0]["anumati"]["action_id"]}
    assert not check(paid, change)["pass"]
