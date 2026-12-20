"""The narrowing rule, field by field (SPEC A2; Pramana PRA.PM.CN02 AR01)."""

from __future__ import annotations

import copy
from typing import Any

from anumati.scope import widenings

PARENT: dict[str, Any] = {
    "rails": ["order", "wallet_spend"],
    "scope": {
        "order": {"instrument_classes": ["us_equity", "event_contract"], "sides": ["buy", "sell"], "venues": ["sim"], "market_caps_minor": {"M1": 1000}},
        "wallet_spend": {"assets": ["USDC"], "payee_allowlist": ["0xa", "0xb"], "venues": ["x"]},
    },
    "limits": {"notional_cap_minor": 1000, "per_action_cap_minor": 100, "velocity": {"max_actions": 10, "per_seconds": 60}},
    "region_shares_minor": {"r01": 600, "r02": 400},
    "not_before_us": 100,
    "expires_us": 200,
}


def child(**changes: Any) -> dict[str, Any]:
    c = copy.deepcopy(PARENT)
    for path, value in changes.items():
        node = c
        parts = path.split("__")
        for p in parts[:-1]:
            node = node[p]
        node[parts[-1]] = value
    return c


def test_identical_child_narrows() -> None:
    assert widenings(child(), PARENT) == []


def test_strictly_narrower_child_narrows() -> None:
    c = child(rails=["order"], limits__per_action_cap_minor=50, region_shares_minor={"r01": 100}, not_before_us=150, expires_us=180)
    c["scope"]["order"]["sides"] = ["buy"]
    assert widenings(c, PARENT) == []


def test_each_single_widening_is_caught() -> None:
    cases = {
        "rails": child(rails=["order", "wallet_spend", "ach"]),
        "scope.order.sides": child(scope__order__sides=["buy", "sell", "short"]),
        "scope.wallet_spend.payee_allowlist": child(scope__wallet_spend__payee_allowlist=["0xa", "0xc"]),
        "limits.notional_cap_minor": child(limits__notional_cap_minor=1001),
        "limits.per_action_cap_minor": child(limits__per_action_cap_minor=101),
        "limits.velocity.max_actions": child(limits__velocity__max_actions=11),
        "limits.velocity.per_seconds": child(limits__velocity__per_seconds=59),
        "region_shares_minor.r02": child(region_shares_minor={"r01": 600, "r02": 401}),
        "not_before_us": child(not_before_us=99),
        "expires_us": child(expires_us=201),
    }
    for expected, c in cases.items():
        assert widenings(c, PARENT) == [expected], expected


def test_market_caps_are_an_allowlist() -> None:
    # Decision 0005: a child may cap only markets its parent caps, at or below the parent's value.
    assert widenings(child(scope__order__market_caps_minor={}), PARENT) == []  # dropping a market narrows
    assert widenings(child(scope__order__market_caps_minor={"M1": 999}), PARENT) == []
    assert widenings(child(scope__order__market_caps_minor={"M1": 1001}), PARENT) == ["scope.order.market_caps_minor.M1"]
    assert widenings(child(scope__order__market_caps_minor={"M1": 1000, "M2": 5}), PARENT) == ["scope.order.market_caps_minor.M2"]


def test_new_region_share_widens() -> None:
    assert widenings(child(region_shares_minor={"r01": 600, "r02": 400, "r03": 1}), PARENT) == ["region_shares_minor.r03"]
