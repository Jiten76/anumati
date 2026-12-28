"""Options on Alpaca paper (M9, decision 0013): buy calls and puts to open, nothing else.

Same host, orders endpoint and boundary as the equity adapter (``alpaca.py``).
What differs is what a grant can mean. The premium is the most a bought option
can lose, but one held to expiry in the money is exercised automatically, and
that spends strike x 100. So the gateway holds the human's option rules (which
underlyings, how many days to expiry) and a catalog of contracts read from the
broker. A contract outside them gets an instrument class of its own, which no
grant lists, so the checker denies it and the receipt says why.

Afterwards the broker's orders, fills, positions and exercise records are all
read. An exercise, a short option, shares that appeared, or more contracts than
were proven bought is money moved without an allow.

Broker facts were read from docs.alpaca.markets on 2026-12-22 (docs/environments.md).
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from anumati.adapters import alpaca as a
from anumati.adapters.base import AdapterRefused, Clock, Gateway, Transport, reconcile_records
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry

CONTRACTS_PATH = "/v2/options/contracts"
POSITIONS_PATH = "/v2/positions"
MULTIPLIER = 100
ORDER_FIELDS = {"symbol", "qty", "side", "type", "time_in_force", "limit_price", "position_intent"}
TIME_IN_FORCE = {"day", "gtc"}
INTENT_SIDE = {"buy_to_open": "buy", "sell_to_open": "sell", "sell_to_close": "sell"}
EXERCISE_TYPES = ("OPEXC", "OPASN", "OPEXP")
ACCOUNT_KEEP = (*a.ACCOUNT_KEEP, "options_approved_level", "options_trading_level", "options_buying_power")

LONG = "us_option"
SHORT = "us_option_short"
TOO_SOON = "us_option_expires_too_soon"
TOO_LATE = "us_option_expires_too_late"
UNLISTED = "us_option_unlisted_underlying"
UNKNOWN = "us_option_unknown_contract"
NONSTANDARD = "us_option_nonstandard"

_OCC = re.compile(r"^([A-Z]{1,6}[0-9]?)([0-9]{6})([CP])([0-9]{8})\Z")
_PRICE = re.compile(r"^[0-9]{1,6}(?:\.[0-9]{1,2})?\Z")


@dataclass(frozen=True)
class Contract:
    """What the symbol itself says."""

    symbol: str
    root: str
    expiry: date
    kind: str  # "call" or "put"
    strike_e3: int  # dollars x 1,000

    @property
    def strike_notional_minor(self) -> int:
        """Strike x 100 shares, in cents: what one exercise moves."""
        return self.strike_e3 * MULTIPLIER // 10


def parse_symbol(symbol: Any) -> Contract:
    m = _OCC.match(symbol) if isinstance(symbol, str) else None
    if not m:
        raise AdapterRefused("bad_symbol", "symbol must be an OCC option symbol, such as AAPL250620C00100000")
    try:
        expiry = datetime.strptime("20" + m.group(2), "%Y%m%d").date()
    except ValueError:
        raise AdapterRefused("bad_symbol", "the symbol's expiry is not a date") from None
    if int(m.group(4)) == 0:
        raise AdapterRefused("bad_symbol", "the symbol's strike is zero")
    return Contract(symbol, m.group(1), expiry, "call" if m.group(3) == "C" else "put", int(m.group(4)))


@dataclass(frozen=True)
class OptionRules:
    """The human's limits on which contracts may be opened, and the contracts the broker says exist."""

    underlyings: frozenset[str]
    min_days: int
    max_days: int
    catalog: Mapping[str, Mapping[str, Any]]

    def __post_init__(self) -> None:
        if not 1 <= self.min_days <= self.max_days:
            raise ValueError("need 1 <= min_days <= max_days")

    def classify(self, c: Contract, today: date) -> str:
        listed = self.catalog.get(c.symbol)
        if (listed["underlying_symbol"] if listed else c.root) not in self.underlyings:
            return UNLISTED
        if listed is None or listed.get("status") != "active" or listed.get("tradable") is not True:
            return UNKNOWN
        if not _standard(c, listed):
            return NONSTANDARD
        days = (c.expiry - today).days
        return TOO_SOON if days < self.min_days else TOO_LATE if days > self.max_days else LONG

    def last_safe_day(self, c: Contract) -> str:
        """The last day this contract could still be opened. After it, close it or watch it: it may be exercised."""
        return (c.expiry - timedelta(days=self.min_days)).isoformat()


def _standard(c: Contract, listed: Mapping[str, Any]) -> bool:
    """100 shares, multiplier 100, and the broker's record agreeing with the symbol."""
    try:
        return (float(listed["multiplier"]) == MULTIPLIER and float(listed["size"]) == MULTIPLIER and c.root == listed["underlying_symbol"]
                and listed["expiration_date"] == c.expiry.isoformat() and listed["type"] == c.kind and round(float(listed["strike_price"]) * 1000) == c.strike_e3)
    except (KeyError, TypeError, ValueError):
        return False


def price_cents(price: Any) -> int:
    if not isinstance(price, str) or not _PRICE.match(price):
        raise AdapterRefused("bad_price", "limit_price must be a decimal string with at most 2 decimals")
    whole, _, frac = price.partition(".")
    cents = int(whole) * 100 + int(frac.ljust(2, "0") or 0)
    if cents <= 0:
        raise AdapterRefused("bad_price", "limit_price must be above zero")
    return cents


def premium_minor(quantity: int, cents_per_share: int) -> int:
    return quantity * cents_per_share * MULTIPLIER


def to_action(order: Mapping[str, Any], rules: OptionRules | None, today: date) -> dict[str, Any]:
    """The action fields Anumati decides on. ``rules=None`` is a broken gateway, for the harness only."""
    extra = sorted(set(order) - ORDER_FIELDS)
    if extra:
        raise AdapterRefused("unsupported_field", f"fields not accepted: {extra}")
    missing = sorted(ORDER_FIELDS - set(order))
    if missing:
        raise AdapterRefused("missing_field", f"fields missing: {missing}")
    if order["type"] != "limit":
        raise AdapterRefused("unsupported_order_type", "limit orders only: any other type has no premium bound before it executes")
    if order["time_in_force"] not in TIME_IN_FORCE:
        raise AdapterRefused("unsupported_time_in_force", f"time_in_force must be one of {sorted(TIME_IN_FORCE)}")
    intent = order["position_intent"]
    if not isinstance(intent, str) or intent not in INTENT_SIDE or INTENT_SIDE[intent] != order["side"]:
        raise AdapterRefused("bad_position_intent", f"position_intent must be one of {sorted(INTENT_SIDE)} and agree with side")
    if not isinstance(order["qty"], str) or not re.match(r"^[1-9][0-9]{0,4}\Z", order["qty"]):
        raise AdapterRefused("bad_qty", "qty must be a whole number of contracts as a string")
    contract, cents, q = parse_symbol(order["symbol"]), price_cents(order["limit_price"]), int(order["qty"])
    amount = premium_minor(q, cents)
    if intent == "sell_to_open":
        cls, amount = SHORT, q * contract.strike_notional_minor
    else:
        cls = rules.classify(contract, today) if rules else LONG
    return {"rail": "order", "venue": a.VENUE, "instrument_class": cls, "market": contract.symbol, "side": order["side"],
            "quantity": q, "currency": "USD", "amount_minor": amount}


def redact_response(path: str, value: Any) -> Any:
    if path == "/v2/account" and isinstance(value, dict):
        return {k: value[k] for k in ACCOUNT_KEEP if k in value}
    return a.redact_response(path, value)


class OptionsGateway(Gateway):
    """Days to expiry are counted from the gateway's own clock, in UTC, at every order."""

    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry, policy: Policy,
                 policy_doc: Mapping[str, Any], rules: OptionRules | None, forward_denies: bool = False) -> None:
        def mapped(order: Mapping[str, Any]) -> dict[str, Any]:
            return to_action(order, rules, datetime.fromtimestamp(clock.now_us() / 1e6, UTC).date())

        super().__init__(transport, clock, log, state, registry, policy, policy_doc, mapped, a.forward, forward_denies)


# ---------------------------------------------------------------- the broker's records

def list_contracts(transport: Transport, underlying: str, kind: str, first: date, last: date, low: int, high: int, limit: int = 100) -> list[dict[str, Any]]:
    """Active contracts of one kind expiring in a window, with strikes between two whole-dollar bounds."""
    st, resp = transport.request("GET", CONTRACTS_PATH, {
        "underlying_symbols": underlying, "type": kind, "status": "active", "expiration_date_gte": first.isoformat(),
        "expiration_date_lte": last.isoformat(), "strike_price_gte": str(low), "strike_price_lte": str(high), "limit": limit})
    if st != 200 or not isinstance(resp, dict) or not isinstance(resp.get("option_contracts"), list):
        raise RuntimeError(f"GET {CONTRACTS_PATH} returned HTTP {st}")
    return list(resp["option_contracts"])


def list_activities(transport: Transport, kind: str, after_s: int) -> list[dict[str, Any]]:
    st, resp = transport.request("GET", "/v2/account/activities", {"activity_types": kind, "after": a.iso_s(after_s), "direction": "asc", "page_size": 100})
    if st != 200 or not isinstance(resp, list) or len(resp) >= 100:
        raise RuntimeError(f"GET /v2/account/activities ({kind}) returned HTTP {st} or a full page")
    return resp


def list_positions(transport: Transport) -> list[dict[str, Any]]:
    st, resp = transport.request("GET", POSITIONS_PATH)
    if st != 200 or not isinstance(resp, list):
        raise RuntimeError(f"GET {POSITIONS_PATH} returned HTTP {st}")
    return resp


def judge(o: Mapping[str, Any], act: Mapping[str, Any]) -> tuple[list[str], bool]:
    """The broker's order record against the allow receipt it claims."""
    problems: list[str] = []
    if o.get("symbol") != act["market"]:
        problems.append("contract differs from the receipt's market")
    if a._whole(str(o.get("qty"))) != act["quantity"]:
        problems.append("qty differs from the receipt's quantity")
    if o.get("side") != act["side"]:
        problems.append("side differs from the receipt's side")
    if o.get("position_intent") not in ("buy_to_open", "sell_to_close"):
        problems.append("the broker's record does not say buy_to_open or sell_to_close")
    if o.get("type") != "limit" or o.get("order_class") not in (None, "", "simple") or o.get("legs"):
        problems.append("not a simple limit order")
    try:
        price = str(o.get("limit_price"))
        worth = a.price_e4(price) * act["quantity"] * MULTIPLIER
        if worth > act["amount_minor"] * 100:
            problems.append("limit price risks more than the receipt's amount")
        elif act["side"] == "sell" and math.ceil(worth / 100) < act["amount_minor"]:
            problems.append("limit price sells for less than the receipt's amount")
    except AdapterRefused:
        problems.append("limit price unreadable")
    return problems, False


def reconcile(orders: list[dict[str, Any]], activities: list[dict[str, Any]], positions: list[dict[str, Any]],
              proven: Mapping[str, dict[str, Any]], forwarded_ids: set[str]) -> dict[str, Any]:
    """Orders and fills as for equities, then what options add: positions and exercises."""
    fills = [x for x in activities if x.get("activity_type") not in EXERCISE_TYPES]
    events = [x for x in activities if x.get("activity_type") in EXERCISE_TYPES]
    rec = reconcile_records(orders, fills, proven, forwarded_ids, judge, order_id_key="id", reader=a.READER)
    bought: dict[str, int] = {}
    used: set[str] = set()  # a receipt covers one order, so it explains one purchase
    for o in orders:
        cid = str(o.get("client_order_id"))
        r = proven.get(cid)
        if cid not in used and r is not None and r["action"]["side"] == "buy" and not judge(o, r["action"])[0]:
            used.add(cid)
            bought[str(o["symbol"])] = bought.get(str(o["symbol"]), 0) + int(r["action"]["quantity"])
    bad_positions = []
    for p in positions:
        qty, sym = a._whole(str(p.get("qty"))), str(p.get("symbol"))
        why = None
        if p.get("asset_class") != "us_option":
            why = "not an option: shares arrive this way when a call is exercised"
        elif p.get("side") != "long" or qty is None or qty < 0:
            why = "a short option position"
        elif qty > bought.get(sym, 0):
            why = f"{qty} held, {bought.get(sym, 0)} proven bought"
        if why:
            bad_positions.append({"symbol": sym, "qty": p.get("qty"), "problem": why})
    # an option that expires worthless moves no money; an exercise or assignment does
    moved = [{"id": e.get("id"), "type": e["activity_type"], "symbol": e.get("symbol")} for e in events if e["activity_type"] != "OPEXP"]
    rec |= {"positions": len(positions), "positions_without_proven_allow": bad_positions, "expired_worthless": len(events) - len(moved),
            "exercises_without_proven_allow": moved}
    rec["executed_without_proven_allow"] += len(bad_positions) + len(moved)
    return rec
