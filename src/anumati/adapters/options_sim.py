"""A simulated broker for option orders, on top of the simulated equity broker.

SIMULATED: this is not Alpaca and proves nothing about Alpaca. Modelled on
docs.alpaca.markets as read on 2026-12-22: contracts with string multiplier and
size, whole contracts, day or gtc, position_intent checked against the account's
position, exercises shown under /v2/account/activities. The contracts, prices and
strikes are invented. Real exercise records reach the paper API only the next day;
here they appear at once.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date, timedelta
from typing import Any

from anumati.adapters import options as op
from anumati.adapters.alpaca_sim import SimBroker
from anumati.adapters.base import AdapterRefused


def contract(symbol: str, close: str = "10.00", **kw: Any) -> dict[str, Any]:
    c = op.parse_symbol(symbol)
    return {"id": f"sim-{symbol}", "symbol": symbol, "name": f"SIM {symbol}", "status": "active", "tradable": True,
            "expiration_date": c.expiry.isoformat(), "root_symbol": c.root, "underlying_symbol": c.root.rstrip("0123456789"), "type": c.kind,
            "style": "american", "strike_price": str(c.strike_e3 / 1000), "multiplier": "100", "size": "100", "close_price": close, **kw}


def symbol(root: str, expiry: date, kind: str, strike: int) -> str:
    return f"{root}{expiry:%y%m%d}{kind[0].upper()}{strike * 1000:08d}"


class SimOptionsBroker(SimBroker):
    def __init__(self) -> None:
        super().__init__()
        self.positions: list[dict[str, Any]] = []
        day = self.start.date()
        rows = [("SPY", days, kind, strike) for days in (3, 14, 30, 90) for kind in ("call", "put") for strike in (590, 600, 610)]
        rows += [("QQQ", 30, "call", 600)]
        self.contracts = {s: contract(s, close=f"{4 + abs(k - 600) / 10 + d / 10:.2f}")
                          for root, d, kind, k in rows for s in (symbol(root, day + timedelta(days=d), kind, k),)}

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None, body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        q = query or {}
        if method == "GET" and path == "/v2/account":
            st, acct = super().request(method, path, query, body)
            return st, {**acct, "options_approved_level": 2, "options_trading_level": 2, "options_buying_power": "100000"}
        if method == "GET" and path == op.CONTRACTS_PATH:
            self.requests += 1
            rows = [c for c in self.contracts.values() if c["underlying_symbol"] == q["underlying_symbols"] and c["type"] == q["type"]
                    and q["expiration_date_gte"] <= c["expiration_date"] <= q["expiration_date_lte"]
                    and float(q["strike_price_gte"]) <= float(c["strike_price"]) <= float(q["strike_price_lte"])]
            return 200, {"option_contracts": rows[: int(q["limit"])], "next_page_token": None}
        if method == "GET" and path == op.POSITIONS_PATH:
            self.requests += 1
            return 200, [dict(p) for p in self.positions]
        if method == "GET" and path == "/v2/account/activities":
            self.requests += 1
            kind = q.get("activity_types")
            return 200, [f for f in self.fills if f["activity_type"] == kind]
        return super().request(method, path, query, body)

    def _create(self, b: Mapping[str, Any]) -> tuple[int, Any]:
        cid = b.get("client_order_id")
        if not isinstance(cid, str) or len(cid) > 128 or any(o["client_order_id"] == cid for o in self.orders):
            return 422, {"code": 42210000, "message": "client_order_id must be unique and at most 128 characters"}
        if b.get("symbol") not in self.contracts:
            return 422, {"code": 42210000, "message": "asset not found"}
        if b.get("time_in_force") not in ("day", "gtc") or b.get("type") != "limit":
            return 422, {"code": 42210000, "message": "invalid order for options trading"}
        try:
            op.price_cents(b.get("limit_price"))
        except AdapterRefused:
            return 422, {"code": 42210000, "message": "invalid limit_price"}
        o = self.inject_option(str(b["symbol"]), str(b["position_intent"]), int(b["qty"]), str(b["limit_price"]), cid)
        return 200, dict(o)

    def inject_option(self, sym: str, intent: str, qty: int, price: str, cid: str | None) -> dict[str, Any]:
        o = self.inject_order(sym, op.INTENT_SIDE[intent], qty, price, cid)
        o |= {"position_intent": intent, "asset_class": "us_option"}
        return o

    def exercise(self, order: dict[str, Any]) -> None:
        """A bought call fills, is held to expiry in the money, and the broker exercises it."""
        c = op.parse_symbol(order["symbol"])
        n = int(order["qty"])
        order |= {"status": "filled", "filled_qty": order["qty"]}
        self.fills += [
            {"id": "sim-fill-0", "activity_type": "FILL", "order_id": order["id"], "symbol": c.symbol, "qty": order["qty"], "side": "buy", "price": order["limit_price"]},
            {"id": "sim-exc-0", "activity_type": "OPEXC", "symbol": c.symbol, "qty": str(-n), "description": "Option Exercise"},
        ]
        self.positions = [{"symbol": c.root, "asset_class": "us_equity", "side": "long", "qty": str(100 * n), "avg_entry_price": str(c.strike_e3 / 1000)}]
