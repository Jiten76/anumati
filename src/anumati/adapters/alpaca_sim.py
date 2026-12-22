"""A simulated broker with the Alpaca paper API's shape, for offline tests and ``make alpaca``.

SIMULATED: this is not Alpaca and proves nothing about Alpaca. Modelled on
docs.alpaca.markets as read on 2026-12-21: POST /v2/orders returning the order
object, client_order_id up to 128 characters, the sub-penny tick rule, wash-trade
rejection (403) of an order opposite an open order in the same symbol, DELETE
returning 204, GET /v2/orders paged by time, fills under /v2/account/activities
paged by token, latest trade on the data host. Orders are accepted and never fill.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from anumati.adapters.alpaca import DATA_PREFIX, price_e4
from anumati.adapters.base import AdapterRefused

ASSETS = {"SPY": {"symbol": "SPY", "status": "active", "tradable": True, "fractionable": True, "shortable": True}}
LAST_TRADE = {"SPY": 600.12}
OPEN = ("new", "accepted", "pending_new", "partially_filled", "held")


class SimBroker:
    def __init__(self, start: datetime = datetime(2026, 12, 21, 15, 0, 5, tzinfo=UTC)) -> None:
        self.orders: list[dict[str, Any]] = []
        self.fills: list[dict[str, Any]] = []
        self.start = start
        self.requests = 0

    def _created(self) -> str:
        return (self.start + timedelta(microseconds=len(self.orders) + 1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def inject_order(self, symbol: str, side: str, qty: int, limit_price: str, client_order_id: str | None) -> dict[str, Any]:
        """An order placed on the account without going through the gateway (the bypass test)."""
        o = {"id": f"sim-{len(self.orders):04d}", "client_order_id": client_order_id, "symbol": symbol, "qty": str(qty),
             "side": side, "type": "limit", "time_in_force": "day", "limit_price": limit_price, "status": "accepted",
             "order_class": "simple", "filled_qty": "0", "created_at": self._created()}
        self.orders.append(o)
        return o

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        self.requests += 1
        query = query or {}
        if method == "GET" and path == "/v2/account":
            return 200, {"id": "sim-account-uuid", "account_number": "PA0SIM", "status": "ACTIVE", "trading_blocked": False,
                         "account_blocked": False, "currency": "USD", "cash": "100000", "buying_power": "200000"}
        if method == "GET" and path == "/v2/clock":
            return 200, {"timestamp": self.start.isoformat(), "is_open": False}
        if method == "GET" and path.startswith("/v2/assets/"):
            a = ASSETS.get(path.rsplit("/", 1)[1])
            return (200, a) if a else (404, {"code": 40410000, "message": "asset not found"})
        if method == "GET" and path.startswith(DATA_PREFIX + "/v2/stocks/") and path.endswith("/trades/latest"):
            sym = path.split("/")[3]
            if sym not in LAST_TRADE or query.get("feed") != "iex":
                return 400, {"message": "invalid request"}
            return 200, {"symbol": sym, "trade": {"t": self.start.isoformat(), "p": LAST_TRADE[sym], "s": 100, "x": "V"}}
        if method == "GET" and path == "/v2/orders":
            after = str(query.get("after", ""))
            rows = sorted((o for o in self.orders if o["created_at"] > after), key=lambda o: o["created_at"])
            return 200, rows[: int(query.get("limit", 50))]
        if method == "GET" and path == "/v2/account/activities":
            start = 0
            if query.get("page_token"):
                start = next(i for i, f in enumerate(self.fills) if f["id"] == query["page_token"]) + 1
            return 200, self.fills[start:start + int(query.get("page_size", 100))]
        if method == "POST" and path == "/v2/orders":
            return self._create(body or {})
        if method == "DELETE" and path.startswith("/v2/orders/"):
            oid = path.rsplit("/", 1)[1]
            for o in self.orders:
                if o["id"] == oid and o["status"] in OPEN:
                    o["status"] = "canceled"
                    return 204, None
            return 422, {"code": 42210000, "message": "order is not cancelable"}
        return 404, {"code": 40410000, "message": "not found"}

    def _create(self, b: Mapping[str, Any]) -> tuple[int, Any]:
        cid = b.get("client_order_id")
        if cid is not None and (not isinstance(cid, str) or len(cid) > 128):
            return 422, {"code": 42210000, "message": "client_order_id must be at most 128 characters"}
        if cid and any(o["client_order_id"] == cid for o in self.orders):
            return 422, {"code": 42210000, "message": "client_order_id must be unique"}
        if b.get("symbol") not in ASSETS:
            return 422, {"code": 42210000, "message": "asset not found"}
        try:
            price_e4(b.get("limit_price"))
        except AdapterRefused:
            return 422, {"code": 42210000, "message": "invalid limit_price"}
        if not re.match(r"^[1-9][0-9]*\Z", str(b.get("qty"))):
            return 422, {"code": 42210000, "message": "invalid qty"}
        opposite = "sell" if b.get("side") == "buy" else "buy"
        if any(o["symbol"] == b["symbol"] and o["side"] == opposite and o["status"] in OPEN for o in self.orders):
            return 403, {"code": 40310000, "message": "potential wash trade detected"}
        o = self.inject_order(b["symbol"], b["side"], int(b["qty"]), b["limit_price"], cid)
        o["time_in_force"] = b.get("time_in_force", "day")
        return 200, dict(o)
