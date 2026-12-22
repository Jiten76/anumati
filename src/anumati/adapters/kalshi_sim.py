"""A simulated exchange with the Kalshi demo API's shape, for offline tests and ``make kalshi``.

SIMULATED: this is not Kalshi and proves nothing about Kalshi. It lets the
adapter, the recording, the replay and the reconciliation run with no network and
no keys, so ``make verify`` exercises them on every run. Behaviour is modelled on
docs.kalshi.com as read on 2026-12-21: V2 create at /portfolio/events/orders,
client_order_id up to 64 characters of letters, digits and _-:+=/, dollar-string
prices on a grid, fixed-point counts, cursor pagination. Orders rest and never
fill unless ``fill_all`` is set.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_CID = re.compile(r"^[A-Za-z0-9_\-:+=/]{1,64}\Z")

MARKETS: list[dict[str, Any]] = [
    {"ticker": "SIMEVT-26DEC31-A", "status": "active", "yes_bid_dollars": "0.4200", "yes_ask_dollars": "0.4500",
     "price_ranges": [{"start": "0.0100", "end": "0.9900", "step": "0.0100"}]},
    {"ticker": "SIMEVT-26DEC31-B", "status": "active", "yes_bid_dollars": "0.1000", "yes_ask_dollars": "0.1300",
     "price_ranges": [{"start": "0.0100", "end": "0.9900", "step": "0.0100"}]},
    {"ticker": "SIMEVT-26DEC31-C", "status": "active", "yes_bid_dollars": "0.8800", "yes_ask_dollars": "0.9000",
     "price_ranges": [{"start": "0.0100", "end": "0.9900", "step": "0.0100"}]},
]


class SimExchange:
    def __init__(self, page_size: int = 2, fill_all: bool = False, ts_s: int = 1_797_865_205) -> None:
        self.orders: list[dict[str, Any]] = []
        self.fills: list[dict[str, Any]] = []
        self.page_size = page_size  # small, so pagination is exercised
        self.fill_all = fill_all
        self.ts_s = ts_s
        self.requests = 0

    def _page(self, items: list[dict[str, Any]], key: str, query: Mapping[str, Any]) -> tuple[int, Any]:
        start = int(query.get("cursor") or 0)
        chunk = items[start:start + self.page_size]
        nxt = start + self.page_size
        return 200, {key: chunk, "cursor": str(nxt) if nxt < len(items) else ""}

    def inject_order(self, ticker: str, side: str, count: int, price: str, client_order_id: str | None) -> dict[str, Any]:
        """An order placed on the account without going through the gateway (the bypass test)."""
        o = {"order_id": f"sim-{len(self.orders):04d}", "client_order_id": client_order_id, "ticker": ticker,
             "outcome_side": "yes", "book_side": side, "type": "limit", "status": "resting", "yes_price_dollars": price,
             "initial_count_fp": f"{count}.00", "remaining_count_fp": f"{count}.00", "fill_count_fp": "0.00",
             "created_time_s": self.ts_s, "user_id": "sim-user-1"}
        self.orders.append(o)
        return o

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        self.requests += 1
        query = query or {}
        if method == "GET" and path == "/exchange/status":
            return 200, {"exchange_active": True, "trading_active": True}
        if method == "GET" and path == "/markets":
            return self._page(MARKETS if query.get("status") == "open" else [], "markets", query)
        if method == "GET" and path == "/portfolio/balance":
            return 200, {"balance": 1_000_000, "balance_dollars": "10000.00"}
        if method == "GET" and path == "/portfolio/orders":
            return self._page([o for o in self.orders if o["created_time_s"] >= int(query.get("min_ts", 0))], "orders", query)
        if method == "GET" and path == "/portfolio/fills":
            return self._page(self.fills, "fills", query)
        if method == "POST" and path == "/portfolio/events/orders":
            return self._create(body or {})
        if method == "DELETE" and path.startswith("/portfolio/events/orders/"):
            oid = path.rsplit("/", 1)[1]
            for o in self.orders:
                if o["order_id"] == oid and o["status"] == "resting":
                    o["status"] = "canceled"
                    rem = o["remaining_count_fp"]
                    o["remaining_count_fp"] = "0.00"
                    return 200, {"order_id": oid, "client_order_id": o["client_order_id"], "reduced_by": rem, "ts_ms": self.ts_s * 1000}
            return 404, {"error": {"code": "not_found"}}
        return 404, {"error": {"code": "not_found"}}

    def _create(self, b: Mapping[str, Any]) -> tuple[int, Any]:
        cid = b.get("client_order_id")
        if cid is not None and not (isinstance(cid, str) and _CID.match(cid)):
            return 400, {"error": {"code": "invalid_parameters", "details": "client_order_id"}}
        if any(o["client_order_id"] == cid and o["status"] == "resting" for o in self.orders if cid):
            return 409, {"error": {"code": "order_already_exists"}}
        market = next((m for m in MARKETS if m["ticker"] == b.get("ticker")), None)
        if market is None:
            return 409, {"error": {"code": "market_inactive"}}
        price = str(b.get("price"))
        if not re.match(r"^0\.\d{2}(00)?\Z", price):
            return 400, {"error": {"code": "invalid_price"}}
        count = int(float(b["count"]))
        side = b["side"]
        if b.get("post_only"):
            crosses = (side == "bid" and price >= market["yes_ask_dollars"]) or (side == "ask" and price <= market["yes_bid_dollars"])
            if crosses:
                return 400, {"error": {"code": "invalid_order", "details": "post only cross"}}
        o = self.inject_order(market["ticker"], side, count, price.ljust(6, "0"), cid)
        filled = 0
        if self.fill_all:
            o.update(status="executed", remaining_count_fp="0.00", fill_count_fp=f"{count}.00")
            self.fills.append({"fill_id": f"fill-{len(self.fills):04d}", "order_id": o["order_id"], "ticker": o["ticker"],
                               "count_fp": f"{count}.00", "yes_price_dollars": o["yes_price_dollars"]})
            filled = count
        return 201, {"order_id": o["order_id"], "client_order_id": cid, "fill_count": f"{filled}.00",
                     "remaining_count": f"{count - filled}.00", "ts_ms": self.ts_s * 1000}
