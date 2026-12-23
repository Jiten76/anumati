"""A simulated exchange with the Gemini sandbox API's shape, for offline tests and ``make crypto``.

SIMULATED: this is not Gemini and proves nothing about Gemini. Modelled on
developer.gemini.com as read on 2026-12-23: orders placed with a client order id
of up to 36 characters, looked up by order id or client order id, open orders and
closed orders on separate paths, fills with their fee and its currency. Like the
documentation, it does not reject a repeated client order id. Orders rest and do
not fill unless ``fill`` is called. The book's prices are invented.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from anumati.adapters import gemini as gm
from anumati.adapters.base import AdapterRefused, OutcomeUnknown

BOOK = {"btcusd": ("48002.00", "64590.92"), "ethusd": ("3000.10", "3010.55")}
_CID = re.compile(r"^[:\-_.#a-zA-Z0-9]{1,36}\Z")


class SimExchange:
    def __init__(self, start: datetime = datetime(2026, 12, 23, 15, 0, 5, tzinfo=UTC), taker_bps: int = 120) -> None:
        self.start_ms = int(start.timestamp()) * 1_000
        self.taker_bps = taker_bps
        self.orders: list[dict[str, Any]] = []
        self.trades: list[dict[str, Any]] = []
        self.sent = 0  # how many times an order was sent, whatever became of it
        self.lose: str | None = None  # "after": the order arrives and the reply is lost; "before": neither; "all": lookups fail too

    def inject_order(self, symbol: str, side: str, amount: str, price: str, cid: str | None) -> dict[str, Any]:
        """An order on the account. Called directly, it is one placed around the gateway (the bypass test)."""
        n = len(self.orders)
        o: dict[str, Any] = {"order_id": str(73_000_000 + n), "id": str(73_000_000 + n), "client_order_id": cid, "symbol": symbol, "exchange": "gemini",
             "avg_execution_price": "0.00", "side": side, "type": "exchange limit", "timestamp": str((self.start_ms + n + 1) // 1000),
             "timestampms": self.start_ms + n + 1, "is_live": True, "is_cancelled": False, "is_hidden": False, "was_forced": False,
             "executed_amount": "0", "remaining_amount": amount, "options": [], "price": price, "original_amount": amount}
        self.orders.append(o)
        return o

    def fill(self, o: dict[str, Any], fee_bps: int = 120, amount: str | None = None, fee_currency: str = "USD") -> dict[str, Any]:
        size = amount or o["original_amount"]
        n = len(self.trades)
        fee = gm.exact(size) * gm.exact(o["price"]) * fee_bps // (10_000 * gm.SCALE)
        t = {"price": o["price"], "amount": size, "timestamp": o["timestampms"] // 1000, "timestampms": o["timestampms"] + 1, "type": o["side"].capitalize(),
             "aggressor": True, "fee_currency": fee_currency, "fee_amount": f"{fee // gm.SCALE}.{fee % gm.SCALE:024d}", "tid": 91_000_000 + n, "order_id": o["order_id"],
             "client_order_id": o["client_order_id"], "exchange": "gemini", "is_clearing_fill": False, "symbol": o["symbol"].upper()}
        self.trades.append(t)
        o |= {"is_live": False, "executed_amount": size, "remaining_amount": "0"}
        return t

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None, body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        b = body or {}
        if method == "GET":
            head, _, symbol = path.rpartition("/")
            if symbol not in BOOK:
                return 400, _error("InvalidSymbol")
            if head == "/v1/symbols/details":
                decimals, smallest = gm.PAIRS[symbol]
                return 200, {"symbol": symbol.upper(), "base_currency": symbol[:3].upper(), "quote_currency": "USD", "tick_size": 10.0 ** -decimals,
                             "quote_increment": 0.01, "min_order_size": f"{smallest / gm.UNITS:.8f}".rstrip("0"), "status": "open", "product_type": "spot"}
            bid, ask = BOOK[symbol]
            return 200, {"bids": [{"price": bid, "amount": "1"}], "asks": [{"price": ask, "amount": "1"}]}
        if path == gm.VOLUME:
            return 200, {"api_maker_fee_bps": 60, "api_taker_fee_bps": self.taker_bps, "notional_30d_volume": 0}
        if path == gm.NEW:
            return self._new(b)
        if path in (gm.STATUS, gm.CANCEL):
            if self.lose == "all":
                raise OutcomeUnknown(f"{path}: simulated timeout")
            rows = [o for o in self.orders if ("order_id" in b and int(o["order_id"]) == b["order_id"])
                    or ("client_order_id" in b and o["client_order_id"] == b["client_order_id"])]
            if not rows:
                return 404, _error("OrderNotFound")
            if path == gm.CANCEL and rows[0]["is_live"]:
                rows[0] |= {"is_live": False, "is_cancelled": True, "reason": "Requested"}
            return 200, dict(rows[0]) if len(rows) == 1 else [dict(r) for r in rows]
        if path == gm.ACTIVE:
            return 200, [dict(o) for o in self.orders if o["is_live"]]
        if path == gm.HISTORY:
            return 200, [dict(o) for o in reversed(self.orders) if not o["is_live"]][: b["limit_orders"]]
        if path == gm.TRADES:
            return 200, [dict(t) for t in reversed(self.trades)][: b["limit_trades"]]
        return 404, _error("EndpointNotFound")

    def _new(self, b: Mapping[str, Any]) -> tuple[int, Any]:
        self.sent += 1
        if self.lose in ("before", "all"):
            raise OutcomeUnknown("simulated timeout")
        cid = b.get("client_order_id")
        if cid is not None and (not isinstance(cid, str) or not _CID.match(cid)):
            return 400, _error("ClientOrderIdTooLong")
        try:
            gm.to_action({k: v for k, v in b.items() if k != "client_order_id"})
        except AdapterRefused as e:
            return 400, _error(e.code)
        o = self.inject_order(b["symbol"], b["side"], b["amount"], b["price"], cid)
        o["options"] = list(b.get("options", []))
        if self.lose == "after":
            raise OutcomeUnknown("simulated timeout")
        return 200, dict(o)


def _error(reason: str) -> dict[str, str]:
    return {"result": "error", "reason": reason, "message": f"simulated: {reason}"}
