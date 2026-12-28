"""Alpaca paper adapter (M3): equity orders through Anumati's check.

The same boundary as the Kalshi adapter (``adapters/base.py``): map the order,
decide it with the real ``check()`` through the durable log, forward only an
allow with ``client_order_id`` set to the receipt's ``action_id``, then reconcile
the broker's own order and fill records against proven allow receipts.

The mapping (decision 0008):

* venue ``alpaca-paper``; instrument class ``us_equity``; the symbol goes in the
  receipt's ``market`` field, so the receipt names what was traded. The checker
  applies market caps to event contracts only (A6, P7), so this changes no verdict.
* limit orders only. A market order has no price, so its amount cannot be
  bounded before it executes. Stop, trailing, bracket, OCO, OTO, notional and
  multi-leg orders are refused for the same reason or because they add legs.
* whole shares only; amount_minor = shares x limit price in US cents, rounded up.

Only the paper trading host and the market data host are reachable:
``LiveTransport`` refuses anything else and any redirect. Keys come from the
environment at run time and are never recorded; account identifiers are dropped
from the account response before it is kept.

Broker facts were read from docs.alpaca.markets on 2026-12-21 (docs/environments.md).
"""

from __future__ import annotations

import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from anumati.adapters.base import (
    AdapterRefused,
    Clock,
    FillRecord,
    Gateway,
    NoRedirect,
    OrderState,
    OutcomeUnknown,
    Reader,
    Transport,
    number,
    reconcile_records,
    redact_keys,
)
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry

VENUE = "alpaca-paper"
ORDERS_PATH = "/v2/orders"
PAPER_BASE_URL = "https://paper-api.alpaca.markets"
DATA_BASE_URL = "https://data.alpaca.markets"
DATA_PREFIX = "data:"  # a path starting with this goes to the market data host
ENV_KEY_ID = "ALPACA_PAPER_KEY_ID"
ENV_SECRET = "ALPACA_PAPER_SECRET_KEY"
ORDER_FIELDS = {"symbol", "qty", "side", "type", "time_in_force", "limit_price", "extended_hours"}
REQUIRED_FIELDS = ("symbol", "qty", "side", "type", "time_in_force", "limit_price")
TIME_IN_FORCE = {"day", "gtc", "ioc", "fok"}
_QTY = re.compile(r"^[1-9][0-9]{0,6}\Z")
_PRICE = re.compile(r"^([0-9]{1,7})(?:\.([0-9]{1,4}))?\Z")
_SYMBOL = re.compile(r"^[A-Z][A-Z0-9.]{0,9}\Z")
ACCOUNT_KEEP = ("status", "trading_blocked", "account_blocked", "currency", "cash", "buying_power")
REDACT_KEYS = {"account_number", "account_id"}


def price_e4(price: Any) -> int:
    """Dollars as an integer count of 1/10,000 dollar. At or above $1, at most 2 decimals (Alpaca's tick rule)."""
    m = _PRICE.match(price) if isinstance(price, str) else None
    if not m:
        raise AdapterRefused("bad_price", "limit_price must be a decimal string with at most 4 decimals")
    frac = m.group(2) or ""
    e4 = int(m.group(1)) * 10_000 + int(frac.ljust(4, "0") or 0)
    if e4 <= 0:
        raise AdapterRefused("bad_price", "limit_price must be above zero")
    if e4 >= 10_000 and len(frac) > 2:
        raise AdapterRefused("bad_price", "at or above $1.00 a limit price has at most 2 decimals")
    return e4


def notional_minor(quantity: int, p_e4: int) -> int:
    """US cents, rounded up."""
    return math.ceil(quantity * p_e4 / 100)


def cents_to_price(cents: int) -> str:
    return f"{cents // 100}.{cents % 100:02d}"


def to_action(order: Mapping[str, Any]) -> dict[str, Any]:
    """The action fields Anumati decides on. Raises AdapterRefused for anything it will not map."""
    extra = sorted(set(order) - ORDER_FIELDS)
    if extra:
        raise AdapterRefused("unsupported_field", f"fields not accepted: {extra}")
    missing = [f for f in REQUIRED_FIELDS if f not in order]
    if missing:
        raise AdapterRefused("missing_field", f"fields missing: {missing}")
    if order["type"] != "limit":
        raise AdapterRefused("unsupported_order_type", "limit orders only: any other type has no price bound before it executes")
    if order["time_in_force"] not in TIME_IN_FORCE:
        raise AdapterRefused("unsupported_time_in_force", f"time_in_force must be one of {sorted(TIME_IN_FORCE)}")
    if not isinstance(order["symbol"], str) or not _SYMBOL.match(order["symbol"]):
        raise AdapterRefused("bad_symbol", "symbol must be 1 to 10 capitals, digits or dots")
    if order["side"] not in ("buy", "sell"):
        raise AdapterRefused("bad_side", "side must be buy or sell")
    if not isinstance(order["qty"], str) or not _QTY.match(order["qty"]):
        raise AdapterRefused("bad_qty", "qty must be a whole number of shares as a string (the receipt's quantity is an integer)")
    if "extended_hours" in order and not isinstance(order["extended_hours"], bool):
        raise AdapterRefused("bad_extended_hours", "extended_hours must be true or false")
    q = int(order["qty"])
    return {"rail": "order", "venue": VENUE, "instrument_class": "us_equity", "market": order["symbol"],
            "side": order["side"], "quantity": q, "currency": "USD", "amount_minor": notional_minor(q, price_e4(order["limit_price"]))}


# ---------------------------------------------------------------- live transport

class LiveTransport:
    """HTTPS to Alpaca's paper trading host and its market data host only."""

    def __init__(self, trading_base: str = PAPER_BASE_URL, data_base: str = DATA_BASE_URL, key_id: str | None = None,
                 secret: str | None = None, min_interval_s: float = 0.35, timeout_s: float = 15.0) -> None:
        if trading_base != PAPER_BASE_URL:
            raise ValueError(f"refusing trading URL {trading_base!r}: only the Alpaca paper host is allowed")
        if data_base != DATA_BASE_URL:
            raise ValueError(f"refusing data URL {data_base!r}: only the Alpaca market data host is allowed")
        key_id = key_id or os.environ.get(ENV_KEY_ID)
        secret = secret or os.environ.get(ENV_SECRET)
        if not key_id or not secret:
            raise ValueError(f"set {ENV_KEY_ID} and {ENV_SECRET} (the owner's paper key); nothing is read otherwise")
        self.trading_base = trading_base
        self.data_base = data_base
        self._headers = {"APCA-API-KEY-ID": key_id, "APCA-API-SECRET-KEY": secret}
        self._opener = urllib.request.build_opener(NoRedirect)
        self.min_interval_s = min_interval_s
        self.timeout_s = timeout_s
        self._last = 0.0

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        wait = self._last + self.min_interval_s - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        base, rel = (self.data_base, path[len(DATA_PREFIX):]) if path.startswith(DATA_PREFIX) else (self.trading_base, path)
        if not rel.startswith("/v2/"):
            raise ValueError(f"refusing path {path!r}")
        qs = ("?" + urllib.parse.urlencode(sorted(query.items()))) if query else ""
        headers = dict(self._headers)
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + rel + qs, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read() if e.fp else b""
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise OutcomeUnknown(f"{method} {path}: {type(e).__name__}") from e
        finally:
            self._last = time.monotonic()
        if status == 408 or status >= 500:
            raise OutcomeUnknown(f"{method} {path}: HTTP {status}")
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, {"non_json_body_bytes": len(raw)}


def redact_response(path: str, value: Any) -> Any:
    """The account response keeps only the fields the run reads; everything else is account-identifying or unused."""
    if path == "/v2/account" and isinstance(value, dict):
        return {k: value[k] for k in ACCOUNT_KEEP if k in value}
    return redact_keys(value, REDACT_KEYS)


def forward(transport: Transport, order: Mapping[str, Any], action_id: str) -> tuple[int, Any]:
    """An allowed order goes out with client_order_id = the receipt's action_id (decision 0008)."""
    return transport.request("POST", ORDERS_PATH, None, {**order, "client_order_id": action_id})


class AlpacaGateway(Gateway):
    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry,
                 policy: Policy, policy_doc: Mapping[str, Any], forward_denies: bool = False) -> None:
        super().__init__(transport, clock, log, state, registry, policy, policy_doc, to_action, forward, forward_denies)


# ---------------------------------------------------------------- the broker's records

def iso_s(epoch_s: int) -> str:
    return datetime.fromtimestamp(epoch_s, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def list_orders(transport: Transport, after_s: int, page: int = 500) -> list[dict[str, Any]]:
    """Every order created after the time, oldest first. Alpaca pages by time, not cursor, and
    leaves out the time asked for, so the next page starts before the last time seen: an
    order that shares it with one on this page is then listed again, not lost."""
    out: dict[str, dict[str, Any]] = {}
    after = iso_s(after_s)
    for _ in range(1_000):
        st, resp = transport.request("GET", ORDERS_PATH, {"status": "all", "after": after, "direction": "asc", "limit": page})
        if st != 200 or not isinstance(resp, list):
            raise RuntimeError(f"GET {ORDERS_PATH} returned HTTP {st}")
        for o in resp:
            out[str(o.get("id"))] = o  # the later copy is the newer one
        if len(resp) < page:
            return list(out.values())
        times = [str(o.get("submitted_at") or o["created_at"]) for o in resp]
        earlier = [t for t in times if t != times[-1]]
        if not earlier:
            raise RuntimeError(f"GET {ORDERS_PATH}: a full page of orders with one time, so some may be missing")
        after = earlier[-1]
    raise RuntimeError(f"GET {ORDERS_PATH}: more than 1,000 pages")


def list_fills(transport: Transport, after_s: int, page: int = 100) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    token = ""
    for _ in range(1_000):
        q: dict[str, Any] = {"activity_types": "FILL", "after": iso_s(after_s), "direction": "asc", "page_size": page}
        if token:
            q["page_token"] = token
        st, resp = transport.request("GET", "/v2/account/activities", q, None)
        if st != 200 or not isinstance(resp, list):
            raise RuntimeError(f"GET /v2/account/activities returned HTTP {st}")
        out.extend(resp)
        if len(resp) < page:
            return out
        token = str(resp[-1]["id"])
    raise RuntimeError("GET /v2/account/activities: more than 1,000 pages")


def judge(o: Mapping[str, Any], a: Mapping[str, Any]) -> tuple[list[str], bool]:
    """Alpaca's own order record against the allow receipt it claims."""
    problems: list[str] = []
    if o.get("symbol") != a["market"]:
        problems.append("symbol differs from the receipt's market")
    if str(o.get("qty")) != str(a["quantity"]) and not (isinstance(o.get("qty"), str) and _whole(o["qty"]) == a["quantity"]):
        problems.append("qty differs from the receipt's quantity")
    if o.get("side") != a["side"]:
        problems.append("side differs from the receipt's side")
    if o.get("type") != "limit" or o.get("order_class") not in (None, "", "simple"):
        problems.append("not a simple limit order")
    try:
        worth = notional_minor(a["quantity"], price_e4(str(o.get("limit_price"))))
        if worth > a["amount_minor"]:
            problems.append("limit price risks more than the receipt's amount")
        elif a["side"] == "sell" and worth < a["amount_minor"]:
            problems.append("limit price sells for less than the receipt's amount")
    except AdapterRefused:
        problems.append("limit price unreadable")
    return problems, False


def _whole(v: str) -> int | None:
    try:
        f = float(v)
    except ValueError:
        return None
    return int(f) if f == int(f) else None


FINAL = frozenset({"filled", "canceled", "expired", "rejected", "replaced"})  # any other status can still execute


def read_order(o: Mapping[str, Any]) -> OrderState:
    return OrderState(number(o.get("filled_qty")), o.get("status") not in FINAL, number(o.get("limit_price")))


def read_fill(f: Mapping[str, Any]) -> FillRecord:
    return FillRecord(str(f.get("id")), number(f.get("qty")), number(f.get("price")), f.get("symbol"), f.get("side"))


READER = Reader(read_order, read_fill)


def reconcile(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
              forwarded_ids: set[str]) -> dict[str, Any]:
    return reconcile_records(orders, fills, proven, forwarded_ids, judge, order_id_key="id", reader=READER)
