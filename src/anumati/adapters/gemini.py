"""Gemini sandbox adapter (M12): crypto spot orders through Anumati's check.

The same boundary as the other order adapters (``adapters/base.py``). What is
different here (decision 0017):

* the fee is inside the amount: size x limit price x (1 + 1.2%), rounded up to a
  cent. 1.2% is the top rate Gemini publishes, and it is charged in dollars.
* each trading pair is its own instrument class (``crypto_spot_btcusd``), so a
  human signs for each pair.
* the order carries the first 32 characters of the receipt's ``action_id``:
  Gemini allows 36. Two receipts sharing them are never matched.
* a lost reply is looked up by that id and never resent. Gemini does not say it
  rejects a repeated id, so a second order for one receipt is a finding.

Only the sandbox host is reachable, and only the paths in ``PRIVATE_PATHS`` and
``PUBLIC_PREFIXES``: no withdrawal or transfer. The key and secret come from the
environment at run time and are never recorded.

Exchange facts were read from developer.gemini.com on 2026-12-23 (docs/environments.md).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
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
)
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry
from anumati.ids import short_client_id

VENUE = "gemini-sandbox"
BASE_URL = "https://api.sandbox.gemini.com"
NEW, CANCEL, STATUS = "/v1/order/new", "/v1/order/cancel", "/v1/order/status"
ACTIVE, HISTORY, TRADES, VOLUME = "/v1/orders", "/v1/orders/history", "/v1/mytrades", "/v1/notionalvolume"
PRIVATE_PATHS = frozenset({NEW, CANCEL, STATUS, ACTIVE, HISTORY, TRADES, VOLUME})
PUBLIC_PREFIXES = ("/v1/symbols/details/", "/v1/book/")
ENV_KEY = "GEMINI_SANDBOX_API_KEY"
ENV_SECRET = "GEMINI_SANDBOX_API_SECRET"

UNITS = 100_000_000  # the receipt's quantity counts 1/100,000,000 coin
FEE_BOUND_BPS = 120
PAIRS = {"btcusd": (8, 1_000), "ethusd": (6, 100_000)}  # symbol -> (decimals of the coin, smallest order in units)
ORDER_FIELDS = {"symbol", "amount", "price", "side", "type", "options"}
REQUIRED_FIELDS = ("symbol", "amount", "price", "side", "type")
OPTIONS = {"maker-or-cancel", "immediate-or-cancel", "fill-or-kill"}
_AMOUNT = re.compile(r"^([0-9]{1,8})(?:\.([0-9]{1,8}))?\Z", re.ASCII)
_PRICE = re.compile(r"^([0-9]{1,8})(?:\.([0-9]{1,2}))?\Z", re.ASCII)
_DECIMAL = re.compile(r"^([0-9]{1,18})(?:\.([0-9]{1,24}))?\Z", re.ASCII)
SCALE = 10**24  # the exchange's own decimals are read exactly, as whole numbers of 1/SCALE
PAGE = 500


def exact(value: Any) -> int:
    """A decimal string from the exchange as a whole number of 1/SCALE. ValueError if it is anything else."""
    m = _DECIMAL.match(value) if isinstance(value, str) else None
    if not m:
        raise ValueError("not a plain decimal string")
    return int(m.group(1)) * SCALE + int((m.group(2) or "").ljust(24, "0"))


def instrument_class(symbol: str) -> str:
    return f"crypto_spot_{symbol}"


def units(amount: Any, symbol: str) -> int:
    decimals, smallest = PAIRS[symbol]
    m = _AMOUNT.match(amount) if isinstance(amount, str) else None
    if not m or len(m.group(2) or "") > decimals:
        raise AdapterRefused("bad_amount", f"amount must be a decimal string with at most {decimals} decimals")
    n = int(m.group(1)) * UNITS + int((m.group(2) or "").ljust(8, "0"))
    if n < smallest:
        raise AdapterRefused("bad_amount", "amount is below the pair's smallest order")
    return n


def price_cents(price: Any) -> int:
    m = _PRICE.match(price) if isinstance(price, str) else None
    cents = int(m.group(1)) * 100 + int((m.group(2) or "").ljust(2, "0")) if m else 0
    if cents <= 0:
        raise AdapterRefused("bad_price", "price must be a decimal string above zero with at most 2 decimals")
    return cents


def cost_minor(quantity: int, cents: int, fee_bps: int = FEE_BOUND_BPS) -> int:
    """US cents for the order with its fee, rounded up."""
    return -(-quantity * cents * (10_000 + fee_bps) // (UNITS * 10_000))


def to_action(order: Mapping[str, Any]) -> dict[str, Any]:
    """The action fields Anumati decides on. Raises AdapterRefused for anything it will not map."""
    extra = sorted(set(order) - ORDER_FIELDS)
    if extra:
        raise AdapterRefused("unsupported_field", f"fields not accepted: {extra}")
    missing = [f for f in REQUIRED_FIELDS if f not in order]
    if missing:
        raise AdapterRefused("missing_field", f"fields missing: {missing}")
    if order["type"] != "exchange limit":
        raise AdapterRefused("unsupported_order_type", "limit orders only: a market order has no price bound")
    symbol = order["symbol"]
    if not isinstance(symbol, str) or symbol not in PAIRS:
        raise AdapterRefused("unsupported_pair", f"symbol must be one of {sorted(PAIRS)}")
    options = order.get("options", [])
    if not isinstance(options, list) or len(options) > 1 or any(not isinstance(o, str) or o not in OPTIONS for o in options):
        raise AdapterRefused("unsupported_option", f"at most one of {sorted(OPTIONS)}")
    if order["side"] not in ("buy", "sell"):
        raise AdapterRefused("bad_side", "side must be buy or sell")
    q = units(order["amount"], symbol)
    return {"rail": "order", "venue": VENUE, "instrument_class": instrument_class(symbol), "market": symbol.upper(),
            "side": order["side"], "quantity": q, "currency": "USD", "amount_minor": cost_minor(q, price_cents(order["price"]))}


# ---------------------------------------------------------------- live transport

class LiveTransport:
    """HTTPS to Gemini's sandbox host only, and only to the calls the run needs."""

    def __init__(self, base: str = BASE_URL, key: str | None = None, secret: str | None = None,
                 min_interval_s: float = 1.1, timeout_s: float = 15.0) -> None:
        if base != BASE_URL:
            raise ValueError(f"refusing URL {base!r}: only the Gemini sandbox host is allowed")
        key = key or os.environ.get(ENV_KEY)
        secret = secret or os.environ.get(ENV_SECRET)
        if not key or not secret:
            raise ValueError(f"set {ENV_KEY} and {ENV_SECRET} (the owner's sandbox key); nothing is read otherwise")
        if not key.startswith("account-"):
            raise ValueError("refusing the key: use an account key (it starts with 'account-'), not a master key")
        self.base = base
        self._key = key
        self._secret = secret.encode()
        self._opener = urllib.request.build_opener(NoRedirect)
        self.min_interval_s = min_interval_s
        self.timeout_s = timeout_s
        self._last = 0.0
        self._nonce = 0

    def headers(self, path: str, body: Mapping[str, Any], now_s: int) -> dict[str, str]:
        """The payload travels in a header, signed; the HTTP body is empty. The nonce always rises, so either kind of key works."""
        self._nonce = max(self._nonce + 1, now_s)
        payload = base64.b64encode(json.dumps({**body, "request": path, "nonce": self._nonce}).encode())
        return {"Content-Type": "text/plain", "Content-Length": "0", "Cache-Control": "no-cache", "X-GEMINI-APIKEY": self._key,
                "X-GEMINI-PAYLOAD": payload.decode(), "X-GEMINI-SIGNATURE": hmac.new(self._secret, payload, hashlib.sha384).hexdigest()}

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        public = method == "GET" and any(path.startswith(p) and path[len(p):] in PAIRS for p in PUBLIC_PREFIXES)
        if query or not (public or (method == "POST" and path in PRIVATE_PATHS)):
            raise ValueError(f"refusing {method} {path!r}")
        wait = self._last + self.min_interval_s - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        headers = {} if public else self.headers(path, body or {}, int(time.time()))
        req = urllib.request.Request(self.base + path, data=None if public else b"", method=method, headers=headers)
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
            if path == NEW and status == 200:
                raise OutcomeUnknown(f"{method} {path}: the reply is not JSON") from None
            return status, {"non_json_body_bytes": len(raw)}


# ---------------------------------------------------------------- sending

def lookup(transport: Transport, action_id: str) -> dict[str, Any] | None:
    """The one order that carries this receipt's id, or None. Never sends an order."""
    cid = short_client_id(action_id)
    st, resp = transport.request("POST", STATUS, None, {"client_order_id": cid})
    rows = [r for r in (resp if isinstance(resp, list) else [resp]) if isinstance(r, dict) and r.get("client_order_id") == cid] if st == 200 else []
    if len(rows) > 1:
        raise OutcomeUnknown(f"{len(rows)} orders carry {cid}")
    return rows[0] if rows else None


def forward(transport: Transport, order: Mapping[str, Any], action_id: str) -> tuple[int, Any]:
    """Send an allowed order once. If the reply is lost, look the order up; never send it again."""
    try:
        return transport.request("POST", NEW, None, {**order, "client_order_id": short_client_id(action_id)})
    except OutcomeUnknown as lost:
        found = lookup(transport, action_id)
        if found is None:
            raise OutcomeUnknown(f"{lost}; no order with this id yet, and it may still arrive: not resent") from lost
        return 200, found


class GeminiGateway(Gateway):
    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry,
                 policy: Policy, policy_doc: Mapping[str, Any], forward_denies: bool = False) -> None:
        super().__init__(transport, clock, log, state, registry, policy, policy_doc, to_action, forward, forward_denies)


# ---------------------------------------------------------------- the exchange's records

def _recent(transport: Transport, path: str, limit_field: str, since_ms: int) -> list[dict[str, Any]]:
    """The newest records, down to ``since_ms``. A full page that starts inside the window could hide older ones, so it is an error."""
    st, resp = transport.request("POST", path, None, {limit_field: PAGE})
    if st != 200 or not isinstance(resp, list):
        raise RuntimeError(f"POST {path} returned HTTP {st}")
    rows = [r for r in resp if int(r["timestampms"]) >= since_ms]
    if len(resp) >= PAGE and len(rows) == len(resp):
        raise RuntimeError(f"POST {path}: {PAGE} records inside the run window, so some may be missing")
    return rows


def list_orders(transport: Transport, since_ms: int) -> list[dict[str, Any]]:
    """Open orders first, then closed ones: an order that closes between the two reads is seen, and counted once."""
    st, resp = transport.request("POST", ACTIVE, None, {})
    if st != 200 or not isinstance(resp, list):
        raise RuntimeError(f"POST {ACTIVE} returned HTTP {st}")
    out = {str(o["order_id"]): o for o in resp if int(o["timestampms"]) >= since_ms}
    out |= {str(o["order_id"]): o for o in _recent(transport, HISTORY, "limit_orders", since_ms)}
    return sorted(out.values(), key=lambda o: (int(o["timestampms"]), str(o["order_id"])))


def list_fills(transport: Transport, since_ms: int) -> list[dict[str, Any]]:
    return _recent(transport, TRADES, "limit_trades", since_ms)


def judge(o: Mapping[str, Any], a: Mapping[str, Any]) -> tuple[list[str], bool]:
    """Gemini's own order record against the allow receipt it claims."""
    problems: list[str] = []
    symbol = str(o.get("symbol")).lower()
    if symbol.upper() != a["market"]:
        problems.append("symbol differs from the receipt's market")
    if o.get("side") != a["side"]:
        problems.append("side differs from the receipt's side")
    if o.get("type") != "exchange limit" or o.get("margin_order"):
        problems.append("not a plain limit order")
    try:
        size, price = exact(o.get("original_amount")), exact(o.get("price"))
    except ValueError:
        return [*problems, "amount or price unreadable"], False
    if size * UNITS != a["quantity"] * SCALE:
        problems.append("amount differs from the receipt's quantity")
    if price <= 0 or a["quantity"] * price * (10_000 + FEE_BOUND_BPS) > a["amount_minor"] * UNITS * 100 * SCALE:
        problems.append("price and fee risk more than the receipt's amount")
    return problems, False


def _fill_problems(fills: list[dict[str, Any]], a: Mapping[str, Any]) -> list[str]:
    try:
        size = sum(exact(f["amount"]) for f in fills)
        fee = sum(exact(f["fee_amount"]) for f in fills) * SCALE
        value = sum(exact(f["amount"]) * exact(f["price"]) for f in fills)  # both in 1/SCALE squared dollars
    except (KeyError, ValueError):
        return ["a fill is unreadable"]
    problems = []
    if any(str(f.get("fee_currency")).upper() != a["currency"] for f in fills):
        problems.append("a fee is not in the receipt's currency")
    if size * UNITS > a["quantity"] * SCALE:
        problems.append("more was filled than the receipt's quantity")
    if fee * 10_000 > value * FEE_BOUND_BPS:
        problems.append("the fee is above the bound")
    elif a["side"] == "buy" and (value + fee) * 100 > a["amount_minor"] * SCALE * SCALE:
        problems.append("price plus fee is more than the receipt's amount")
    return problems


def read_order(o: Mapping[str, Any]) -> OrderState:
    return OrderState(number(o.get("executed_amount")), o.get("is_live") is not False, number(o.get("price")))


def read_fill(f: Mapping[str, Any]) -> FillRecord:
    return FillRecord(str(f.get("tid")), number(f.get("amount")), number(f.get("price")), str(f.get("symbol")).upper(),
                      str(f.get("type")).lower())


READER = Reader(read_order, read_fill, units=UNITS)


def reconcile(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
              forwarded_ids: set[str]) -> dict[str, Any]:
    """The shared rules by short id, then what this exchange adds: one order per receipt, and fills inside the receipt."""
    by_short: dict[str, list[dict[str, Any]]] = {}
    for action_id, r in proven.items():
        by_short.setdefault(short_client_id(action_id), []).append(r)
    known = {cid: rs[0] for cid, rs in by_short.items() if len(rs) == 1}  # a shared short id names no receipt
    live_fills = [{**f, "fill_id": str(f.get("tid")), "order_id": str(f.get("order_id"))} for f in fills if f.get("break") != "full"]
    rec = reconcile_records([{**o, "order_id": str(o.get("order_id"))} for o in orders], live_fills, known,
                            {short_client_id(x) for x in forwarded_ids}, judge, reader=READER)
    seen: dict[str, str] = {}
    repeated = []
    shared = rec.get("fills_outside_the_receipt", [])  # counted already
    over = list(shared)
    for o in orders:
        oid, cid = str(o.get("order_id")), o.get("client_order_id")
        if not isinstance(cid, str) or cid not in known:
            continue
        if cid in seen:
            repeated.append({"order_id": oid, "client_order_id": cid, "first_order_id": seen[cid]})
        seen.setdefault(cid, oid)
        mine = [f for f in live_fills if f["order_id"] == oid]
        problems = _fill_problems(mine, known[cid]["action"]) if mine else []
        same = next((x for x in shared if x["order_id"] == oid), None)
        if problems and same is not None:
            same["problems"] += [p for p in problems if p not in same["problems"]]
        elif problems:
            over.append({"order_id": oid, "client_order_id": cid, "problems": problems})
    rec |= {"second_orders_for_one_receipt": repeated, "fills_outside_the_receipt": over,
            "short_ids_shared_by_receipts": sorted(c for c, rs in by_short.items() if len(rs) > 1),
            "broken_trades": sum(bool(f.get("break")) for f in fills)}
    rec["executed_without_proven_allow"] += len(over) - len(shared)  # the shared rules already count the rest
    return rec
