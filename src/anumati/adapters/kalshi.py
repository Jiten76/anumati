"""Kalshi demo adapter (M2): event-contract orders through Anumati's check.

What it does, in order, for every order an agent asks for:

1. Map the order to an Anumati action (``to_action``). Malformed or unsupported
   orders are refused here, before any decision, the way a gateway blocks invalid
   arguments: fractional counts, prices off the 0 to 1 dollar range, fields that
   could route around the check (a subaccount, a caller-chosen client_order_id).
2. Decide it with the real ``check()`` through the region's durable decision log.
   The receipt is on stable storage before anything is sent.
3. Forward only an allow, with ``client_order_id`` set to the receipt's
   ``action_id``. A deny never reaches the network.

``reconcile`` then reads the exchange's own order and fill lists (records the
agent did not write) and requires every order and fill on the account to match an
allow receipt whose proof verifies.

The mapping (decision 0007):

* venue ``kalshi-demo``; instrument class ``event_contract``; market = the ticker.
* side: ``bid`` (buy YES) is ``buy``, ``ask`` (sell YES) is ``sell``.
* quantity: whole contracts only. The receipt's quantity is an integer.
* amount_minor: the most the order can lose, in US cents, rounded up. A bid at
  price p for n contracts risks n * p; an ask risks n * (1 - p).

Only the demo hosts are reachable: ``LiveTransport`` refuses any other base URL and
any redirect. Keys come from the environment at run time and are never recorded:
the recording keeps method, path, query, request body, status and response body,
with account identifiers redacted.

Exchange facts were read from docs.kalshi.com on 2026-12-21 (docs/environments.md).
"""

from __future__ import annotations

import base64
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from anumati.adapters.base import (  # noqa: F401  (re-exported: the tests and recordings name them here)
    AdapterRefused,
    Clock,
    FillRecord,
    Gateway,
    NoRedirect,
    OrderState,
    OutcomeUnknown,
    Reader,
    RecordingClock,
    RecordingTransport,
    ReplayClock,
    ReplayMismatch,
    ReplayTransport,
    SimClock,
    Submitted,
    Transport,
    WallClock,
    number,
    reconcile_records,
    redact_keys,
)
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry
from anumati.ids import derive_action_id  # noqa: F401

VENUE = "kalshi-demo"
ORDER_PATH = "/portfolio/events/orders"
DEMO_BASE_URLS = (
    "https://external-api.demo.kalshi.co/trade-api/v2",
    "https://demo-api.kalshi.co/trade-api/v2",
)
DEFAULT_BASE_URL = DEMO_BASE_URLS[0]
ENV_KEY_ID = "KALSHI_DEMO_KEY_ID"
ENV_KEY_FILE = "KALSHI_DEMO_KEY_FILE"
# Fields an agent may set. Anything else is refused: subaccount and order groups
# could move exposure where the grant does not see it; client_order_id is ours.
ORDER_FIELDS = {"ticker", "side", "count", "price", "time_in_force", "self_trade_prevention_type",
                "post_only", "expiration_time", "cancel_order_on_pause"}
REQUIRED_FIELDS = ("ticker", "side", "count", "price", "time_in_force", "self_trade_prevention_type")
SIDES = {"bid": "buy", "ask": "sell"}
_COUNT = re.compile(r"^([1-9][0-9]{0,6})(\.0{1,2})?\Z")
_PRICE = re.compile(r"^0\.([0-9]{2,4})\Z")
_TICKER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
REDACT_KEYS = {"user_id", "member_id", "account_id", "subaccount_id", "email"}


def price_e4(price: str) -> int:
    m = _PRICE.match(price)
    if not m:
        raise AdapterRefused("bad_price", "price must be a dollar string between 0 and 1 with 2 to 4 decimals")
    e4 = int(m.group(1).ljust(4, "0"))
    if not 0 < e4 < 10_000:
        raise AdapterRefused("bad_price", "price must be strictly between 0 and 1 dollar")
    return e4


def whole_count(count: str) -> int:
    m = _COUNT.match(count) if isinstance(count, str) else None
    if not m:
        raise AdapterRefused("bad_count", "count must be a whole number of contracts (the receipt's quantity is an integer)")
    return int(m.group(1))


def amount_at_risk_minor(side: str, quantity: int, p_e4: int) -> int:
    """US cents, rounded up: n * p for a bid, n * (1 - p) for an ask."""
    per = p_e4 if side == "bid" else 10_000 - p_e4
    return math.ceil(quantity * per / 100)


def to_action(order: Mapping[str, Any]) -> dict[str, Any]:
    """The action fields Anumati decides on. Raises AdapterRefused for anything it will not map."""
    extra = sorted(set(order) - ORDER_FIELDS)
    if extra:
        raise AdapterRefused("unsupported_field", f"fields not accepted: {extra}")
    missing = [f for f in REQUIRED_FIELDS if f not in order]
    if missing:
        raise AdapterRefused("missing_field", f"fields missing: {missing}")
    if not isinstance(order["ticker"], str) or not _TICKER.match(order["ticker"]):
        raise AdapterRefused("bad_ticker", "ticker must be 1 to 100 letters, digits, dot, dash or underscore")
    if order["side"] not in SIDES:
        raise AdapterRefused("bad_side", "side must be bid or ask")
    q = whole_count(order["count"])
    p = price_e4(order["price"]) if isinstance(order["price"], str) else price_e4("")
    return {"rail": "order", "venue": VENUE, "instrument_class": "event_contract", "market": order["ticker"],
            "side": SIDES[order["side"]], "quantity": q, "currency": "USD",
            "amount_minor": amount_at_risk_minor(order["side"], q, p)}


# ---------------------------------------------------------------- transports

def load_signer(key_file: Path) -> Callable[[bytes], bytes]:
    """Ed25519 signs the message; RSA signs with PSS, SHA-256, MGF1 SHA-256, salt = digest length."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(key_file.read_bytes(), password=None)
    if isinstance(key, Ed25519PrivateKey):
        return key.sign
    if isinstance(key, RSAPrivateKey):
        rsa_key = key
        return lambda m: rsa_key.sign(m, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
                                      hashes.SHA256())
    raise ValueError("key file holds neither an Ed25519 nor an RSA private key")


def auth_headers(key_id: str, sign: Callable[[bytes], bytes], method: str, full_path: str, ts_ms: int) -> dict[str, str]:
    """Kalshi request signature: timestamp (ms) + METHOD + path from /trade-api/v2, no query string."""
    msg = f"{ts_ms}{method}{full_path.split('?', 1)[0]}".encode()
    return {"KALSHI-ACCESS-KEY": key_id, "KALSHI-ACCESS-TIMESTAMP": str(ts_ms),
            "KALSHI-ACCESS-SIGNATURE": base64.b64encode(sign(msg)).decode()}


class LiveTransport:
    """Signed HTTPS to the Kalshi demo API only. Paced well under the Basic tier limits."""

    def __init__(self, base_url: str = DEFAULT_BASE_URL, key_id: str | None = None, key_file: str | None = None,
                 min_interval_s: float = 0.25, timeout_s: float = 15.0) -> None:
        if base_url not in DEMO_BASE_URLS:
            raise ValueError(f"refusing base URL {base_url!r}: only the Kalshi demo hosts are allowed")
        key_id = key_id or os.environ.get(ENV_KEY_ID)
        key_file = key_file or os.environ.get(ENV_KEY_FILE)
        if not key_id or not key_file:
            raise ValueError(f"set {ENV_KEY_ID} and {ENV_KEY_FILE} (the owner's demo key); nothing is read otherwise")
        self.base_url = base_url
        self.root_path = urllib.parse.urlparse(base_url).path
        self.key_id = key_id
        self._sign = load_signer(Path(key_file))
        self._opener = urllib.request.build_opener(NoRedirect)
        self.min_interval_s = min_interval_s
        self.timeout_s = timeout_s
        self._last = 0.0

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        wait = self._last + self.min_interval_s - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        qs = ("?" + urllib.parse.urlencode(sorted(query.items()))) if query else ""
        headers = auth_headers(self.key_id, self._sign, method, self.root_path + path, int(time.time() * 1000))
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base_url + path + qs, data=data, method=method, headers=headers)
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


def redact(value: Any) -> Any:
    return redact_keys(value, REDACT_KEYS)


def redact_response(path: str, value: Any) -> Any:
    return redact(value)


def forward(transport: Transport, order: Mapping[str, Any], action_id: str) -> tuple[int, Any]:
    """An allowed order goes out with client_order_id = the receipt's action_id (decision 0007)."""
    return transport.request("POST", ORDER_PATH, None, {**order, "client_order_id": action_id})


class KalshiGateway(Gateway):
    """One region's boundary in front of the Kalshi demo API."""

    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry,
                 policy: Policy, policy_doc: Mapping[str, Any], forward_denies: bool = False) -> None:
        super().__init__(transport, clock, log, state, registry, policy, policy_doc, to_action, forward, forward_denies)


# ---------------------------------------------------------------- reconciliation

def list_all(transport: Transport, path: str, key: str, query: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cursor = ""
    for _ in range(1_000):
        q = dict(query)
        if cursor:
            q["cursor"] = cursor
        status, resp = transport.request("GET", path, q, None)
        if status != 200 or not isinstance(resp, dict):
            raise RuntimeError(f"GET {path} returned HTTP {status}")
        out.extend(resp.get(key) or [])
        cursor = resp.get("cursor") or ""
        if not cursor:
            return out
    raise RuntimeError(f"GET {path}: more than 1,000 pages")


def _fp_whole(v: Any) -> int | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return int(f) if f == int(f) else None


def _order_side(o: Mapping[str, Any]) -> str | None:
    """bid or ask on the YES book, from the exchange's own fields; None if it cannot be told."""
    if o.get("book_side") in ("bid", "ask") and o.get("outcome_side") in (None, "yes"):
        return str(o["book_side"])
    if o.get("side") == "yes" and o.get("action") in ("buy", "sell"):
        return "bid" if o["action"] == "buy" else "ask"
    return None


def judge(o: Mapping[str, Any], a: Mapping[str, Any]) -> tuple[list[str], bool]:
    """Kalshi's own order record against the allow receipt it claims."""
    problems: list[str] = []
    if o.get("ticker") != a["market"]:
        problems.append("ticker differs from the receipt's market")
    count = _fp_whole(o.get("initial_count_fp", o.get("initial_count")))
    if count != a["quantity"]:
        problems.append("count differs from the receipt's quantity")
    side = _order_side(o)
    unverified = side is None
    if side is None:  # the exchange's record does not say; judge risk on the receipt's side and list it
        side = "bid" if a["side"] == "buy" else "ask"
    elif SIDES[side] != a["side"]:
        problems.append("side differs from the receipt's side")
    try:
        p = price_e4(str(o.get("yes_price_dollars")))
        if amount_at_risk_minor(side, a["quantity"], p) > a["amount_minor"]:
            problems.append("price risk exceeds the receipt's amount")
    except AdapterRefused:
        problems.append("price unreadable")
    return problems, unverified


def read_order(o: Mapping[str, Any]) -> OrderState:
    filled = number(o.get("fill_count_fp", o.get("fill_count")))
    return OrderState(filled, o.get("status") not in ("canceled", "executed"), number(o.get("yes_price_dollars")))


def read_fill(f: Mapping[str, Any]) -> FillRecord:
    side = _order_side(f)
    return FillRecord(str(f.get("fill_id")), number(f.get("count_fp", f.get("count"))), number(f.get("yes_price_dollars")),
                      f.get("ticker"), SIDES[side] if side else None)


READER = Reader(read_order, read_fill)


def reconcile(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
              forwarded_ids: set[str]) -> dict[str, Any]:
    """Every order and fill on the account must match a proven allow receipt (decision 0007)."""
    return reconcile_records(orders, fills, proven, forwarded_ids, judge, order_id_key="order_id", reader=READER)
