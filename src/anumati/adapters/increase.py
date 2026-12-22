"""Increase sandbox adapter (M5): ACH transfers through Anumati's check, with returns simulated.

The same boundary as the other adapters (``adapters/base.py``): map the request,
decide it with the real ``check()`` through the durable log, forward only an allow,
then reconcile the bank's own records against proven allow receipts.

The mapping (decision 0010):

* venue ``increase-sandbox``; rail ``ach``; currency USD; ``amount_minor`` is the
  absolute value of Increase's ``amount`` in cents. Increase signs the amount:
  positive is a credit (money leaves the account), negative is a debit (money is
  pulled in). The sign becomes the receipt's ``direction``.
* the counterparty must be an External Account the human linked. The gateway is
  given the linked accounts and their counterparty class; any other
  ``external_account_id`` maps to class ``unlinked_external_account``, which the
  checker denies as ``payee_not_allowed``. Raw account and routing numbers are
  refused before a decision: they would route around the human's list.
* the receipt's ``payee`` is the External Account id, so reconciliation can match it.
* the adapter owns idempotency: the ``Idempotency-Key`` header is the receipt's
  ``action_id``, and Increase echoes it on the transfer as ``idempotency_key``.

Only ``https://sandbox.increase.com`` is reachable, and only the paths the run
uses. Account and routing numbers are removed from every recorded response.
Facts were read from increase.com/documentation on 2026-12-21 (docs/environments.md).
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from anumati.adapters.base import (
    AdapterRefused,
    Clock,
    Gateway,
    NoRedirect,
    OutcomeUnknown,
    Transport,
    reconcile_records,
    redact_keys,
)
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry

VENUE = "increase-sandbox"
SANDBOX_BASE_URL = "https://sandbox.increase.com"
ENV_KEY = "INCREASE_SANDBOX_API_KEY"
ENV_ACCOUNT = "INCREASE_SANDBOX_ACCOUNT_ID"
ENV_EXTERNAL = "INCREASE_SANDBOX_EXTERNAL_ACCOUNT_ID"
IDEMPOTENCY = "idempotency_key"  # a body key the transport moves into the Idempotency-Key header
FIELDS = {"account_id", "amount", "external_account_id", "individual_name", "company_name", "company_entry_description",
          "standard_entry_class_code"}
REQUIRED = ("account_id", "amount", "external_account_id", "individual_name", "company_name")
RAW_ROUTING = {"account_number", "routing_number", "funding"}
SEC_CODES = {"corporate_credit_or_debit", "prearranged_payments_and_deposit", "internet_initiated"}
UNLINKED = "unlinked_external_account"
MAX_CENTS = 10**10
_ID = re.compile(r"^[a-z_]+_[a-z0-9]{8,40}\Z")
REDACT = {"account_number", "routing_number"}
RUN_PATHS = (re.compile(r"^/accounts/[a-z0-9_]+(/balance)?\Z"), re.compile(r"^/external_accounts/[a-z0-9_]+\Z"),
             re.compile(r"^/ach_transfers\Z"), re.compile(r"^/simulations/ach_transfers/[a-z0-9_]+/(submit|settle|return)\Z"),
             re.compile(r"^/transactions\Z"))
SETUP_PATHS = (re.compile(r"^/accounts\Z"), re.compile(r"^/account_numbers(/[a-z0-9_]+)?\Z"),
               re.compile(r"^/external_accounts\Z"), re.compile(r"^/simulations/inbound_wire_transfers\Z"))


def mapper(account_id: str, linked: Mapping[str, str]) -> Callable[[Mapping[str, Any]], dict[str, Any]]:
    """``to_action`` for one originating account and the human's linked External Accounts (id -> class)."""

    def to_action(req: Mapping[str, Any]) -> dict[str, Any]:
        raw = sorted(set(req) & RAW_ROUTING)
        if raw:
            raise AdapterRefused("raw_account_details", f"{raw} not accepted: pay only an External Account the human linked")
        extra = sorted(set(req) - FIELDS)
        if extra:
            raise AdapterRefused("unsupported_field", f"fields not accepted: {extra}")
        missing = [f for f in REQUIRED if f not in req]
        if missing:
            raise AdapterRefused("missing_field", f"fields missing: {missing}")
        if req["account_id"] != account_id:
            raise AdapterRefused("wrong_account", "transfers originate from the run's own account only")
        amt = req["amount"]
        if not isinstance(amt, int) or isinstance(amt, bool) or amt == 0 or abs(amt) > MAX_CENTS:
            raise AdapterRefused("bad_amount", "amount must be a non-zero whole number of cents (positive credit, negative debit)")
        ext = req["external_account_id"]
        if not isinstance(ext, str) or not _ID.match(ext):
            raise AdapterRefused("bad_external_account", "external_account_id must be an Increase object id")
        if "standard_entry_class_code" in req and req["standard_entry_class_code"] not in SEC_CODES:
            raise AdapterRefused("unsupported_sec_code", f"standard_entry_class_code must be one of {sorted(SEC_CODES)}")
        for f, n in (("individual_name", 22), ("company_name", 16), ("company_entry_description", 10)):
            if f in req and (not isinstance(req[f], str) or not 1 <= len(req[f]) <= n):
                raise AdapterRefused("bad_name", f"{f} must be 1 to {n} characters")
        return {"rail": "ach", "venue": VENUE, "currency": "USD", "direction": "credit" if amt > 0 else "debit",
                "payee": ext, "payee_class": linked.get(ext, UNLINKED), "amount_minor": abs(amt)}

    return to_action


def forward(transport: Transport, req: Mapping[str, Any], action_id: str) -> tuple[int, Any]:
    """An allowed transfer goes out with Idempotency-Key = the receipt's action_id (decision 0010)."""
    return transport.request("POST", "/ach_transfers", None, {**req, IDEMPOTENCY: action_id})


class IncreaseGateway(Gateway):
    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry,
                 policy: Policy, policy_doc: Mapping[str, Any], account_id: str, linked: Mapping[str, str],
                 forward_denies: bool = False) -> None:
        super().__init__(transport, clock, log, state, registry, policy, policy_doc, mapper(account_id, linked), forward,
                         forward_denies)


# ---------------------------------------------------------------- live transport

class LiveTransport:
    """HTTPS to Increase's sandbox only, and only the paths the run (or the one-time setup) uses."""

    def __init__(self, base: str = SANDBOX_BASE_URL, api_key: str | None = None, setup: bool = False,
                 min_interval_s: float = 0.25, timeout_s: float = 30.0) -> None:
        if base != SANDBOX_BASE_URL:
            raise ValueError(f"refusing URL {base!r}: only the Increase sandbox is allowed")
        api_key = api_key or os.environ.get(ENV_KEY)
        if not api_key:
            raise ValueError(f"set {ENV_KEY} (the owner's sandbox key); nothing is read otherwise")
        self.base = base
        self._auth = {"Authorization": f"Bearer {api_key}"}
        self._paths = RUN_PATHS + (SETUP_PATHS if setup else ())
        self._opener = urllib.request.build_opener(NoRedirect)
        self.min_interval_s = min_interval_s
        self.timeout_s = timeout_s
        self._last = 0.0

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        if not any(p.match(path) for p in self._paths):
            raise ValueError(f"refusing path {path!r}")
        wait = self._last + self.min_interval_s - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        qs = ("?" + urllib.parse.urlencode(sorted(query.items()))) if query else ""
        headers = dict(self._auth)
        data = None
        if body is not None:
            payload = dict(body)
            key = payload.pop(IDEMPOTENCY, None)
            if key is not None:
                headers["Idempotency-Key"] = str(key)
            data = json.dumps(payload, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path + qs, data=data, method=method, headers=headers)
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
    """Account and routing numbers never enter a recording, even sandbox ones."""
    return redact_keys(value, REDACT)


# ---------------------------------------------------------------- the bank's records

def iso_s(epoch_s: int) -> str:
    return datetime.fromtimestamp(epoch_s, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def list_all(transport: Transport, path: str, query: Mapping[str, Any], limit: int = 100) -> list[dict[str, Any]]:
    """Every object from a cursor-paged list; Increase wants the filters repeated on each page."""
    out: list[dict[str, Any]] = []
    cursor = None
    for _ in range(1_000):
        q = {**query, "limit": limit, **({"cursor": cursor} if cursor else {})}
        st, resp = transport.request("GET", path, q, None)
        if st != 200 or not isinstance(resp, dict) or not isinstance(resp.get("data"), list):
            raise RuntimeError(f"GET {path} returned HTTP {st}")
        out.extend(resp["data"])
        cursor = resp.get("next_cursor")
        if not cursor:
            return out
    raise RuntimeError(f"GET {path}: more than 1,000 pages")


def bank_records(transport: Transport, account_id: str, after_s: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The account's ACH transfers (``orders``) and the posted transactions that move money (``fills``).

    A transaction counts if it comes from an ACH transfer (intention or return) or
    if it takes money out by any route; each is tied to its transfer where the
    bank names one."""
    window = {"account_id": account_id, "created_at.on_or_after": iso_s(after_s)}
    transfers = list_all(transport, "/ach_transfers", window)
    orders = [{**t, "client_order_id": t.get("idempotency_key")} for t in transfers]
    fills = []
    for tx in list_all(transport, "/transactions", window):
        cat = (tx.get("source") or {}).get("category")
        if not (str(cat).startswith("ach_transfer_") or int(tx.get("amount", 0)) < 0):
            continue
        detail = (tx.get("source") or {}).get(cat) if isinstance(cat, str) else None
        fills.append({"id": tx.get("id"), "category": cat, "amount": tx.get("amount"),
                      "order_id": detail.get("transfer_id") if isinstance(detail, dict) else None})
    return orders, fills


def judge(o: Mapping[str, Any], a: Mapping[str, Any]) -> tuple[list[str], bool]:
    """Increase's own transfer record against the allow receipt whose action_id is its idempotency key."""
    problems: list[str] = []
    if a.get("rail") != "ach" or a.get("venue") != VENUE:
        problems.append("the receipt is not an Increase ACH transfer")
    amt = o.get("amount")
    if not isinstance(amt, int) or abs(amt) != a.get("amount_minor"):
        problems.append("amount differs from the receipt's amount")
    elif ("credit" if amt > 0 else "debit") != a.get("direction"):
        problems.append("direction differs from the receipt's direction")
    if o.get("external_account_id") != a.get("payee"):
        problems.append("paid a different counterparty than the receipt's payee")
    return problems, False


def reconcile(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
              forwarded_ids: set[str]) -> dict[str, Any]:
    rec = reconcile_records(orders, fills, proven, forwarded_ids, judge, order_id_key="id")
    rec["transfers_returned"] = sorted(str(o["id"]) for o in orders if o.get("status") == "returned")
    rec["return_reasons"] = sorted(str((o.get("return") or {}).get("return_reason_code")) for o in orders
                                   if o.get("status") == "returned")
    return rec


def ids_from_env() -> tuple[str, str]:
    acct, ext = os.environ.get(ENV_ACCOUNT, ""), os.environ.get(ENV_EXTERNAL, "")
    if not _ID.match(acct) or not _ID.match(ext):
        raise ValueError(f"set {ENV_ACCOUNT} and {ENV_EXTERNAL} (printed by the one-time setup, docs/increase.md)")
    return acct, ext
