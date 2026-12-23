"""Card authorizations on the Increase sandbox (M13, decisions 0018, 0019 and 0020).

On every other rail the agent asks and the gateway sends. Here a merchant asks the
issuer for money, the issuer asks the gateway "approve or decline?", and the gateway
answers. An approval is sent only for an allow receipt that is already on disk.

One purchase, end to end:

1. find the issuer's new question by polling its event list (nothing connects in);
2. read the question, a Real-Time Decision with the amount, merchant id, category and country;
3. decide it with the real ``check()`` through the durable log. The ``action_id`` is
   derived from the agent and the issuer's decision id, so the issuer's own payment
   record leads to the receipt;
4. answer once. A lost reply is looked up, never resent. No answer means declined.

What is not an ordinary purchase in dollars (cash, fuel pumps, refunds, zero amounts) is
declined before a decision. Amounts are whole or nothing: no partial approvals.

Afterwards the issuer's payment records are read and matched to proven allow receipts.
Settlements are not asked about beforehand, so an overcharge or a charge with no
authorization can only be found here.

Facts were read from increase.com's documentation and its published OpenAPI file on
2026-12-23 (docs/environments.md). Only ``https://sandbox.increase.com`` is reachable.
"""

from __future__ import annotations

import contextlib
import re
import threading
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from anumati.adapters import increase as inc
from anumati.adapters.base import (
    AdapterRefused,
    Clock,
    Gateway,
    OutcomeUnknown,
    Submitted,
    Transport,
    reconcile_records,
    redact_keys,
)
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry
from anumati.ids import derive_action_id

VENUE = "increase-sandbox-cards"
ENV_CARD = "INCREASE_SANDBOX_CARD_ID"
QUESTION = "card_authorization_requested"
EVENT = f"real_time_decision.{QUESTION}"
AUTHORIZE, INCREASE = "/simulations/card_authorizations", "/simulations/card_increments"
REVERSE, SETTLE = "/simulations/card_reversals", "/simulations/card_settlements"
MIN_TIME_LEFT_US = 500_000
POLL_US, MAX_POLLS = 100_000, 40
MAX_CENTS = 10**10
QUICK_S, SLOW_S = 1.0, 30.0  # HTTP timeouts: while the issuer waits for an answer, and otherwise
_DECISION_ID = re.compile(r"^[a-z0-9_]{1,200}\Z")
_MERCHANT = re.compile(r"^[!-~]([ -~]{0,198}[!-~])?\Z")
_CATEGORY = re.compile(r"^[0-9]{4}\Z")
_COUNTRY = re.compile(r"^[A-Z]{2}\Z")
_OBJ = r"[a-z0-9_]+"
CARD_PATHS = tuple(re.compile(p) for p in (
    rf"^/cards/{_OBJ}\Z", rf"^/accounts/{_OBJ}/balance\Z", r"^/events\Z", r"^/card_payments\Z", rf"^/card_payments/{_OBJ}\Z",
    rf"^/real_time_decisions/{_OBJ}(/action)?\Z", r"^/simulations/card_(authorizations|increments|reversals|settlements)\Z"))
REDACT = {"last4", "bin", "expiration_month", "expiration_year", "billing_address", "cardholder_name", "cardholder_address", "account_number", "routing_number"}
DECLINE_REASON = {"over_notional": "exceeds_approval_limit", "ancestor_cap_exhausted": "exceeds_approval_limit", "velocity": "exceeds_approval_limit",
                  "merchant_category_not_allowed": "transaction_never_allowed", "payee_not_allowed": "transaction_never_allowed",
                  "scope_not_granted": "transaction_never_allowed"}


# ---------------------------------------------------------------- the question becomes an action

def mapper(card_id: str, first_action: Callable[[str], str]) -> Callable[[Mapping[str, Any]], dict[str, Any]]:
    """``to_action`` for the one card this gateway answers for.

    ``first_action`` gives the ``action_id`` of a first authorization from the issuer's
    authorization id; for one this gateway never allowed it gives an id nothing matches.
    """

    def to_action(d: Mapping[str, Any]) -> dict[str, Any]:
        a = d.get("card_authorization")
        if d.get("category") != QUESTION or not isinstance(a, Mapping):
            raise AdapterRefused("unsupported_kind", "not a card authorization question")
        if d.get("status") != "pending":
            raise AdapterRefused("not_pending", "the issuer is no longer waiting for this answer")
        if a.get("card_id") != card_id:
            raise AdapterRefused("unknown_card", "not the card this gateway answers for")
        if a.get("direction") != "settlement" or a.get("processing_category") != "purchase":
            raise AdapterRefused("unsupported_kind", f"{a.get('direction')}/{a.get('processing_category')} is not an ordinary purchase")
        amount = a.get("settlement_amount")
        if not isinstance(amount, int) or isinstance(amount, bool) or not 0 < amount <= MAX_CENTS:
            raise AdapterRefused("bad_amount", "the amount must be a positive whole number of cents")
        if a.get("settlement_currency") != "USD":
            raise AdapterRefused("unsupported_currency", "only dollars")
        for field, rule, code in (("merchant_acceptor_id", _MERCHANT, "bad_merchant"), ("merchant_category_code", _CATEGORY, "bad_category"),
                                  ("merchant_country", _COUNTRY, "bad_country")):
            if not isinstance(a.get(field), str) or not rule.match(a[field]):
                raise AdapterRefused(code, f"{field} is missing or malformed")
        out = {"rail": "card", "venue": VENUE, "currency": "USD", "amount_minor": amount, "payee": a["merchant_acceptor_id"],
               "merchant_category": a["merchant_category_code"], "merchant_country": a["merchant_country"]}
        details = a.get("request_details")
        if not isinstance(details, Mapping):
            raise AdapterRefused("unsupported_kind", "the question does not say what kind of request it is")
        if details.get("category") == "initial_authorization":
            return {**out, "authorization_kind": "initial"}
        increase = details.get("incremental_authorization")
        first = increase.get("original_card_authorization_id") if isinstance(increase, Mapping) else None
        if details.get("category") != "incremental_authorization" or not isinstance(first, str) or not first:
            raise AdapterRefused("unsupported_kind", "neither a first authorization nor an increase that names one")
        return {**out, "authorization_kind": "increment", "original_action_id": first_action(first)}

    return to_action


def check_deadline(d: Mapping[str, Any], now_us: int) -> None:
    try:
        at = datetime.fromisoformat(d["timeout_at"])
        if at.tzinfo is None:
            raise ValueError("no offset from UTC")
        left = int(at.timestamp() * 1_000_000) - now_us
    except (KeyError, TypeError, ValueError, OverflowError):
        raise AdapterRefused("too_late", "the question carries no readable deadline") from None
    if left < MIN_TIME_LEFT_US:
        raise AdapterRefused("too_late", f"{left // 1000} ms left to answer")


# ---------------------------------------------------------------- the answer

def approve(transport: Transport, d: Mapping[str, Any], action_id: str) -> tuple[int, Any]:
    """Send one approval. If its reply is lost, look the question up; never send again."""
    path = f"/real_time_decisions/{d['id']}"
    try:
        return transport.request("POST", f"{path}/action", None, {"card_authorization": {"decision": "approve"}})
    except OutcomeUnknown:
        st, seen = transport.request("GET", path)  # a second lost reply is raised as it is
        if st == 200 and isinstance(seen, dict) and seen.get("status") == "responded" and (seen.get("card_authorization") or {}).get("decision") == "approve":
            return 200, seen
        raise


def decline(transport: Transport, d: Mapping[str, Any], reason: str) -> bool:
    """Send one decline. If it is lost the question times out, which also declines."""
    try:
        st, _ = transport.request("POST", f"/real_time_decisions/{d['id']}/action", None,
                                  {"card_authorization": {"decision": "decline", "decline": {"reason": DECLINE_REASON.get(reason, "other")}}})
    except OutcomeUnknown:
        return False
    return st == 200


class CardGateway(Gateway):
    """Answers the issuer's questions about one card, held by one agent.

    ``answer`` is the way in for the issuer's questions. ``submit`` drives the test run and
    takes one of three orders. ``{"purchase": ...}`` and ``{"increase": ...}`` make the
    sandbox's simulated merchant ask for money, then ``answer`` the question that arrives.
    ``{"made_up": ...}`` decides a question the issuer never asked, so there is nobody to
    decline to; a real question, which always carries a deadline, is refused there.
    """

    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry, policy: Policy,
                 policy_doc: Mapping[str, Any], card_id: str, agent: str, merchant: Any = None, forward_denies: bool = False) -> None:
        super().__init__(transport, clock, log, state, registry, policy, policy_doc, mapper(card_id, self.first_action), approve, forward_denies)
        self.card_id = card_id
        self.agent = agent
        self.merchant = merchant  # starts the simulated merchant's request, which stays open until the question is answered
        self.first: dict[str, str] = {}  # issuer's authorization id -> action_id of the first authorization
        self.payments: list[dict[str, str]] = []
        self.approved: set[str] = set()  # action ids of approvals the issuer recorded, increases included
        self.seen: set[str] = set()
        self.answered: set[str] = set()  # questions this gateway has already dealt with, decided or not
        self.declines_sent = 0

    def first_action(self, authorization_id: str) -> str:
        return self.first.get(authorization_id) or derive_action_id(self.agent, f"no allowed first authorization {authorization_id}")

    def answer(self, d: Mapping[str, Any], **who: Any) -> Submitted:
        """Decide one question and answer it, once. Whatever is not ours to answer is left to the issuer, which declines."""
        did, asked = d.get("id"), d.get("card_authorization")
        if not isinstance(did, str) or not _DECISION_ID.match(did):
            return Submitted(receipt=None, refused="bad_question")
        if isinstance(asked, Mapping) and asked.get("card_id") != self.card_id:
            return Submitted(receipt=None, refused="unknown_card")
        if who.get("by") != self.agent:  # the card is this agent's; another name would give the question a second action_id
            return Submitted(receipt=None, refused="wrong_agent")
        if derive_action_id(self.agent, did) in self.state.decided_action_ids:  # the log's own memory, so it survives a restart
            return super().submit(d, idempotency_key=did, **who)  # a denial for the record; no second answer
        if did in self.answered:
            return Submitted(receipt=None, refused="already_answered")
        try:
            check_deadline(d, self.clock.now_us())
        except AdapterRefused as e:
            return Submitted(receipt=None, refused=e.code)  # too late to matter: the issuer declines by itself
        self.answered.add(did)
        s = super().submit(d, idempotency_key=did, **who)
        if s.forwarded or s.refused == "not_pending":
            return s
        self.declines_sent += 1
        decline(self.transport, d, s.receipt["reason_code"] if s.receipt else "other")
        return s

    def _get(self, path: str, query: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """One read while polling. A failed read is empty, not the end of the run: reading again is safe."""
        try:
            st, resp = self.transport.request("GET", path, query)
        except OutcomeUnknown:
            return {}
        return resp if st == 200 and isinstance(resp, dict) else {}

    def next_question(self, since_s: int) -> dict[str, Any]:
        query = {"category.in": EVENT, "created_at.on_or_after": inc.iso_s(since_s), "order_by.field": "created_at", "order_by.direction": "descending", "limit": 20}
        for _ in range(MAX_POLLS):
            for ev in self._get("/events", query).get("data") or []:
                did = ev.get("associated_object_id") if isinstance(ev, dict) else None
                if not isinstance(did, str) or not _DECISION_ID.match(did) or did in self.seen:
                    continue
                d = self._get(f"/real_time_decisions/{did}")
                if not d:
                    continue  # not read this time: the next poll tries again
                self.seen.add(did)
                asked = d.get("card_authorization")
                if d.get("status") == "pending" and isinstance(asked, dict) and asked.get("card_id") == self.card_id:
                    return d
            self.clock.sleep_us(POLL_US)
        raise RuntimeError("the issuer asked no question that polling could find (decision 0019, open point)")

    def submit(self, order: Mapping[str, Any], *, by: str, grant: str | None, idempotency_key: str, principal_account: str,
               policy_version: str | None = None, client_skew_us: int = 0) -> Submitted:
        who = {"by": by, "grant": grant, "principal_account": principal_account, "policy_version": policy_version, "client_skew_us": client_skew_us}
        if "made_up" in order:
            q = order["made_up"]
            if "timeout_at" in q:
                raise ValueError("a real question goes to answer()")
            return super().submit(q, idempotency_key=str(q["id"]), **who)  # type: ignore[arg-type]
        if "purchase" in order:
            path, body = AUTHORIZE, {"card_id": self.card_id, **order["purchase"]}
        else:
            path, body = INCREASE, {"card_payment_id": self.payments[order["increase"]["of"]]["payment"], "amount": order["increase"]["amount"]}
        since = self.clock.now_us() // 1_000_000 - 5
        if self.merchant is not None:
            self.merchant.start(path, body)
        try:
            d = self.next_question(since)
            s = self.answer(d, **who)
        except Exception:
            if self.merchant is not None:  # do not leave the merchant's request open behind the error
                with contextlib.suppress(OutcomeUnknown):
                    self.transport.request("POST", path, None, body)
            raise
        s.status, s.response = self.transport.request("POST", path, None, body)  # the merchant's request ends once we have answered
        if s.forwarded and s.receipt is not None:
            self._remember(path, s, d["id"])
        return s

    def _remember(self, path: str, s: Submitted, decision_id: str) -> None:
        held = held_by(path, s.response)
        if held is None or s.receipt is None:
            return
        s.response = held
        self.approved.add(s.receipt["action"]["action_id"])
        if path == AUTHORIZE:
            self.first[held["id"]] = s.receipt["action"]["action_id"]
            self.payments.append({"authorization": held["id"], "payment": held["payment"], "pending": held["pending"], "decision": decision_id})


def held_by(path: str, resp: Any) -> dict[str, str] | None:
    """The authorization or increase the issuer recorded after an approval, or None if it recorded a decline."""
    try:
        if path == AUTHORIZE:
            a = resp["pending_transaction"]["source"]["card_authorization"]
            return {"id": a["id"], "payment": a["card_payment_id"], "pending": resp["pending_transaction"]["id"]}
        last = resp["elements"][-1]
        i = last["card_increment"]
        return {"id": i["id"], "payment": resp["id"], "pending": i["pending_transaction_id"]}
    except (KeyError, TypeError, IndexError):
        return None


# ---------------------------------------------------------------- live transport

class LiveTransport(inc.LiveTransport):
    """Increase's sandbox only, and only the paths this run uses.

    The simulated merchant's request stays open while the issuer waits for an answer, so
    ``start`` sends it from a second connection and ``request`` collects its reply.
    """

    def __init__(self, base: str = inc.SANDBOX_BASE_URL, api_key: str | None = None) -> None:
        super().__init__(base, api_key, min_interval_s=0.1)
        self._paths = CARD_PATHS
        self._key = api_key
        self._open: dict[str, Any] | None = None

    def start(self, path: str, body: Mapping[str, Any]) -> None:
        if path not in (AUTHORIZE, INCREASE) or self._open is not None:
            raise ValueError("one simulated merchant request at a time")
        side = LiveTransport(self.base, self._key)
        box: dict[str, Any] = {"path": path, "body": dict(body)}

        def send() -> None:
            try:
                box["reply"] = side.request("POST", path, None, body)
            except Exception as e:  # handed to the caller in request()
                box["error"] = e

        box["thread"] = threading.Thread(target=send, daemon=True)
        box["thread"].start()
        self._open = box

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        box = self._open
        if box is None or method != "POST" or path != box["path"] or dict(body or {}) != box["body"]:
            self.timeout_s = QUICK_S if path.startswith(("/events", "/real_time_decisions/")) else SLOW_S
            return super().request(method, path, query, body)
        self._open = None
        box["thread"].join(SLOW_S + 5)
        if "reply" in box:
            st, resp = box["reply"]
            return int(st), resp
        raise box.get("error") or OutcomeUnknown(f"POST {path}: no reply")


def redact_response(path: str, value: Any) -> Any:
    """Card details and addresses never enter a recording, even sandbox ones."""
    return redact_keys(value, REDACT)


# ---------------------------------------------------------------- the issuer's records

def issuer_records(transport: Transport, account_id: str, card_id: str, agent: str, after_s: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Approved authorizations and increases (``orders``) and charges against them (``fills``), from the issuer's payments."""
    window = {"account_id": account_id, "card_id": card_id, "created_at.on_or_after": inc.iso_s(after_s)}
    orders: list[dict[str, Any]] = []
    fills: list[dict[str, Any]] = []
    for p in inc.list_all(transport, "/card_payments", window):
        first: dict[str, Any] = {}
        pending: dict[str, str] = {}
        for el in p.get("elements", []):
            kind = el.get("category")
            x = el.get(kind) or {}
            did = x.get("real_time_decision_id")
            base = {"id": x.get("id"), "card_payment_id": p.get("id"), "amount_minor": x.get("amount"), "currency": x.get("currency"), "decision_id": did,
                    "client_order_id": derive_action_id(agent, did) if isinstance(did, str) else None}
            if kind in ("card_authorization", "card_financial") and x.get("direction") != "refund":
                row = {**base, "kind": "initial", "payee": x.get("merchant_acceptor_id"), "merchant_category": x.get("merchant_category_code"),
                       "merchant_country": x.get("merchant_country")}
                orders.append(row if kind == "card_authorization" else {**row, "charged": True})  # one message: nothing more may be charged
                if kind == "card_authorization":
                    first[str(x.get("id"))] = row
                    pending[str(x.get("pending_transaction_id"))] = str(x.get("id"))
            elif kind == "card_increment":  # an increase does not repeat the merchant: it is the first authorization's
                f = first.get(str(x.get("card_authorization_id")), {})
                pending.setdefault(str(x.get("pending_transaction_id")), str(x.get("card_authorization_id")))
                orders.append({**base, "kind": "increment", **{k: f.get(k) for k in ("payee", "merchant_category", "merchant_country")},
                               "original_action_id": f.get("client_order_id")})
            elif kind in ("card_settlement", "card_fuel_confirmation"):  # a fuel pump raises the hold with no question
                fills.append({"id": x.get("id", f"{p.get('id')}/{kind}"), "card_payment_id": p.get("id"), "amount_minor": x.get("amount"), "currency": x.get("currency"),
                              "order_id": x.get("card_authorization") or pending.get(str(x.get("pending_transaction_id"))) if kind == "card_settlement" else None})
    return orders, fills


def judge(o: Mapping[str, Any], a: Mapping[str, Any]) -> tuple[list[str], bool]:
    """The issuer's own record against the allow receipt that its decision id leads to."""
    problems = [] if a.get("rail") == "card" and a.get("venue") == VENUE else ["the receipt is not for this card venue"]
    problems += ["a second approval for one receipt"] if o.get("again") else []
    problems += [f"{what} differs from the receipt" for what, mine, theirs in (
        ("amount", a.get("amount_minor"), o.get("amount_minor")), ("currency", a.get("currency"), o.get("currency")),
        ("merchant", a.get("payee"), o.get("payee")), ("category", a.get("merchant_category"), o.get("merchant_category")),
        ("country", a.get("merchant_country"), o.get("merchant_country")), ("kind", a.get("authorization_kind"), o.get("kind")),
        ("first authorization", a.get("original_action_id"), o.get("original_action_id"))) if mine != theirs]
    return problems, False


def reconcile(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]], approved: set[str]) -> dict[str, Any]:
    """Every approval needs a proven allow, and settlements may not add up to more than was allowed."""
    allowed: dict[str, int] = {}
    used: set[str] = set()
    rows: list[dict[str, Any]] = []
    for o in orders:
        aid = str(o["client_order_id"])
        r = proven.get(aid)
        if aid in used:  # a receipt allows one approval
            o = {**o, "again": True}
        rows.append(o)
        if r is None or judge(o, r["action"])[0]:
            continue
        used.add(aid)
        if not o.get("charged"):
            allowed[o["card_payment_id"]] = allowed.get(o["card_payment_id"], 0) + r["action"]["amount_minor"]
    settled: dict[str, int] = {}
    over: list[str] = []
    checked = []
    for f in fills:
        pid = f["card_payment_id"]
        settled[pid] = settled.get(pid, 0) + (f["amount_minor"] if isinstance(f["amount_minor"], int) and f["currency"] == "USD" else MAX_CENTS)
        if f["order_id"] is not None and settled[pid] > allowed.get(pid, 0):
            over.append(str(f["id"]))
            f = {**f, "order_id": None}
        checked.append(f)
    rec = reconcile_records(rows, checked, proven, approved, judge, order_id_key="id")
    rec["settled_above_approved_total"] = over
    return rec
