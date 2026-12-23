"""A simulated card issuer with the Increase sandbox API's shape, for offline tests and ``make cards``.

SIMULATED: this is not Increase and proves nothing about Increase. Field names come from
its published OpenAPI file as read on 2026-12-23. The behaviour modelled: a purchase
creates a Real-Time Decision and an event; the answer must arrive within 4 seconds, else
the purchase is declined; an approval creates a card payment that can be increased,
reversed and settled; a settlement can exceed the hold or arrive with no authorization.

The simulator's own choices, because the pages read do not state them: the event is in
the list at once, a question is asked with no webhook subscribed, and a late or second
answer gets HTTP 409.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from anumati.adapters import cards as cd
from anumati.adapters.base import OutcomeUnknown

ACCOUNT, CARD = "account_sim0cards0harness01", "card_sim0cards0harness0001"
ANSWER_US = 4_000_000


def _sim_id(kind: str, n: int) -> str:
    return f"{kind}_sim{hashlib.sha256(f'{kind}/{n}'.encode()).hexdigest()[:17]}"


def iso(us: int) -> str:
    return datetime.fromtimestamp(us / 1_000_000, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SimIssuer:
    def __init__(self, now_us: Callable[[], int] | None = None, page: int = 100) -> None:
        self.now_us = now_us or (lambda: int(datetime(2026, 12, 23, 18, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000)
        self.page = page
        self.balance = 100_000
        self.decisions: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.payments: list[dict[str, Any]] = []
        self.asked: dict[str, tuple[str, dict[str, Any]]] = {}  # open merchant requests: canonical body -> (decision id, body)
        self.answers = 0
        self.n = 0
        self.lose_answer: str | None = None  # "before": never arrives; "after": arrives, its reply is lost
        self.lose_lookup = False

    def _id(self, kind: str) -> str:
        self.n += 1
        return _sim_id(kind, self.n)

    # ------------------------------------------------ the merchant asks

    def start(self, path: str, body: Mapping[str, Any]) -> str:
        now = self.now_us()
        if path == cd.AUTHORIZE:
            what = {k: body.get(k) for k in ("merchant_acceptor_id", "merchant_category_code", "merchant_country")}
            details: dict[str, Any] = {"category": "initial_authorization", "initial_authorization": {}, "incremental_authorization": None}
            card = body.get("card_id")
        else:
            p = self._payment(str(body["card_payment_id"]))
            a = p["elements"][0]["card_authorization"]
            what = {k: a[k] for k in ("merchant_acceptor_id", "merchant_category_code", "merchant_country")}
            details = {"category": "incremental_authorization", "initial_authorization": None,
                       "incremental_authorization": {"card_payment_id": p["id"], "original_card_authorization_id": a["id"]}}
            card = p["card_id"]
        did = self._id("real_time_decision")
        self.decisions[did] = {"id": did, "type": "real_time_decision", "category": cd.QUESTION, "status": "pending", "created_at": iso(now),
                               "timeout_at": iso(now + ANSWER_US), "card_authorization": {
                                   "account_id": ACCOUNT, "card_id": card, "decision": None, "decline": None, "direction": "settlement",
                                   "processing_category": "purchase", "settlement_amount": body["amount"], "settlement_currency": "USD",
                                   "presentment_amount": body["amount"], "presentment_currency": "USD", "partial_approval_capability": "not_supported",
                                   "request_details": details, **what}}
        self.events.append({"id": self._id("event"), "type": "event", "category": cd.EVENT, "associated_object_id": did,
                            "associated_object_type": "real_time_decision", "created_at": iso(now)})
        self.asked[json.dumps([path, dict(body)], sort_keys=True)] = (did, dict(body))
        return did

    # ------------------------------------------------ the issuer's records

    def _payment(self, pid: str) -> dict[str, Any]:
        return next(p for p in self.payments if p["id"] == pid)

    def _add(self, p: dict[str, Any], kind: str, **fields: Any) -> dict[str, Any]:
        x = {"id": self._id(kind), "type": kind, "currency": "USD", **fields}
        p["elements"].append({"category": kind, "created_at": iso(self.now_us()), kind: x})
        return x

    def new_payment(self) -> dict[str, Any]:
        p = {"id": self._id("card_payment"), "type": "card_payment", "account_id": ACCOUNT, "card_id": CARD, "created_at": iso(self.now_us()), "elements": []}
        self.payments.append(p)
        return p

    def authorize(self, amount: int, merchant: str, category: str, country: str, decision_id: str | None) -> dict[str, Any]:
        """An approved authorization on the card. Called directly, it is one the gateway never answered."""
        p = self.new_payment()
        self._add(p, "card_authorization", amount=amount, direction="settlement", processing_category="purchase", card_payment_id=p["id"], merchant_acceptor_id=merchant,
                  merchant_category_code=category, merchant_country=country, pending_transaction_id=self._id("pending_transaction"), real_time_decision_id=decision_id)
        return p

    def increase(self, p: dict[str, Any], amount: int, decision_id: str | None) -> dict[str, Any]:
        a = p["elements"][0]["card_authorization"]
        return self._add(p, "card_increment", amount=amount, card_authorization_id=a["id"], pending_transaction_id=a["pending_transaction_id"],
                         real_time_decision_id=decision_id, updated_authorization_amount=self.held(p) + amount)

    def held(self, p: dict[str, Any]) -> int:
        total = 0
        for el in p["elements"]:
            x = el[el["category"]]
            total += {"card_authorization": x.get("amount"), "card_increment": x.get("amount"), "card_reversal": -x.get("reversal_amount", 0)}.get(el["category"], 0) or 0
        return total

    def settle(self, p: dict[str, Any] | None, amount: int) -> dict[str, Any]:
        """A charge. With no payment it is one nobody authorized."""
        linked = p["elements"][0]["card_authorization"] if p else None
        p = p or self.new_payment()
        return self._add(p, "card_settlement", amount=amount, card_payment_id=p["id"], card_authorization=None,
                         pending_transaction_id=linked["pending_transaction_id"] if linked else None)

    # ------------------------------------------------ the API

    def _finish(self, path: str, body: Mapping[str, Any]) -> tuple[int, Any]:
        key = json.dumps([path, dict(body)], sort_keys=True)
        if key not in self.asked:
            self.start(path, body)
        did, _ = self.asked.pop(key)
        d = self.decisions[did]
        a = d["card_authorization"]
        if d["status"] == "pending":
            d["status"] = "timed_out"
        first = a["request_details"]["incremental_authorization"]
        ok = a["decision"] == "approve" and self.balance >= a["settlement_amount"]
        if not ok:
            p = self._payment(first["card_payment_id"]) if first else self.new_payment()
            x = self._add(p, "card_decline", amount=a["settlement_amount"], direction="settlement", real_time_decision_id=did,
                          merchant_acceptor_id=a["merchant_acceptor_id"], reason="webhook_timed_out" if d["status"] == "timed_out" else "webhook_declined")
            return 200, p if first else {"type": "inbound_card_authorization_simulation_result", "pending_transaction": None,
                                         "declined_transaction": {"id": self._id("declined_transaction"), "source": {"category": "card_decline", "card_decline": x}}}
        self.balance -= a["settlement_amount"]
        if first:
            p = self._payment(first["card_payment_id"])
            self.increase(p, a["settlement_amount"], did)
            return 200, p
        p = self.authorize(a["settlement_amount"], a["merchant_acceptor_id"], a["merchant_category_code"], a["merchant_country"], did)
        x = p["elements"][0]["card_authorization"]
        return 200, {"type": "inbound_card_authorization_simulation_result", "declined_transaction": None,
                     "pending_transaction": {"id": x["pending_transaction_id"], "source": {"category": "card_authorization", "card_authorization": x}}}

    def _answer(self, did: str, body: Mapping[str, Any]) -> tuple[int, Any]:
        self.answers += 1
        if self.lose_answer == "before":
            raise OutcomeUnknown("simulated: the answer never arrived")
        d = self.decisions.get(did)
        if d is None:
            return 404, {"type": "object_not_found_error", "status": 404}
        if d["status"] != "pending" or iso(self.now_us()) > d["timeout_at"]:
            return 409, {"type": "invalid_operation_error", "status": 409}
        d["status"] = "responded"
        d["card_authorization"].update(body["card_authorization"])
        if self.lose_answer == "after":
            raise OutcomeUnknown("simulated: the reply was lost")
        return 200, d

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None, body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        st, resp = self._request(method, path, query or {}, body or {})
        return st, json.loads(json.dumps(resp))  # a caller keeps what was true then, not a live view

    def _request(self, method: str, path: str, q: Mapping[str, Any], body: Mapping[str, Any]) -> tuple[int, Any]:
        part = path.split("/")
        if method == "GET" and path == f"/cards/{CARD}":
            return 200, {"id": CARD, "type": "card", "status": "active", "account_id": ACCOUNT, "last4": "0000", "authorization_controls": None}
        if method == "GET" and path == f"/accounts/{ACCOUNT}/balance":
            return 200, {"account_id": ACCOUNT, "available_balance": self.balance, "current_balance": self.balance, "type": "balance_lookup"}
        if method == "GET" and path in ("/events", "/card_payments"):
            rows = [r for r in (self.events if path == "/events" else self.payments) if r["created_at"] >= str(q.get("created_at.on_or_after", ""))]
            rows = sorted(rows, key=lambda r: r["created_at"], reverse=True)
            start = int(str(q.get("cursor", "cursor_0")).removeprefix("cursor_"))
            end = start + min(int(q.get("limit", 100)), self.page)
            return 200, {"data": rows[start:end], "next_cursor": f"cursor_{end}" if end < len(rows) else None}
        if part[1] == "real_time_decisions":
            if method == "POST" and part[-1] == "action":
                return self._answer(part[2], body)
            if self.lose_lookup:
                raise OutcomeUnknown("simulated: the lookup was lost")
            return (200, self.decisions[part[2]]) if part[2] in self.decisions else (404, {"type": "object_not_found_error"})
        if method == "POST" and path in (cd.AUTHORIZE, cd.INCREASE):
            return self._finish(path, body)
        if method == "POST" and path == cd.REVERSE:
            p = self._payment(str(body["card_payment_id"]))
            left = self.held(p) - body["amount"]
            self._add(p, "card_reversal", reversal_amount=body["amount"], updated_authorization_amount=left,
                      card_authorization_id=p["elements"][0]["card_authorization"]["id"])
            return 200, p
        if method == "POST" and path == cd.SETTLE:
            want = body.get("pending_transaction_id")
            linked = [p for p in self.payments if p["elements"][0].get("card_authorization", {}).get("pending_transaction_id") == want]
            x = self.settle(linked[0] if linked else None, body.get("amount", self.held(linked[0]) if linked else 100))
            return 200, {"id": self._id("transaction"), "type": "transaction", "amount": -x["amount"], "source": {"category": "card_settlement", "card_settlement": x}}
        return 404, {"type": "object_not_found_error", "status": 404}
