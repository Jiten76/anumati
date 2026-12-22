"""A simulated bank with the Increase sandbox API's shape, for offline tests and ``make increase``.

SIMULATED: this is not Increase and proves nothing about Increase. Modelled on
increase.com/documentation as read on 2026-12-21: POST /ach_transfers with a signed
amount in cents (positive credit, negative debit) and the Idempotency-Key header
(the same key with the same body returns the original transfer; with a different
body, 409); cursor-paged lists ({data, next_cursor}, limit at most 100, filters
repeated); the submit, settle and return simulations; returns carrying
return_reason_code; posted transactions with source.category and transfer_id.

Two choices here are the simulator's own, because the docs read do not state
them: a new transfer starts ``pending_submission``, and the ACH intention
transaction posts when the transfer is submitted (a return then posts an
offsetting one). The first live recording will show what Increase does.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from anumati.adapters import increase as inc

ACCOUNT = "account_sim0harness0001"
LINKED = "external_account_sim0linked0001"
START_BALANCE = 100_000_00  # $100,000.00 simulated


def _sim_id(kind: str, n: int) -> str:
    return f"{kind}_sim{hashlib.sha256(f'{kind}/{n}'.encode()).hexdigest()[:17]}"


class SimBank:
    def __init__(self, start: datetime = datetime(2026, 12, 21, 15, 0, 5, tzinfo=UTC), page: int = 100) -> None:
        self.start = start
        self.page = page
        self.balance = START_BALANCE
        self.transfers: list[dict[str, Any]] = []
        self.transactions: list[dict[str, Any]] = []
        self.keys: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        self.n = 0
        self.requests = 0

    def _now(self) -> str:
        self.n += 1
        return (self.start + timedelta(milliseconds=self.n)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _post_tx(self, t: dict[str, Any], category: str, amount: int, extra: dict[str, Any]) -> None:
        self.balance += amount
        self.transactions.append({"id": _sim_id("transaction", len(self.transactions)), "account_id": ACCOUNT,
                                  "amount": amount, "currency": "USD", "created_at": self._now(), "type": "transaction",
                                  "source": {"category": category, category: {"transfer_id": t["id"], **extra}}})

    def inject_transfer(self, amount: int, external_account_id: str, key: str | None) -> dict[str, Any]:
        """A transfer created on the account without the gateway (the bypass test), then submitted."""
        t = self._create({"account_id": ACCOUNT, "amount": amount, "external_account_id": external_account_id,
                          "individual_name": "bypass", "company_name": "bypass"}, key)
        self._submit(t)
        return t

    def _create(self, b: Mapping[str, Any], key: str | None) -> dict[str, Any]:
        t = {"id": _sim_id("ach_transfer", len(self.transfers)), "type": "ach_transfer", "account_id": b["account_id"],
             "amount": b["amount"], "currency": "USD", "external_account_id": b.get("external_account_id"),
             "account_number": "987654321", "routing_number": "101050001", "individual_name": b.get("individual_name"),
             "company_name": b.get("company_name"), "standard_entry_class_code": b.get("standard_entry_class_code", "corporate_credit_or_debit"),
             "status": "pending_submission", "idempotency_key": key, "created_at": self._now(), "return": None,
             "settlement": None}
        self.transfers.append(t)
        return t

    def _submit(self, t: dict[str, Any]) -> None:
        t["status"] = "submitted"
        self._post_tx(t, "ach_transfer_intention", -t["amount"],
                      {"amount": t["amount"], "account_number": "987654321", "routing_number": "101050001"})

    def _find(self, tid: str) -> dict[str, Any] | None:
        return next((t for t in self.transfers if t["id"] == tid), None)

    def _list(self, rows: list[dict[str, Any]], q: Mapping[str, Any]) -> tuple[int, Any]:
        after = str(q.get("created_at.on_or_after", ""))
        acct = q.get("account_id")
        sel = [r for r in rows if r["created_at"] >= after and (acct is None or r["account_id"] == acct)]
        sel.sort(key=lambda r: r["created_at"], reverse=True)  # newest first
        limit = min(int(q.get("limit", 100)), 100, self.page)
        start = int(q["cursor"].removeprefix("cursor_")) if q.get("cursor") else 0
        page = sel[start:start + limit]
        nxt = f"cursor_{start + limit}" if start + limit < len(sel) else None
        return 200, {"data": page, "next_cursor": nxt}

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        self.requests += 1
        q = query or {}
        if method == "GET" and path == f"/accounts/{ACCOUNT}":
            return 200, {"id": ACCOUNT, "name": "anumati-harness", "status": "open", "currency": "USD", "type": "account"}
        if method == "GET" and path == f"/accounts/{ACCOUNT}/balance":
            return 200, {"account_id": ACCOUNT, "available_balance": self.balance, "current_balance": self.balance,
                         "type": "balance_lookup"}
        if method == "GET" and path == f"/external_accounts/{LINKED}":
            return 200, {"id": LINKED, "status": "active", "description": "linked (simulated)", "account_holder": "individual",
                         "funding": "checking", "account_number": "123456789", "routing_number": "101050001",
                         "type": "external_account"}
        if method == "GET" and path.startswith("/accounts/") or method == "GET" and path.startswith("/external_accounts/"):
            return 404, {"type": "object_not_found_error", "status": 404}
        if method == "POST" and path == "/ach_transfers":
            b = dict(body or {})
            key = b.pop(inc.IDEMPOTENCY, None)
            if key is not None and key in self.keys:
                prev_body, t = self.keys[key]
                if prev_body != b:
                    return 409, {"type": "idempotency_key_already_used_error", "status": 409, "resource_id": t["id"]}
                return 200, dict(t)
            if b.get("account_id") != ACCOUNT:
                return 404, {"type": "object_not_found_error", "status": 404}
            t = self._create(b, key)
            if key is not None:
                self.keys[key] = (b, t)
            return 200, dict(t)
        if method == "POST" and path.startswith("/simulations/ach_transfers/"):
            _, _, _, tid, action = path.split("/")
            found = self._find(tid)
            if found is None:
                return 404, {"type": "object_not_found_error", "status": 404}
            t = found
            if action == "submit":
                if t["status"] not in ("pending_approval", "pending_submission"):
                    return 409, {"type": "invalid_operation_error", "status": 409}
                self._submit(t)
            elif action == "settle":
                if t["status"] == "pending_submission":
                    self._submit(t)
                if t["status"] != "submitted":
                    return 409, {"type": "invalid_operation_error", "status": 409}
                t["settlement"] = {"settled_at": self._now()}
            elif action == "return":
                if t["status"] != "submitted":
                    return 409, {"type": "invalid_operation_error", "status": 409}
                reason = (body or {}).get("reason", "no_account")
                t["status"] = "returned"
                self._post_tx(t, "ach_transfer_return", t["amount"], {"return_reason_code": reason})
                t["return"] = {"return_reason_code": reason, "transaction_id": self.transactions[-1]["id"], "transfer_id": t["id"]}
            return 200, dict(t)
        if method == "GET" and path == "/ach_transfers":
            return self._list(self.transfers, q)
        if method == "GET" and path == "/transactions":
            return self._list(self.transactions, q)
        return 404, {"type": "not_found", "status": 404}
