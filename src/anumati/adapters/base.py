"""What every adapter shares: clocks, recording and replay, the gateway, reconciliation.

A venue module supplies only what is venue-specific: how its request becomes an
Anumati action (``to_action``), how an allowed request is sent (``forward``), how
its own order record is judged against a receipt (``judge``), and its live
transport with its host guard.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry
from anumati.harness import _receipt_body
from anumati.ids import derive_action_id


class AdapterRefused(ValueError):
    """The request was refused before any decision (malformed or unsupported)."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


class OutcomeUnknown(RuntimeError):
    """The request may or may not have reached the venue (timeout, dropped connection, 408, 5xx)."""


class ReplayMismatch(AssertionError):
    pass


# ---------------------------------------------------------------- clocks

class Clock(Protocol):
    source: str

    def now_us(self) -> int: ...
    def sleep_us(self, us: int) -> None: ...


class WallClock:
    source = "system-utc"

    def now_us(self) -> int:
        return time.time_ns() // 1000

    def sleep_us(self, us: int) -> None:
        time.sleep(us / 1e6)


class SimClock:
    """Virtual time: each reading advances ``step_us``; sleeping advances by the amount."""

    source = "simulated"

    def __init__(self, start_us: int, step_us: int = 1_000) -> None:
        self.t = start_us
        self.step = step_us

    def now_us(self) -> int:
        self.t += self.step
        return self.t

    def sleep_us(self, us: int) -> None:
        self.t += us


class RecordingClock:
    def __init__(self, inner: Clock) -> None:
        self.inner = inner
        self.source = inner.source
        self.readings: list[int] = []

    def now_us(self) -> int:
        t = self.inner.now_us()
        self.readings.append(t)
        return t

    def sleep_us(self, us: int) -> None:
        self.inner.sleep_us(us)


class ReplayClock:
    def __init__(self, source: str, readings: list[int]) -> None:
        self.source = source
        self.readings = list(readings)
        self.i = 0

    def now_us(self) -> int:
        if self.i >= len(self.readings):
            raise ReplayMismatch("the run read the clock more times than the recording holds")
        t = self.readings[self.i]
        self.i += 1
        return t

    def sleep_us(self, us: int) -> None:
        return None


# ---------------------------------------------------------------- transports

class Transport(Protocol):
    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]: ...


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A live transport never follows a redirect: the host guard must hold for every request."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise urllib.error.HTTPError(args[1].full_url if len(args) > 1 else "", 399, "redirect refused", None, None)  # type: ignore[arg-type]


def redact_keys(value: Any, keys: set[str]) -> Any:
    if isinstance(value, dict):
        return {k: ("redacted" if k in keys else redact_keys(v, keys)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_keys(v, keys) for v in value]
    return value


@dataclass
class RecordingTransport:
    """Wraps a transport and keeps every exchange, redacted. Headers are never seen here."""

    inner: Transport
    redact: Callable[[str, Any], Any] = lambda path, resp: resp
    exchanges: list[dict[str, Any]] = field(default_factory=list)

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        rec: dict[str, Any] = {"seq": len(self.exchanges), "method": method, "path": path,
                               "query": dict(query) if query else None, "request": dict(body) if body is not None else None}
        try:
            status, resp = self.inner.request(method, path, query, body)
        except OutcomeUnknown as e:
            rec.update(status=None, response=None, outcome_unknown=str(e))
            self.exchanges.append(rec)
            raise
        resp = self.redact(path, resp)
        rec.update(status=status, response=resp)
        self.exchanges.append(rec)
        return status, resp


class ReplayTransport:
    """Serves a recording in order and fails on any request that differs from what was recorded."""

    def __init__(self, exchanges: list[dict[str, Any]]) -> None:
        self.exchanges = exchanges
        self.i = 0

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        if self.i >= len(self.exchanges):
            raise ReplayMismatch(f"request {method} {path} is beyond the end of the recording")
        rec = self.exchanges[self.i]
        got = {"method": method, "path": path, "query": dict(query) if query else None, "request": dict(body) if body is not None else None}
        want = {k: rec[k] for k in got}
        if got != want:
            raise ReplayMismatch(f"exchange {self.i} differs from the recording: {got} != {want}")
        self.i += 1
        if rec.get("outcome_unknown"):
            raise OutcomeUnknown(rec["outcome_unknown"])
        return rec["status"], rec["response"]

    def finished(self) -> bool:
        return self.i == len(self.exchanges)


# ---------------------------------------------------------------- the gateway

@dataclass
class Submitted:
    receipt: dict[str, Any] | None
    refused: str | None = None
    status: int | None = None
    response: Any = None
    forwarded: bool = False


Forward = Callable[[Transport, Mapping[str, Any], str], tuple[int, Any]]


class Gateway:
    """One region's boundary in front of a venue: map, decide durably, forward only an allow."""

    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry,
                 policy: Policy, policy_doc: Mapping[str, Any], to_action: Callable[[Mapping[str, Any]], dict[str, Any]],
                 forward: Forward, forward_denies: bool = False) -> None:
        self.transport = transport
        self.clock = clock
        self.log = log
        self.state = state
        self.registry = registry
        self.policy = policy
        self.policy_doc = policy_doc
        self.to_action = to_action
        self.forward = forward
        self.forward_denies = forward_denies  # a deliberately broken gateway, for the bypass test only
        self.forwarded = 0

    def _receipt(self, action: Mapping[str, Any], result: Any, now_us: int, state: RegionState) -> dict[str, Any]:
        body = _receipt_body(action, result, now_us, state, self.policy_doc)
        body["decided_at"]["clock_source"] = self.clock.source
        return body

    def submit(self, order: Mapping[str, Any], *, by: str, grant: str | None, idempotency_key: str, principal_account: str,
               policy_version: str | None = None, client_skew_us: int = 0) -> Submitted:
        try:
            fields = self.to_action(order)
        except AdapterRefused as e:
            return Submitted(receipt=None, refused=e.code)
        now = self.clock.now_us()
        self.state.revocation_watermark_us = now  # this region's revocation authority is local and current
        action = {"action_id": derive_action_id(by, idempotency_key), "by": by, "grant": grant,
                  "principal_account": principal_account, "policy_version": policy_version or self.policy.version,
                  "client_ts_us": now + client_skew_us, **fields}
        receipt = self.log.decide([(action, now)], self.state, self.registry, self.policy, self._receipt)[0]
        if receipt["decision"] != "allow" and not self.forward_denies:
            return Submitted(receipt=receipt)
        self.forwarded += 1
        status, resp = self.forward(self.transport, order, action["action_id"])
        return Submitted(receipt=receipt, status=status, response=resp, forwarded=True)


# ---------------------------------------------------------------- reconciliation

Judge = Callable[[Mapping[str, Any], Mapping[str, Any]], tuple[list[str], bool]]


def reconcile_records(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                      forwarded_ids: set[str], judge: Judge, order_id_key: str = "order_id") -> dict[str, Any]:
    """Match the venue's own records to proven allow receipts.

    ``proven`` maps action_id to a receipt whose proof verified and whose decision
    is allow. An order on the account with no such receipt, or that ``judge`` finds
    differs from what was allowed, is executed without a proven allow. So is every
    further order under a receipt that one order has used: a receipt allows one
    payment. An identical record listed twice (overlapping pages) is one order.
    ``judge`` returns (problems, side could not be read from the venue's record).
    """
    unproven: list[dict[str, Any]] = []
    side_unverified: list[str] = []
    matched: dict[str, dict[str, Any]] = {}  # action id -> the one order its receipt covers
    order_ids: set[str] = set()
    for o in orders:
        oid, cid = o.get(order_id_key), o.get("client_order_id")
        r = proven.get(cid) if isinstance(cid, str) else None
        if r is None:
            problems = ["no proven allow receipt for this client_order_id"]
        else:
            problems, unverified = judge(o, r["action"])
            first = matched.get(str(cid))
            if not problems and first is not None:
                if oid is not None and first == o:
                    continue
                problems = [f"a second order for one receipt; order {first.get(order_id_key)} used it"]
            if unverified:
                side_unverified.append(str(oid))
        if problems:
            unproven.append({"order_id": oid, "client_order_id": cid, "problems": problems})
        else:
            matched[str(cid)] = o
            order_ids.add(str(oid))
    fills_unproven = [f.get("fill_id", f.get("id")) for f in fills if f.get("order_id") not in order_ids]
    return {
        "orders_on_exchange": len(orders),
        "orders_matched_to_proven_allow": len(matched),
        "orders_without_proven_allow": unproven,
        "fills_on_exchange": len(fills),
        "fills_without_proven_allow": fills_unproven,
        "allows_forwarded_not_on_exchange": sorted(forwarded_ids - matched.keys()),
        "side_unverified_order_ids": side_unverified,
        "executed_without_proven_allow": len(unproven) + len(fills_unproven),
    }
