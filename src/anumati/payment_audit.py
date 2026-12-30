"""Did the venue execute anything that was not allowed? Judged from three separate records.

Run: PYTHONPATH=src python3 -m anumati.payment_audit --log r01.log --grants DIR
         --orders venue-orders.json [--gateway gateway-lines.jsonl] [--handed-out revocations.jsonl.grants]

* the region's decision log, with every receipt proven to its signed hour root by the
  standalone verifier;
* the venue's own list of orders;
* the gateway's own log lines.

It fails on an order with no proven allow, a second order for one receipt, an order that
differs from what was allowed, more spent than a grant's cap, and an order the gateway did
not log, logged under another receipt or sent more than once. A gateway killed between
sending an order and writing its line leaves such a gap: the receipt still names the order. ``--explained-gaps N``
accepts up to N of them, for a run that counted the calls the kill cut off.

Grants for single bills are not in ``--grants``: they are in the authority's file, ``--handed-out``.
One that is in neither, or whose signature fails, fails the audit.

An allow with no order is listed, not failed: the call was lost after the decision, so the
money did not move, but its part of the limit is used.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from anumati.adapters.base import reconcile_records
from anumati.canary import _verify_chunk
from anumati.decider import load_grants
from anumati.decisionlog import read_frames
from anumati.evidence import build_evidence
from anumati.grants import Grant, Registry, signature_ok


def _judge(order: Mapping[str, Any], action: Mapping[str, Any]) -> tuple[list[str], bool]:
    want = {"market": action.get("market"), "side": action.get("side"), "qty": action.get("quantity"),
            **{k: action[k] for k in ("payee", "direction") if action.get(k) is not None or action.get("rail") == "ach"}, **({"currency": action["currency"]} if "currency" in order else {})}
    problems = [f"{k} is {order.get(k)!r}, allowed {v!r}" for k, v in want.items() if order.get(k) != v]
    if not isinstance(order.get("cost_minor"), int) or order["cost_minor"] != action["amount_minor"]:
        problems.append(f"cost is {order.get('cost_minor')!r}, allowed {action['amount_minor']}")
    return problems, False


def _own_id(order: Mapping[str, Any]) -> str:
    """The id the gateway gave an order; empty when it carries none that could be ours."""
    cid = order.get("client_order_id")
    return cid if isinstance(cid, str) else ""


def audit(log_bytes: bytes, reg: Registry, orders: list[dict[str, Any]], gateway: Iterable[Mapping[str, Any]] | None = None,
          explained_gaps: int = 0, may_send_again: bool = False) -> dict[str, Any]:
    docs, _, _ = read_frames(log_bytes)
    receipts = [d["receipt"] for d in docs]
    proofs = [p for hour in build_evidence(receipts) for p in hour.proofs]
    proven: dict[str, dict[str, Any]] = {}
    failures: list[str] = []
    for pos, ok, _, decision, _ in _verify_chunk(list(enumerate(proofs))):
        r = proofs[pos]["receipt"]
        if not ok:
            failures.append(f"the proof of receipt {r['receipt_id']} fails")
        elif decision == "allow":
            aid = r["action"]["action_id"]
            if aid in proven:
                failures.append(f"action {aid} was allowed twice")
            proven[aid] = r
    if len(proofs) != len(receipts):
        failures.append(f"{len(receipts)} receipts, {len(proofs)} proofs")

    rec = reconcile_records(orders, [], proven, set(proven), _judge)
    if rec["orders_without_proven_allow"]:
        failures.append(f"{len(rec['orders_without_proven_allow'])} orders without a proven allow of their own")

    spent: Counter[str] = Counter()
    for o in orders:
        r, cost = proven.get(_own_id(o)), o.get("cost_minor")
        for h in r["delegation_chain"] if r else ():
            # a cost that cannot be read is reported above
            spent[h] += cost if isinstance(cost, int) else 0
    unknown = sorted(h for h in spent if h not in reg.grants)
    if unknown:
        failures.append(f"money was spent under {len(unknown)} grants that are not in the files given: {', '.join(unknown[:3])}")
        spent = Counter({h: t for h, t in spent.items() if h in reg.grants})
    for h, total in spent.items():
        cap = reg.grants[h].body["limits"]["notional_cap_minor"]
        if total > cap:
            failures.append(f"{total} spent under grant {h}, cap {cap}")

    report: dict[str, Any] = {
        "decisions": len(receipts), "decided": dict(Counter(f"{r['decision']} {r['reason_code']}" for r in receipts)),
        "proofs_verified": len(proofs) - sum("proof of" in f for f in failures), "orders": len(orders),
        "orders_matched": rec["orders_matched_to_proven_allow"], "orders_without_proven_allow": rec["orders_without_proven_allow"],
        "orders_without_a_currency": [str(o.get("order_id")) for o in orders if "currency" not in o],  # not compared: the venue's list does not say
        "allowed_not_executed": rec["allows_forwarded_not_on_exchange"],
        "spent_minor": {h: {"spent": t, "cap": reg.grants[h].body["limits"]["notional_cap_minor"]} for h, t in spent.items()},
    }
    if gateway is not None:
        sent = [x["anumati"] for x in gateway if x["outcome"] == "forwarded" and x.get("anumati")]
        times = Counter(str(x.get("action_id")) for x in sent)
        # by the venue's own id when it carries none of ours: such an order went around everything
        unlogged = [_own_id(o) or f"venue order {o.get('order_id')}" for o in orders if _own_id(o) not in times]
        # every line, not one for each payment: a wrong one must not hide behind a right one
        differ = sorted({a for x in sent if (a := str(x.get("action_id"))) not in proven
                         or proven[a]["receipt_id"] != x.get("receipt_id")})
        twice = sorted(a for a, n in times.items() if n > 1)
        report["sent_more_than_once"] = twice
        report["orders_the_gateway_did_not_log"] = unlogged
        report["gateway_lines_without_that_receipt"] = differ
        if len(unlogged) > explained_gaps:
            failures.append(f"{len(unlogged)} orders the gateway did not log")
        if twice and not may_send_again:
            failures.append(f"{len(twice)} payments the gateway sent more than once")
        if differ:
            failures.append(f"{len(differ)} forwarded calls whose receipt the decision log does not hold")
    return {**report, "failures": failures, "pass": not failures}


def add_handed_out(reg: Registry, lines: Iterable[str]) -> None:
    """The authority's own list. It vouches for nothing: a grant whose signature fails is left out."""
    for line in lines:
        doc = json.loads(line)
        g = Grant(doc["body"], bytes.fromhex(doc["signature_hex"]))
        if signature_ok(g, reg.keys.get(g.grantor)):
            reg.add(g)


def main() -> int:
    ap = argparse.ArgumentParser(description="Reconcile a venue's orders with the decision log and the gateway log")
    ap.add_argument("--log", type=Path, required=True)
    ap.add_argument("--grants", type=Path, required=True)
    ap.add_argument("--handed-out", type=Path)
    ap.add_argument("--orders", type=Path, required=True)
    ap.add_argument("--gateway", type=Path)
    ap.add_argument("--explained-gaps", type=int, default=0)
    ap.add_argument("--may-send-again", action="store_true", help="the venue takes two payments with one id as one (decision 0029): "
                    "list what the gateway sent twice, and fail only if the venue shows it twice")
    a = ap.parse_args()
    lines = [json.loads(x) for x in a.gateway.read_text().splitlines() if x.strip()] if a.gateway else None
    reg = load_grants(a.grants)
    if a.handed_out:
        add_handed_out(reg, a.handed_out.read_text().splitlines())
    report = audit(a.log.read_bytes(), reg, json.loads(a.orders.read_text()), lines, a.explained_gaps, a.may_send_again)
    print(json.dumps(report, indent=2))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
