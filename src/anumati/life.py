"""What became of each approved payment, from the bank's own records (decision 0029).

Run: PYTHONPATH=src python3 -m anumati.life --log r01.log --bills bills.jsonl --transfers bank.json [--late-after-s 172800]

Prints every bill with what was paid and what is missing, and names everything that is not in order.
Exit code 1 if anything is named. Run it on a schedule: nothing here watches by itself.

A transfer, as an adapter reads it from the bank with a credential the agent does not have:

    {"transfer_id", "client_order_id", "payee", "direction", "currency",
     "paid_minor":     what left the account so far,
     "returned_minor": what came back so far,
     "final":          true once the bank says that it will do nothing more by itself}

``client_order_id`` is the payment's action id. Until a payment is final its whole amount counts as
spent, and so it does if the bank does not know it: it may still arrive.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from anumati.drill import VENUE as PLANTED
from anumati.limits import whole

LATE_S = 172_800
NOT_THERE, OPEN, FINAL = "not at the bank", "open", "final"


@dataclass(frozen=True)
class Life:
    state: str
    held_minor: int  # what must be counted as paid, to be safe
    net_minor: int  # what the bank says was paid, less what came back
    problems: tuple[str, ...]


def readable(t: Any) -> bool:
    return (isinstance(t, Mapping) and all(whole(t.get(k)) for k in ("paid_minor", "returned_minor")) and type(t.get("final")) is bool
            and t["returned_minor"] <= t["paid_minor"])


def life_of(action: Mapping[str, Any], transfers: Iterable[Mapping[str, Any]]) -> Life:
    """One approved payment and every transfer the bank lists under its id."""
    found, amount, problems = list(transfers), int(action["amount_minor"]), []
    if not found:
        return Life(NOT_THERE, amount, 0, ())
    if not all(readable(t) for t in found):
        return Life(OPEN, amount, 0, ("the bank's record of it cannot be read",))
    if len(found) > 1:
        problems.append(f"{len(found)} transfers under one id")
    for t in found:
        problems += [f"{k} is {t.get(k)!r}, allowed {action[k]!r}" for k in ("payee", "direction", "currency") if action.get(k) is not None and t.get(k) != action[k]]
    paid, net = sum(t["paid_minor"] for t in found), sum(t["paid_minor"] - t["returned_minor"] for t in found)
    if paid > amount:
        problems.append(f"{paid} was paid, allowed {amount}")
    final = all(t["final"] for t in found)
    return Life(FINAL if final else OPEN, net if final else max(net, amount), net, tuple(problems))


def report(receipts: Iterable[Mapping[str, Any]], entries: Iterable[Mapping[str, Any]], transfers: Iterable[Mapping[str, Any]], now_us: int, late_s: int = LATE_S) -> dict[str, Any]:
    from anumati.bills import identity
    from anumati.canonical import leaf_hash
    at_bank: dict[Any, list[Mapping[str, Any]]] = defaultdict(list)
    for t in transfers:
        at_bank[t.get("client_order_id") if isinstance(t, Mapping) else None].append(t)
    bills: dict[tuple[str, str], dict[str, Any]] = {}
    never: set[str] = set()
    of_grant: dict[str, tuple[str, str]] = {}
    for e in entries:
        key = identity(e)
        never |= {s["action_id"] for s in e.get("because", ()) if "never_came" in s}
        of_grant[leaf_hash(e["grant"])] = key
        bills[key] = {"payee": e["payee"], "number": e["number"], "amount_minor": e["amount_minor"], "withdrawn": e["withdrawn"],
                      "until_us": e["grant"]["expires_us"], "net_minor": 0, "payments": []}
    named: list[str] = []
    planted = 0
    for r in receipts:
        if r["decision"] != "allow":
            continue
        if r["action"].get("venue") == PLANTED:
            # the daily test's own, for a venue that cannot exist: no bank will ever list it, so it is not late. If one does, it is money.
            planted += 1
            named += [f"transfer {t.get('transfer_id')}: it was paid under the id of a planted payment" for t in at_bank.pop(r["action"]["action_id"], [])]
            continue
        a, now = r["action"], life_of(r["action"], at_bank.pop(r["action"]["action_id"], []))
        about = f"payment {a['action_id'][:16]} of {a['amount_minor']} to {a.get('payee')}"
        if a["action_id"] in never:
            if now.state == NOT_THERE:
                now = Life(FINAL, 0, 0, ())
            else:
                named.append(f"{about}: it came, though the bank had said that it never would")
        named += [f"{about}: {p}" for p in now.problems]
        if now.state != FINAL and now_us - r["decided_at"]["t_us"] > late_s * 1_000_000:
            named.append(f"{about}: {now.state} after {(now_us - r['decided_at']['t_us']) // 1_000_000} s")
        bill = bills.get(of_grant.get(r["delegation_chain"][-1], ("", "")))
        if bill is None:
            continue
        bill["net_minor"] += now.net_minor
        bill["payments"].append({"action_id": a["action_id"], "state": now.state, "net_minor": now.net_minor, "allowed_minor": a["amount_minor"]})
    for cid, left in at_bank.items():
        named += [f"transfer {t.get('transfer_id') if isinstance(t, Mapping) else t!r}: no payment was approved under its id {cid!r}" for t in left]
    for b in bills.values():
        missing = b["amount_minor"] - b["net_minor"]
        b["missing_minor"] = missing
        about = f"bill {b['number']} of {b['payee']}"
        if missing < 0:
            named.append(f"{about}: {-missing} too much was paid")
        elif missing and b["withdrawn"] and b["net_minor"]:
            named.append(f"{about}: withdrawn, and {b['net_minor']} was paid")
        elif missing and not b["withdrawn"]:
            if b["payments"] and all(p["state"] == FINAL for p in b["payments"]):
                named.append(f"{about}: {missing} is missing, and nothing more will come by itself")
            elif now_us >= b["until_us"]:
                named.append(f"{about}: {missing} is missing, and its time is over")
    return {"bills": list(bills.values()), "planted": planted, "named": named, "pass": not named}


def main() -> int:
    from anumati.decisionlog import read_frames
    ap = argparse.ArgumentParser(description="What became of each approved payment")
    ap.add_argument("--log", type=Path, required=True)
    ap.add_argument("--bills", type=Path, required=True)
    ap.add_argument("--transfers", type=Path, required=True)
    ap.add_argument("--late-after-s", type=int, default=LATE_S)
    a = ap.parse_args()
    receipts = [d["receipt"] for d in read_frames(a.log.read_bytes())[0]]
    bills = [json.loads(x) for x in a.bills.read_text().splitlines()]
    got = report(receipts, bills, json.loads(a.transfers.read_text()), time.time_ns() // 1000, a.late_after_s)
    print(json.dumps(got, indent=2))
    return 0 if got["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
