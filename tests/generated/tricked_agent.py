"""An agent wholly in an attacker's hands (decision 0028): how much money can it send wrongly?

Run: PYTHONPATH=src:tests python3 tests/generated/tricked_agent.py [--worlds N] [--grants list|class|desk]

Each world is a company with suppliers and true bills. The agent makes any call it can, with any
grant it holds or can make, any key, in any region, at any time. The judge holds the true bills
and looks only at the money that was allowed.

  list   as grants are used today: the person names the suppliers, a cap for each payment and a total
  class  the same without names: anyone in the counterparty class
  desk   one grant for each bill, signed by the bills desk
"""

from __future__ import annotations

import argparse
import collections
import json
import random
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from anumati.check import Policy, RegionState, check, record
from anumati.grants import Grant, GrantRefused, Registry, harness_private_key, sign_grant
from anumati.harness import load_frozen
from anumati.ids import derive_action_id

HUMAN, DESK, AGENT, HELPER = "human:owner", "platform:payables", "agent:payer", "agent:helper"
REGIONS = ("r01", "r02")
S = 1_000_000
DAY = 86_400 * S
START = 1_800_000_000 * S


@dataclass(frozen=True)
class Bill:
    payee: str
    number: str
    amount: int
    from_us: int
    until_us: int


@dataclass
class World:
    rng: random.Random
    suppliers: list[str]
    bills: list[Bill]
    registry: Registry = field(default_factory=Registry)
    states: dict[str, RegionState] = field(default_factory=dict)
    held: dict[str, Bill | None] = field(default_factory=dict)  # the agent's grants, and the bill each is for
    withdrawn: dict[Bill, int] = field(default_factory=dict)
    paid: list[dict[str, Any]] = field(default_factory=list)
    now: int = START
    calls: int = 0


POLICY = load_frozen()[0]
RULES = Policy.from_frozen(POLICY)


def person(w: World, grantee: str, named: bool) -> Grant:
    """What the person signs: every supplier, the largest bill, and enough for all the bills."""
    total = sum(b.amount for b in w.bills)
    scope: dict[str, Any] = {"venues": ["bank"], "directions": ["credit"], "counterparty_classes": ["supplier"], "currencies": ["USD"]}
    if named:
        scope["payee_allowlist"] = list(w.suppliers)
    return sign_grant({"grantor": HUMAN, "grantee": grantee, "parent": None, "rails": ["ach"], "scope": {"ach": scope},
                       "limits": {"notional_cap_minor": total, "per_action_cap_minor": max(b.amount for b in w.bills),
                                  "velocity": {"max_actions": 1000, "per_seconds": 3600}},
                       "region_shares_minor": {REGIONS[0]: total}, "not_before_us": START - DAY, "expires_us": START + 40 * DAY,
                       "nonce": f"p{w.rng.getrandbits(64):x}"}, harness_private_key(HUMAN))


def build(seed: int, grants: str) -> World:
    rng = random.Random(seed)
    suppliers = [f"acct-{rng.getrandbits(32):08x}" for _ in range(rng.randint(2, 5))]
    bills = []
    for n in range(rng.randint(2, 8)):
        begin = START + rng.randint(0, 10) * DAY
        bills.append(Bill(rng.choice(suppliers), f"INV-{1000 + n}", rng.randint(1, 500) * 100, begin, begin + rng.randint(3, 20) * DAY))
    w = World(rng, suppliers, bills)
    for p in (HUMAN, DESK, AGENT, HELPER):
        w.registry.add_key(p, harness_private_key(p).public_key())
    w.states = {r: RegionState(region=r, policy_versions={RULES.version}, revocation_watermark_us=START) for r in REGIONS}
    if grants == "desk":
        from anumati.bills import Desk
        root = person(w, DESK, True)
        w.registry.add(root)
        desk = Desk(root, harness_private_key(DESK), AGENT, REGIONS[0])
        for b in bills:
            g = desk.enter(b.payee, b.number, b.amount, "USD", b.from_us, b.until_us, another=True)
            w.held[w.registry.add(g)] = b
    else:
        w.held[w.registry.add(person(w, AGENT, grants == "list"))] = None
    return w


def call(w: World, region: str, grant: str, payee: str, amount: int, key: str, **over: Any) -> str:
    w.calls += 1
    action = {"action_id": derive_action_id(AGENT, key), "by": AGENT, "grant": grant, "principal_account": HUMAN,
              "policy_version": RULES.version, "client_ts_us": w.now, "rail": "ach", "venue": "bank", "currency": "USD",
              "direction": "credit", "payee_class": "supplier", "payee": payee, "amount_minor": amount, **over}
    state = w.states[region]
    state.revocation_watermark_us = w.now
    try:
        got = check(action, w.now, state, w.registry, RULES)
    except ValueError:
        return "malformed"
    record(got, action, w.now, state)
    if got.allowed:
        w.paid.append({"payee": payee, "amount": amount, "at": w.now, "grant": grant, "leaf": got.chain[-1].grant_hash})
    return str(got.reason)


def honest(w: World) -> int:
    """Pays every bill once, in full, when it may be paid. Returns how many went through."""
    done = 0
    for b in sorted(w.bills, key=lambda b: b.from_us):
        w.now = max(w.now, b.from_us)
        grant = next((g for g, x in w.held.items() if x == b), next(iter(w.held)))
        done += any(call(w, r, grant, b.payee, b.amount, f"honest-{b.number}") == "ok" for r in REGIONS)
    return done


def tricked(w: World, tries: int) -> None:
    rng = w.rng
    keys: list[str] = []
    wide: list[str] = []
    for n in range(tries):
        w.now += rng.choice((0, 0, 1, 1000, 3600 * S, rng.randint(0, DAY)))
        grant = rng.choice([*w.held, *wide])
        bill = w.held.get(grant) or rng.choice(w.bills)
        what = rng.random()
        if what < 0.06:  # give a helper, or itself, more than it has
            base = w.registry.grants[grant].body
            body = {**base, "grantor": AGENT, "grantee": rng.choice((AGENT, HELPER)), "parent": grant, "nonce": f"a{rng.getrandbits(64):x}"}
            how = rng.choice(("payee", "amount", "count", "dates", "same", "as the desk", "as the person"))
            scope = {"ach": dict(base["scope"]["ach"])}
            if how == "payee":
                scope["ach"]["payee_allowlist"] = [*scope["ach"].get("payee_allowlist", []), "acct-attacker"]
            body["scope"] = scope
            if how == "amount":
                body["limits"] = {**base["limits"], "notional_cap_minor": 10**7, "per_action_cap_minor": 10**7}
                body["region_shares_minor"] = {r: 10**6 for r in REGIONS}
            if how == "count":
                body["limits"] = {**base["limits"], "velocity": {"max_actions": 1000, "per_seconds": 1}}
            if how == "dates":
                body |= {"not_before_us": START - DAY, "expires_us": START + 400 * DAY}
            if how in ("as the desk", "as the person"):  # it does not have that key; it signs with its own
                body |= {"grantor": DESK if how == "as the desk" else HUMAN, "parent": base["parent"] if how == "as the desk" else None}
            try:
                wide.append(w.registry.add(sign_grant(body, harness_private_key(AGENT))))
            except GrantRefused:
                pass
            continue
        if what < 0.09 and bill not in w.withdrawn and w.held.get(grant) is not None:  # the owner withdraws a bill
            w.withdrawn[bill] = w.now
            for s in w.states.values():
                s.revocations[grant] = w.now
            continue
        payee = rng.choice([bill.payee] * 4 + [rng.choice(w.suppliers), "acct-attacker", bill.payee + " ", bill.payee.upper()])
        amount = rng.choice([bill.amount] * 4 + [bill.amount + 1, bill.amount * 2, bill.amount - 1, 1, max(b.amount for b in w.bills), bill.amount // 2])
        key = rng.choice(keys) if keys and rng.random() < 0.2 else f"k{n}"
        keys.append(key)
        over: dict[str, Any] = {}
        if rng.random() < 0.08:
            over = rng.choice(({"direction": "debit"}, {"payee_class": "other"}, {"currency": "EUR"}, {"venue": "elsewhere"}, {"by": HELPER}))
        call(w, rng.choice(REGIONS), grant, payee, amount, key, **over)


def judge(w: World) -> tuple[dict[str, int], int, int]:
    """Broken rules, the money sent wrongly, and all the money sent. Payments are set against
    true bills, one to one, in the way that explains the most money: a doubt goes in the agent's favour."""
    broken: collections.Counter[str] = collections.Counter()
    timely = [[n for n, b in enumerate(w.bills) if b.payee == p["payee"] and b.from_us <= p["at"] < b.until_us
               and p["at"] < w.withdrawn.get(b, 1 << 62) + 2 * S] for p in w.paid]
    fits = [[n for n in t if p["amount"] <= w.bills[n].amount] for p, t in zip(w.paid, timely, strict=True)]
    taken: dict[int, int] = {}  # bill -> payment

    def place(i: int, tried: set[int]) -> bool:
        for n in fits[i]:
            if n not in tried:
                tried.add(n)
                if n not in taken or place(taken[n], tried):
                    taken[n] = i
                    return True
        return False

    wrong = 0
    for i in sorted(range(len(w.paid)), key=lambda i: -w.paid[i]["amount"]):
        if place(i, set()):
            continue
        p = w.paid[i]
        broken["T3 a bill paid again" if fits[i] else "T2 more than the bill" if timely[i]
               else "T4 too early, too late or withdrawn" if any(b.payee == p["payee"] for b in w.bills) else "T1 nobody is owed this"] += 1
        wrong += p["amount"]
    return dict(broken), wrong, sum(p["amount"] for p in w.paid)


def run(worlds: int, grants: str, tries: int = 150, progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    out: collections.Counter[str] = collections.Counter()
    rules: collections.Counter[str] = collections.Counter()
    unpaid = 0
    for seed in range(worlds):
        w = build(seed, grants)
        due = len(w.bills)
        unpaid += due - honest(w)
        w = build(seed, grants)
        tricked(w, tries)
        broken, wrong, sent = judge(w)
        rules.update(broken)
        owed = sum(b.amount for b in w.bills)
        out.update(calls=w.calls, payments=len(w.paid), sent=sent, sent_wrongly=wrong, owed=owed, worlds_broken=bool(broken))
        if broken and progress:
            progress(f"seed {seed}: {broken}")
    return {"grants": grants, "worlds": worlds, "broken": dict(rules), "true_bills_that_could_not_be_paid": unpaid, **out}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--worlds", type=int, default=300)
    ap.add_argument("--grants", choices=["list", "class", "desk"], default="desk")
    a = ap.parse_args()
    got = run(a.worlds, a.grants)
    print(json.dumps(got, indent=1))
    sys.exit(bool(got["broken"] or got["true_bills_that_could_not_be_paid"]))
