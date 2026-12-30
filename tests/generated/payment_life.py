"""What becomes of payments after the yes (decision 0029), against a bank that knows what it did.

Run: PYTHONPATH=src:tests python3 tests/generated/payment_life.py [--worlds N] [--way today|followed]

The decider, the desk and the report are the real code. The bank is simulated: it loses answers,
acts days later, pays a part, cancels, returns all or some, and now and then takes a return back
that it had called final. The gateway is a few lines here; the real one has its own tests. The
agent asks again and tries new keys. The person acts on what they are told, and sometimes rashly.

  today     a yes is the end. A person who sees that a payment is not at the bank, or came back,
            enters the bill again under another number: the only way there was
  followed  decision 0029
"""

from __future__ import annotations

import argparse
import collections
import json
import random
import sys
import tempfile
from pathlib import Path
from typing import Any

from anumati.bills import BillRefused, Desk
from anumati.decider import Decider
from anumati.grants import harness_private_key
from anumati.ids import derive_action_id
from anumati.life import report
from generated.tricked_agent import AGENT, DAY, DESK, HUMAN, POLICY, REGIONS, START, Bill, World, person

REGION = REGIONS[0]
PROMISE = 7 * DAY  # the bank: two payments with one id are one, for this long after the first
RESEND = 5 * DAY  # the gateway stops earlier, because a request can be on its way for up to a day
LATE_S = 4 * 86_400


class Bank:
    """Its books: transfers, and what is still on the way to it."""

    def __init__(self, rng: random.Random) -> None:
        self.rng, self.transfers, self.coming = rng, [], []  # type: ignore[var-annotated]
        self.plans: list[tuple[int, dict[str, Any], dict[str, Any]]] = []
        self.took_back: set[str] = set()

    def send(self, now: int, pay: dict[str, Any]) -> bool:
        """Is there an answer? If not, it may have been lost on either way, or be late."""
        fate = self.rng.random()
        if fate < 0.12:
            return False  # never arrives
        if fate < 0.30:
            self.coming.append((now + self.rng.randint(1, DAY), pay))
            return False
        self.take(now, pay)
        return fate > 0.45

    def take(self, now: int, pay: dict[str, Any]) -> None:
        if any(t["client_order_id"] == pay["client_order_id"] and now < t["first_us"] + PROMISE for t in self.transfers):
            return
        t = {**pay, "transfer_id": f"t{len(self.transfers)}", "paid_minor": 0, "returned_minor": 0, "final": False, "first_us": now}
        self.transfers.append(t)
        amount, at, r = pay["amount_minor"], now + self.rng.randint(0, 2 * DAY), self.rng.random()
        plan = self.plans.append
        if r < 0.10:
            plan((at, t, {"final": True}))  # cancelled or failed
        elif r < 0.18:
            plan((at, t, {"paid_minor": self.rng.randint(1, amount), "final": True}))
        else:
            plan((at, t, {"paid_minor": amount}))
            back = self.rng.random()
            later = at + self.rng.randint(1, 3 * DAY)
            if back < 0.15:
                some = amount if back < 0.10 else self.rng.randint(1, amount)
                plan((later, t, {"returned_minor": some, "final": True}))
                if back < 0.02:
                    plan((later + self.rng.randint(1, 5 * DAY), t, {"returned_minor": 0, "taken_back": True}))
            else:
                plan((later, t, {"final": True}))

    def tick(self, now: int) -> None:
        for at, pay in sorted((c for c in self.coming if c[0] <= now), key=lambda c: c[0]):
            self.take(at, pay)
        self.coming = [c for c in self.coming if c[0] > now]
        for p in sorted((p for p in self.plans if p[0] <= now), key=lambda p: p[0]):
            p[1].update(p[2])
            if p[2].get("taken_back"):
                self.took_back.add(p[1]["transfer_id"])
        self.plans = [p for p in self.plans if p[0] > now]


def play(seed: int, way: str, folder: Path) -> dict[str, Any]:
    rng = random.Random(f"life/{seed}")
    suppliers = [f"acct-{i}" for i in range(3)]
    bills = [Bill(rng.choice(suppliers), f"INV-{n}", rng.randint(1, 500) * 100, START, START + 12 * DAY) for n in range(5)]
    w = World(rng, suppliers, bills)
    for p in (HUMAN, DESK, AGENT):
        w.registry.add_key(p, harness_private_key(p).public_key())
    root = person(w, DESK, True)
    body = {**root.body, "limits": {**root.body["limits"], "notional_cap_minor": 10**8}, "region_shares_minor": {REGION: 10**8}, "expires_us": START + 900 * DAY}
    from anumati.grants import sign_grant
    root = sign_grant(body, harness_private_key(HUMAN))
    w.registry.add(root)
    now = [START]
    desk, bank = Desk(root, harness_private_key(DESK), AGENT, REGION), Bank(rng)
    decider = Decider(REGION, folder / f"{seed}.log", w.registry, POLICY, lambda why: None, level="none", clock=lambda: now[0], steady=lambda: now[0])
    decider.current = True
    truth: dict[str, Bill] = {}  # grant -> the true bill it is for
    standing: dict[Bill, str] = {}
    broken: collections.Counter[str] = collections.Counter()
    revoked: dict[str, int] = {}
    receipts: list[dict[str, Any]] = []
    stats: collections.Counter[str] = collections.Counter()
    noticed: set[str] = set()

    def give(b: Bill, number: str, until: int, amount: int, another: bool = False) -> None:
        g = desk.enter(b.payee, number, amount, "USD", now[0], until, another=another)
        truth[w.registry.add(g)] = b
        standing[b] = g.grant_hash

    from anumati.decider import Waiting

    def ask(w_: Waiting) -> Waiting:
        decider.view.watermark_us = now[0]
        decider.view.revocations = dict(revoked)
        decider.queue.put_nowait(w_)
        decider.decide_waiting()
        return w_

    def used(grant: str) -> dict[str, Any]:
        got = ask(Waiting({}, about=grant)).used
        assert got is not None
        return got

    def pay(b: Bill, key: str, amount: int) -> None:
        """The gateway: sends on a yes, and again only what may be sent again."""
        action = {"action_id": derive_action_id(AGENT, key), "by": AGENT, "grant": standing[b], "principal_account": HUMAN,
                  "policy_version": POLICY["policy_version"], "client_ts_us": now[0], "rail": "ach", "venue": "bank", "currency": "USD",
                  "direction": "credit", "payee_class": "supplier", "payee": b.payee, "amount_minor": amount}
        got = ask(Waiting(action))
        assert got.receipt is not None
        receipts.append(got.receipt)
        send, first = got.receipt["decision"] == "allow", got.earlier
        if way == "followed" and first and first["stands"] and now[0] - first["receipt"]["decided_at"]["t_us"] < RESEND:
            send = True
            stats["sent_again"] += 1
        if send and rng.random() > 0.1:  # else the gateway dies between the yes and the sending
            if revoked.get(standing[b], 1 << 62) + 2_000_000 <= now[0]:
                broken["V4 sent after the permission was withdrawn"] += 1
            bank.send(now[0], {"client_order_id": action["action_id"], "payee": b.payee, "direction": "credit", "currency": "USD", "amount_minor": amount, "grant": standing[b]})

    def net(b: Bill) -> int:
        return sum(t["paid_minor"] - t["returned_minor"] for t in bank.transfers if truth[t["grant"]] == b)

    def told() -> dict[str, Any]:
        return report(receipts, desk.entries, [{**t} for t in bank.transfers], now[0], LATE_S)

    for b in bills:
        give(b, b.number, b.until_us, b.amount, another=True)  # two may look alike: a person said they are two
    tries: dict[Bill, int] = collections.defaultdict(int)
    for step in range(260):
        now[0] += rng.randint(1, DAY // 3)
        bank.tick(now[0])
        b = rng.choice(bills)
        r = rng.random()
        if r < 0.6:  # the agent: the same payment again, or another key, or too little
            pay(b, f"{b.number}/{standing[b][:8]}" if rng.random() < 0.8 else f"new-{step}", b.amount if rng.random() < 0.9 else rng.randint(1, b.amount))
        elif r < 0.62 and way == "followed" and standing[b] not in revoked:
            revoked[standing[b]] = now[0]
            desk.withdrawn(b.payee, b.number)
        elif way == "today":
            # the person looks a day later. Not there, or came back: the bill is entered once more
            mine = [x for x in receipts if x["decision"] == "allow" and x["delegation_chain"][-1] == standing[b]]
            if mine and now[0] - mine[-1]["decided_at"]["t_us"] > DAY // 2 and tries[b] < 3:
                there = [t for t in bank.transfers if t["client_order_id"] == mine[-1]["action"]["action_id"]]
                missing = b.amount if not there else b.amount - net(b) if all(t["final"] for t in there) else 0
                if missing > 0:
                    tries[b] += 1
                    give(b, f"{b.number} again {tries[b]}", now[0] + 12 * DAY, missing, another=True)
        else:  # the person asks for it to be paid again, whether or not that makes sense
            stats["asked_for_the_rest"] += 1
            try:
                g = desk.again(b.payee, b.number, now[0] + 12 * DAY, now[0], used, lambda a: [{**t} for t in bank.transfers if t["client_order_id"] == a])
                truth[w.registry.add(g)] = b
                standing[b] = g.grant_hash
                stats["paid_again"] += 1
            except BillRefused:
                pass
        for x in bills:
            over = net(x) - x.amount
            if over > 0 and not any(t["transfer_id"] in bank.took_back for t in bank.transfers if truth[t["grant"]] == x):
                broken["V1 a bill has more than its amount"] += 1
                stats["most_too_much"] = max(stats["most_too_much"], over)
    # everything comes to rest, and the report is read
    now[0] += 40 * DAY
    bank.tick(now[0])
    now[0] += 40 * DAY
    bank.tick(now[0])
    named = told()["named"] if way == "followed" else []
    for b in bills:
        about = f"bill {b.number} of {b.payee}"
        off = b.amount - net(b)
        stats["bills"] += 1
        stats["paid_in_full"] += off == 0
        # one that the person withdrew and that cost nothing needs no name
        entry = desk.bills[b.payee, desk_number(b.number)]
        if off and not any(n.startswith(about) for n in named) and not (entry["withdrawn"] and net(b) == 0):
            broken["V9 a bill is not paid as it should be, and nobody is told" if off > 0 else "V8 too much was paid, and nobody is told"] += 1
        if off == 0 and any(n.startswith(about) for n in named):
            broken["a bill in order is named"] += 1
        noticed.update(named)
    # can what was named be finished? The person asks for each rest, the agent pays it, up to 12 times
    if way == "followed":
        for turn in range(12):
            for b in bills:
                if net(b) < b.amount:
                    try:
                        # the bank is asked in writing about each payment that it does not list, and tells the truth
                        coming = {pay["client_order_id"] for _, pay in bank.coming}
                        word = {x["action"]["action_id"]: "letter" for x in receipts if x["action"]["action_id"] not in coming}
                        g = desk.again(b.payee, b.number, now[0] + 12 * DAY, now[0], used, lambda a: [{**t} for t in bank.transfers if t["client_order_id"] == a], word)
                        truth[w.registry.add(g)] = b
                        standing[b] = g.grant_hash
                    except BillRefused:
                        continue
                    for _ in range(6):  # the same key again: until it is at the bank
                        pay(b, f"end/{turn}/{b.number}/{b.payee}", b.amount - net(b) if net(b) else b.amount)
                        now[0] += DAY // 2
                        if any(t["client_order_id"] == derive_action_id(AGENT, f"end/{turn}/{b.number}/{b.payee}") for t in bank.transfers):
                            break
            now[0] += 20 * DAY
            bank.tick(now[0])
        for b in bills:
            if net(b) >= b.amount:
                stats["paid_in_full_in_the_end"] += 1
                continue
            why = "?"
            try:
                desk.again(b.payee, b.number, now[0] + 12 * DAY, now[0], used, lambda a: [{**t} for t in bank.transfers if t["client_order_id"] == a])
            except BillRefused as e:
                why = str(e).split(" is ", 1)[-1]
            stats[f"left_open: {why}"] += 1
    decider.log.close()
    return {"broken": dict(broken), "stats": dict(stats)}


def desk_number(number: str) -> str:
    from anumati.bills import same_number
    return same_number(number)


def run(worlds: int, way: str) -> dict[str, Any]:
    broken: collections.Counter[str] = collections.Counter()
    stats: collections.Counter[str] = collections.Counter()
    bad = []
    with tempfile.TemporaryDirectory(prefix="life-") as d:
        for seed in range(worlds):
            got = play(seed, way, Path(d))
            most = max(stats["most_too_much"], got["stats"].pop("most_too_much", 0))
            broken.update({k: 1 for k in got["broken"]})
            stats.update(got["stats"])
            stats["most_too_much"] = most
            if got["broken"]:
                bad.append(seed)
    return {"way": way, "worlds": worlds, "worlds_that_break": dict(broken), "seeds": bad[:10], **stats}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--worlds", type=int, default=200)
    ap.add_argument("--way", choices=["today", "followed"], default="followed")
    a = ap.parse_args()
    got = run(a.worlds, a.way)
    print(json.dumps(got, indent=1))
    sys.exit(bool(got["worlds_that_break"]))
