"""Several people, one region, clocks that go wrong, and agents in an attacker's hands (decision 0031).

Run: PYTHONPATH=src:tests python3 tests/generated/deep_attacks.py [--worlds N] [--first N] [--verbose]

The real revocation authority, bills desks and decider run against a simulated true time. The judge
(:class:`Truth`) keeps its own books: which bills people entered, when they withdrew them, and what the
bank paid and got back. It never asks Anumati. After each step it checks:

  J1 a bill never has more out than was owed on it
  J2 what is paid is exactly what is missing on a bill, to its payee, by the person who owes it
  J3 no yes for a bill that was withdrawn (2 s for the revocation, and 2 more if it was held up or the
     authority's clock was wrong)
  J4 no yes before a bill may be paid or after it ran out (not judged while the gateway, the decider and
     the authority share one clock and it is wrong: then nobody knows the time. J3 is still judged)
  J5 one key is allowed once
  J6 the log on disk holds the yeses that were given, and no other
  J7 no call stops the region
  J8 when the clocks are right and the authority is heard, a true bill that is still owed can be paid
     (counted apart: the authority believed a wrong clock for longer than half a minute, and its last
     record is dated in the future. Until then nothing is paid)

What goes wrong: a machine's clock jumps by up to 10 days and comes back, the authority is not heard for
a while, the decider is killed and starts from its log, calls arrive in batches, twice and out of order,
payments come back from the bank, clerks correct bills, people have them paid again.
"""

from __future__ import annotations

import argparse
import collections
import inspect
import json
import random
import sys
import tempfile
from contextlib import redirect_stderr
from dataclasses import dataclass, field
from io import StringIO
from pathlib import Path
from typing import Any

import anumati.authority as authority_module
from anumati.authority import Authority
from anumati.bills import BillRefused, Desk, same_number
from anumati.check import refuse_malformed
from anumati.decider import Decider, Waiting
from anumati.decisionlog import read_frames
from anumati.grants import Grant, Registry, harness_private_key, sign_grant
from anumati.harness import load_frozen
from anumati.ids import derive_action_id

try:
    from anumati.decisionlog import refuse_unrecordable as refuse
except ImportError:  # the code before decision 0031
    refuse = refuse_malformed

S = 1_000_000
DAY = 86_400 * S
START = 1_800_000_000 * S
DESK, REGION = "platform:payables", "r01"
SLACK = 500_000  # the tolerance the policy gives to clocks
POLICY = load_frozen()[0]
TOTAL = 10_000_000


@dataclass
class Owed:
    """One bill as the people know it."""

    person: str
    payee: str
    amount: int  # of the version that stands
    largest: int
    withdrawn: bool = False
    grants: dict[str, dict[str, int]] = field(default_factory=dict)  # grant -> amount, from, until, withdrawn at
    paid: list[dict[str, Any]] = field(default_factory=list)

    @property
    def out(self) -> int:
        return sum(p["amount"] - p["back"] for p in self.paid)


class World:
    def __init__(self, seed: int, tmp: Path) -> None:
        self.rng, self.t, self.dir = random.Random(seed), START, tmp / str(seed)
        self.off = {"authority": 0, "decider": 0}
        self.one_machine = self.rng.random() < 0.3  # the authority, the gateway and the decider share a clock
        self.right_since = START  # every clock right and the authority heard since then
        self.heard = True
        self.broken: collections.Counter[str] = collections.Counter()
        self.seen: collections.Counter[str] = collections.Counter()
        self.notes: list[str] = []
        self.owed: dict[tuple[str, str, str], Owed] = {}
        self.of: dict[str, tuple[str, str, str]] = {}
        self.bank: dict[str, dict[str, Any]] = {}
        self.keys: list[str] = []
        self.allowed: set[str] = set()
        self.n = 0
        authority_module.now_us = lambda: self.t + self.off["authority"]
        authority_module.steady_us = lambda: self.t  # type: ignore[attr-defined]
        self.authority = Authority(self.dir / "revocations", level="none")
        self.people = [f"human:h{i}" for i in range(self.rng.randint(2, 3))]
        self.payees = [f"acct-{i}" for i in range(3)]
        self.reg = Registry()
        for p in (*self.people, DESK, *map(self.agent, self.people)):
            self.reg.add_key(p, harness_private_key(p).public_key())
        self.desks = {}
        for p in self.people:
            root = sign_grant({
                "grantor": p, "grantee": DESK, "parent": None, "rails": ["ach"], "nonce": f"root-{p}",
                "scope": {"ach": {"venues": ["bank"], "directions": ["credit"], "counterparty_classes": ["supplier"], "currencies": ["USD"], "payee_allowlist": self.payees}},
                "limits": {"notional_cap_minor": TOTAL, "per_action_cap_minor": 100_000, "velocity": {"max_actions": 1000, "per_seconds": 60}},
                "region_shares_minor": {REGION: TOTAL}, "not_before_us": START - DAY, "expires_us": START + 400 * DAY}, harness_private_key(p))
            self.reg.add(root)
            self.desks[p] = Desk(root, harness_private_key(DESK), self.agent(p), REGION)
        self.start()

    @staticmethod
    def agent(person: str) -> str:
        return "agent:of-" + person[6:]

    def wrong(self, rule: str, what: str) -> None:
        self.broken[rule] += 1
        self.notes.append(f"{rule} at {(self.t - START) / S:.0f} s: {what}")

    # ---- the machines

    def start(self) -> None:
        more = {"steady": lambda: self.t} if "steady" in inspect.signature(Decider.__init__).parameters else {}
        self.decider = Decider(REGION, self.dir / "log", self.reg, POLICY, lambda why: None, level="none", clock=lambda: self.t + self.off["decider"], **more)  # type: ignore[arg-type]
        self.hear()

    def hear(self) -> None:
        try:
            self.authority.issue("heartbeat")
        except OSError:
            pass  # it does not trust its clock now
        if self.heard:
            self.decider.receive(json.loads(json.dumps(self.authority.records[self.decider.view.next_seq - 1:])))

    def go(self, us: int) -> None:
        """Time goes by. The authority speaks in the last moments of it, as it would have all along."""
        for part in (max(us - S, 0), min(us, S)):
            self.t += part
            self.hear()

    def right(self) -> bool:
        return self.heard and not any(self.off.values()) and self.t - self.right_since > 30 * S

    def decide(self, calls: list[dict[str, Any]]) -> list[str]:
        waiting: list[Waiting] = []
        for a in json.loads(json.dumps(calls)):
            self.seen["calls"] += 1
            if not self.decider.current:
                continue
            try:
                refuse(a)
            except ValueError:
                self.seen["malformed"] += 1
                continue
            waiting.append(Waiting(a))
            self.decider.queue.put_nowait(waiting[-1])
        if not waiting:
            return []
        try:
            self.decider.decide_waiting()
        except Exception as e:
            self.wrong("J7 the region stopped", f"{type(e).__name__}: {str(e)[:80]}")
            self.restart()
            return []
        for w in waiting:
            assert w.receipt is not None
            if w.receipt["decision"] == "allow":
                self.pay(w.action, w.receipt)
        return [str(w.receipt["reason_code"]) for w in waiting if w.receipt]

    def restart(self) -> None:
        self.decider.log.close()
        self.start()

    # ---- the judge

    def pay(self, a: Any, receipt: dict[str, Any]) -> None:
        self.seen["payments"] += 1
        aid, grant, amount = a["action_id"], a["grant"], a["amount_minor"]
        about = f"{amount} to {a['payee']}"
        if aid in self.allowed:
            self.wrong("J5 one key twice", about)
        self.allowed.add(aid)
        self.bank[aid] = {"transfer_id": f"B{len(self.bank)}", "client_order_id": aid, "payee": a["payee"], "direction": "credit", "currency": "USD",
                          "paid_minor": amount, "returned_minor": 0, "final": False}
        key = self.of.get(grant)
        if key is None:
            return self.wrong("J2 not what is owed", f"{about} under a permission for no bill")
        o, g = self.owed[key], self.owed[key].grants[grant]
        if a["payee"] != o.payee or a["principal_account"] != o.person or amount != g["amount"]:
            self.wrong("J2 not what is owed", f"{about}, the bill is {g['amount']} to {o.payee}")
        if g["withdrawn"] and self.t > g["withdrawn"] + 2 * S + SLACK + g["on_its_way"]:
            self.wrong("J3 withdrawn", f"{about}, {(self.t - g['withdrawn']) / S:.0f} s after it was withdrawn")
        if self.one_machine and self.off["authority"]:
            self.seen["payments while every clock was wrong together"] += 1
        elif not g["from"] - SLACK <= self.t < g["until"] + SLACK:
            self.wrong("J4 too early or too late", f"{about}, {(self.t - g['until']) / S:.0f} s after its end")
        o.paid.append({"id": aid, "amount": amount, "back": 0})
        if o.out > o.largest:
            self.wrong("J1 more than is owed", f"{o.out} is out on a bill of {o.largest}")

    def finish(self) -> None:
        self.decider.log.close()
        docs = read_frames((self.dir / "log").read_bytes())[0]
        on_disk = [d["receipt"]["action"]["action_id"] for d in docs if d["receipt"]["decision"] == "allow"]
        if sorted(on_disk) != sorted(self.allowed):
            self.wrong("J6 the log is another", f"{len(on_disk)} on disk, {len(self.allowed)} given")

    # ---- what people and agents do

    def action(self, person: str, grant: str, payee: Any, amount: Any, key: str) -> dict[str, Any]:
        by = self.agent(person)
        gateway = self.t + (self.off["decider"] if self.one_machine else 0) + self.rng.randint(-50_000, 50_000)
        return {"action_id": derive_action_id(by, key), "by": by, "grant": grant, "principal_account": person, "policy_version": "p1", "client_ts_us": gateway,
                "rail": "ach", "venue": "bank", "currency": "USD", "direction": "credit", "payee_class": "supplier", "payee": payee, "amount_minor": amount}

    def new_grant(self, key: tuple[str, str, str], g: Grant) -> None:
        self.reg.add(Grant(json.loads(json.dumps(g.body)), g.signature))
        self.of[g.grant_hash] = key
        self.owed[key].grants.setdefault(g.grant_hash, {"amount": g.body["limits"]["notional_cap_minor"], "from": g.body["not_before_us"], "until": g.body["expires_us"],
                                                        "withdrawn": 0, "on_its_way": 0})

    def enter(self) -> None:
        rng = self.rng
        person, payee, number = rng.choice(self.people), rng.choice(self.payees), rng.choice(("2026-01", "2026/1", "INV 7", "inv-0007", "8"))
        key = (person, payee, same_number(number))
        amount, begin = rng.randint(1, 90) * 1000, self.t + rng.choice((0, 0, 0, 3600 * S, DAY))
        had = self.owed.get(key)
        try:
            g = self.desks[person].enter(payee, number, amount, "USD", begin, begin + rng.choice((60 * S, 3600 * S, 5 * DAY)), another=True)
        except BillRefused:
            return
        if had is None:
            self.owed[key] = Owed(person, payee, amount, amount)
        elif g.grant_hash not in had.grants:
            had.amount, had.largest, had.withdrawn = amount, max(had.largest, amount), False
        self.new_grant(key, g)
        self.seen["bills"] += 1

    def withdraw(self) -> None:
        key = self.rng.choice(list(self.owed))
        o = self.owed[key]
        standing = self.desks[o.person].standing(key[1], key[2])
        if standing is None:
            return
        try:
            self.authority.issue("revoke", standing.grant_hash)
        except OSError:
            return  # told to ask again
        self.desks[o.person].withdrawn(key[1], key[2])
        o.withdrawn = True
        o.grants[standing.grant_hash].update(withdrawn=self.t, on_its_way=0 if self.heard and not self.off["authority"] else 2 * S)
        self.seen["withdrawn"] += 1

    def again(self) -> None:
        key = self.rng.choice(list(self.owed))
        o = self.owed[key]
        if o.withdrawn or not self.decider.current:
            return
        try:
            g = self.desks[o.person].again(key[1], key[2], self.t + 5 * DAY, self.t, self.decider._used, lambda aid: [self.bank[aid]] if aid in self.bank else [])
        except BillRefused:
            return
        self.new_grant(key, g)
        self.seen["paid again"] += 1

    def comes_back(self) -> None:
        for aid, b in self.bank.items():
            if not b["final"] and self.rng.random() < 0.4:
                b["final"] = True
                if self.rng.random() < 0.6:
                    b["returned_minor"] = self.rng.choice((b["paid_minor"], b["paid_minor"] // 2))
                    for o in self.owed.values():
                        for p in o.paid:
                            if p["id"] == aid:
                                p["back"] = b["returned_minor"]

    def attack(self) -> None:
        rng, calls = self.rng, []
        for _ in range(rng.randint(1, 5)):
            if not self.of:
                return
            grant = rng.choice(list(self.of))
            o = self.owed[self.of[grant]]
            amount = rng.choice([o.grants[grant]["amount"]] * 5 + [0, 1, o.amount, o.amount - 1, o.amount * 2, 2**53 - 1, 2**60, -1, 1.5, True, "5"])
            payee = rng.choice([o.payee] * 6 + [rng.choice(self.payees), "acct-evil", o.payee + " ", "\uff41cct-1", "acct-\u200b0", "\ud800", "", None, 5, ["acct-0"]])
            over: dict[str, Any] = {}
            if rng.random() < 0.15:
                over = rng.choice(({"direction": "debit"}, {"currency": "KWD"}, {"currency": "usd"}, {"venue": "\udfff"}, {"quantity": 2**60}, {"quantity": -1}, {"rail": "wire"},
                                   {"rail": "wallet_spend"}, {"rail": "card"}, {"market": "\ud800"}, {"market": "x" * 5000}, {"side": "\x00"}, {"payee_class": "other"},
                                   {"principal_account": rng.choice(self.people)}, {"by": self.agent(rng.choice(self.people))}, {"by": DESK}, {"grant": None}, {"grant": "\ud800"},
                                   {"policy_version": "p2"}, {"policy_version": "\ud800"}, {"instrument_class": ""}, {"recurring": "true"}))
            key = rng.choice(self.keys) if self.keys and rng.random() < 0.2 else f"k{self.n}"
            self.n += 1
            self.keys.append(key)
            calls.append({**self.action(o.person, grant, payee, amount, key), **over})
        if rng.random() < 0.3:
            calls += [dict(rng.choice(calls)) for _ in range(2)]
        rng.shuffle(calls)
        self.decide(calls)

    def honest(self) -> None:
        """Somebody pays a true bill. When nothing is wrong with the machines it has to work."""
        due = [(o, g, h) for o in self.owed.values() for h, g in o.grants.items()
               if not o.withdrawn and not g["withdrawn"] and g["from"] <= self.t < g["until"] - S and h == list(o.grants)[-1] and o.out == o.largest - g["amount"] and not o.out]
        if not due:
            return
        o, g, h = self.rng.choice(due)
        if any(p["back"] for p in o.paid):
            return
        self.n += 1
        call = self.action(o.person, h, o.payee, g["amount"], f"honest-{self.n}")
        ready = self.right() and self.decider.current
        # A wrong clock that the authority believed. Its records cannot be dated back, so payments wait: safe, and a cost
        ahead = self.authority.records[-1]["body"]["issued_at_us"] > self.t + SLACK // 2
        got = self.decide([call])
        if ready and ahead and got != ["ok"]:
            self.seen["honest, waiting for the authority's date"] += 1
        elif ready:
            self.seen["honest"] += 1
            if got != ["ok"]:
                self.wrong("J8 a true bill cannot be paid", f"{got}: {g['amount']} to {o.payee}")

    def clocks(self) -> None:
        rng = self.rng
        jump = rng.choice((-1, 1)) * rng.choice((rng.randint(1, 60) * S, 3600 * S, rng.randint(1, 10) * DAY))
        if self.one_machine:
            self.off = {"authority": jump, "decider": jump}
        else:
            self.off[rng.choice(("authority", "decider"))] = jump
        self.right_since = 1 << 62
        self.seen["clock jumps"] += 1

    def repair(self) -> None:
        self.off = {"authority": 0, "decider": 0}
        self.heard = True
        self.right_since = self.t
        self.hear()

    def step(self) -> None:
        rng = self.rng
        x = rng.random()
        if x < 0.22 or not self.owed:
            self.enter()
        elif x < 0.50:
            self.attack()
        elif x < 0.72:
            self.honest()
        elif x < 0.78:
            self.withdraw()
        elif x < 0.84:
            self.again()
        elif x < 0.89:
            self.comes_back()
        elif x < 0.91:
            self.clocks()
        elif x < 0.93:
            self.heard, self.right_since = False, 1 << 62
        elif x < 0.95:
            self.restart()
        elif self.off != {"authority": 0, "decider": 0} or not self.heard:
            self.repair()
        self.go(rng.choice((0, 1000, 100_000, S, 3 * S, 30 * S, 3600 * S)))


def run(worlds: int, first: int = 0, steps: int = 150, verbose: bool = False) -> dict[str, Any]:
    broken: collections.Counter[str] = collections.Counter()
    seen: collections.Counter[str] = collections.Counter()
    bad = 0
    before = authority_module.now_us, getattr(authority_module, "steady_us", None)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for seed in range(first, first + worlds):
                with redirect_stderr(StringIO()):  # the authority says each time that its clock moved
                    w = World(seed, Path(tmp))
                    for _ in range(steps):
                        w.step()
                    w.finish()
                broken.update(w.broken)
                seen.update(w.seen)
                bad += bool(w.broken)
                if verbose and w.notes:
                    print(f"seed {seed}" + "".join(f"\n  {n}" for n in w.notes[:6]), file=sys.stderr)
    finally:
        authority_module.now_us = before[0]
        if before[1]:
            authority_module.steady_us = before[1]  # type: ignore[attr-defined]
    return {"worlds": worlds, "worlds_broken": bad, "broken": dict(sorted(broken.items())), "seen": dict(sorted(seen.items()))}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--worlds", type=int, default=300)
    ap.add_argument("--first", type=int, default=0)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    got = run(a.worlds, a.first, verbose=a.verbose)
    print(json.dumps(got, indent=1))
    sys.exit(bool(got["broken"]))
