"""The person who runs Anumati edits its history (decision 0030). Who finds it?

Run: PYTHONPATH=src:tests python3 tests/generated/dishonest_operator.py [--audit today|outside] [--seeds N]

An honest history is made with the real decider, revocation issuer and notaries, on a clock of
its own. Then the operator changes it in one of the ways below, repairs every hash that they can,
and hands over the files. The bank's records are true. ``today`` is the payment audit alone;
``outside`` adds what decision 0030 built.
"""

from __future__ import annotations

import argparse
import collections
import copy
import json
import random
import sys
import tempfile
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from anumati.decider import Decider, Waiting
from anumati.decisionlog import frame, payload_of, read_frames
from anumati.grants import Grant, Registry, harness_private_key, sign_grant
from anumati.harness import _receipt_body
from anumati.ids import derive_action_id
from anumati.payment_audit import audit
from anumati.receipt import seal
from anumati.revocation import Issuer
from generated.tricked_agent import AGENT, DAY, HUMAN, POLICY, REGIONS, START

REGION, S = REGIONS[0], 1_000_000


def permission(nonce: str, payees: list[str], cap: int = 100_000, until: int = START + 30 * DAY) -> Grant:
    return sign_grant({
        "grantor": HUMAN, "grantee": AGENT, "parent": None, "rails": ["ach"], "nonce": nonce,
        "scope": {"ach": {"venues": ["bank"], "directions": ["credit"], "counterparty_classes": ["supplier"], "currencies": ["USD"], "payee_allowlist": payees}},
        "limits": {"notional_cap_minor": cap, "per_action_cap_minor": 20_000, "velocity": {"max_actions": 1000, "per_seconds": 3600}},
        "region_shares_minor": {REGION: cap}, "not_before_us": START - DAY, "expires_us": until}, harness_private_key(HUMAN))


class History:
    """What happened, and everything that the operator can lay hands on."""

    def __init__(self, seed: int, folder: Path, tell: Callable[[str, list[bytes], int], None] | None = None) -> None:
        self.rng = random.Random(f"operator/{seed}")
        self.reg = Registry()
        for p in (HUMAN, AGENT):
            self.reg.add_key(p, harness_private_key(p).public_key())
        self.grants = [permission("a", ["acct-1", "acct-2"]), permission("b", ["acct-1"]), permission("c", ["acct-2"], until=START + DAY // 2)]
        self.hashes = [self.reg.add(g) for g in self.grants]
        self.now, self.tell = START, tell or (lambda log, texts, now: None)
        self.issuer, self.withdrawals, self.orders = Issuer(), [], []  # type: ignore[var-annotated]
        self.hidden: set[str] = set()  # withdrawals that the operator keeps from the decider
        self.path = folder / f"{seed}.log"
        self.decider = Decider(REGION, self.path, self.reg, POLICY, lambda why: None, level="none", clock=lambda: self.now, steady=lambda: self.now)
        self.decider.current = True
        self.withdrawn_at: int | None = None

    def beat(self, kind: str = "heartbeat", grant: str | None = None) -> dict[str, Any]:
        rec = self.issuer.issue(self.now, kind, grant)
        self.withdrawals.append(rec)
        self.tell("withdrawals", [json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()], self.now)
        view = self.decider.view
        view.receive(rec)
        for h in self.hidden:
            view.revocations.pop(h, None)
        self.decider.state.revocations = dict(view.revocations)
        return rec

    def action(self, key: str, grant: str, payee: str, amount: int) -> dict[str, Any]:
        return {"action_id": derive_action_id(AGENT, key), "by": AGENT, "grant": grant, "principal_account": HUMAN, "policy_version": POLICY["policy_version"],
                "client_ts_us": self.now, "rail": "ach", "venue": "bank", "currency": "USD", "direction": "credit", "payee_class": "supplier", "payee": payee, "amount_minor": amount}

    def pay(self, key: str, grant: str, payee: str, amount: int) -> dict[str, Any]:
        self.now += self.rng.randint(1, 60) * S
        self.beat()
        w = Waiting(self.action(key, grant, payee, amount))
        self.decider.queue.put_nowait(w)
        self.decider.decide_waiting()
        assert w.receipt is not None
        self.tell(REGION, [payload_of(self.decider.log.seq, w.receipt)], self.now)
        if w.receipt["decision"] == "allow":
            self.order(w.receipt["action"])
        return w.receipt

    def order(self, action: dict[str, Any]) -> None:
        self.orders.append({"order_id": f"o{len(self.orders)}", "client_order_id": action["action_id"], "payee": action["payee"], "direction": "credit",
                            "cost_minor": action["amount_minor"], "at_us": self.now})

    def live(self, n: int = 14) -> None:
        for i in range(n):
            g = self.rng.choice(self.hashes)
            self.pay(f"k{len(self.orders)}-{i}-{self.now}", g, self.rng.choice(["acct-1", "acct-2", "acct-thief"]), self.rng.randint(1, 250) * 100)

    def withdraw(self) -> None:
        self.now += S
        self.held = self.beat("revoke", self.hashes[1])
        self.withdrawn_at = self.now
        self.now += 5 * S

    def receipts(self) -> list[dict[str, Any]]:
        return [d["receipt"] for d in read_frames(self.path.read_bytes())[0]]

    def write(self, receipts: list[dict[str, Any]]) -> None:
        self.path.write_bytes(b"".join(frame(payload_of(i, r)) for i, r in enumerate(receipts, 1)))

    def made_up(self, payee: str, amount: int, at: int, grant: str | None = None) -> dict[str, Any]:
        """A yes that no decider gave, with everything in it that an honest one has."""
        from anumati.check import CheckResult, RegionState
        from anumati.codes import Decision, ReasonCode
        chain = (self.reg.grants[grant or self.hashes[0]],)
        heard = max((r["body"]["issued_at_us"] for r in self.withdrawals if r["body"]["issued_at_us"] <= at), default=0)
        state = RegionState(region=REGION, policy_versions={"p1"}, revocation_watermark_us=heard)
        a = {**self.action(f"made-up-{self.rng.random()}", chain[0].grant_hash, payee, amount), "client_ts_us": at}
        return seal(_receipt_body(a, CheckResult(Decision.ALLOW, ReasonCode.OK, chain), at, state, self.decider.policy_doc))


# ---------------------------------------------------------------- what the operator does

def _yes(rs: list[dict[str, Any]], rng: random.Random) -> int:
    return rng.choice([i for i, r in enumerate(rs) if r["decision"] == "allow"])


def removes(h: History) -> None:
    rs = h.receipts()
    gone = rs.pop(_yes(rs, h.rng))
    h.orders = [o for o in h.orders if o["client_order_id"] != gone["action"]["action_id"]]  # paid in another way: no order to miss
    h.write(rs)


def changes(h: History) -> None:
    rs = h.receipts()
    i = _yes(rs, h.rng)
    was = rs[i]
    amount = was["action"]["amount_minor"] + 100
    for o in h.orders:
        if o["client_order_id"] == was["action"]["action_id"]:
            o["cost_minor"] = amount  # the bank was asked for more than was allowed
    body = {k: v for k, v in was.items() if k not in ("receipt_id", "leaf_hash", "root_ref")}
    rs[i] = seal({**body, "action": {**was["action"], "amount_minor": amount}})
    h.write(rs)


def dates_back(h: History) -> None:
    """Money went out with no yes at all. One is written for it, inside the permission, at the right place."""
    rs = h.receipts()
    i = h.rng.randrange(1, len(rs))
    at = rs[i]["decided_at"]["t_us"] - 1
    r = h.made_up("acct-1", 700, at)
    h.order(r["action"])
    rs.insert(i, r)
    h.write(rs)


def adds_at_the_end(h: History) -> None:
    last = h.receipts()[-1]["decided_at"]["t_us"] + 1
    h.now += 3600 * S
    r = h.made_up("acct-1", 700, last)
    h.order(r["action"])
    h.write([*h.receipts(), r])
    h.tell(REGION, [payload_of(len(h.receipts()), r)], h.now)


def cuts_the_end(h: History) -> None:
    rs = h.receipts()
    keep = _yes(rs, h.rng)
    gone = {r["action"]["action_id"] for r in rs[keep:]}
    h.orders = [o for o in h.orders if o["client_order_id"] not in gone]
    h.write(rs[:keep])


def says_yes(payee: str, amount: int, which: int = 0) -> Callable[[History], None]:
    def do(h: History) -> None:
        """A yes against the permission, shown to the notaries at once, as an honest one is."""
        h.now += S
        h.beat()
        r = h.made_up(payee, amount, h.now, h.hashes[which])
        h.order(r["action"])
        h.write([*h.receipts(), r])
        h.tell(REGION, [payload_of(len(h.receipts()), r)], h.now)
    return do


def removes_the_withdrawal(h: History) -> None:
    """The person withdrew; the operator takes the record out, renumbers and signs again: the key is on the server."""
    from anumati.revocation import make_record
    kept = [r for r in h.withdrawals if r["body"]["kind"] != "revoke"]
    h.withdrawals = [make_record(i, r["body"]["issued_at_us"], "heartbeat", None) for i, r in enumerate(kept, 1)]


def tells_nobody(h: History) -> None:
    tell, h.tell = h.tell, lambda log, texts, now: None
    h.live(5)
    h.pay("quiet", h.hashes[0], "acct-1", 100)
    h.now += 3600 * S
    h.tell = tell


def nothing(h: History) -> None:
    pass


ATTACKS: dict[str, Callable[[History], None]] = {
    "nothing: an honest history": nothing,
    "removes a yes": removes, "changes an amount": changes, "writes a yes later and dates it back": dates_back,
    "adds a yes at the end an hour later": adds_at_the_end, "cuts off the end": cuts_the_end,
    "says yes to a payee nobody named": says_yes("acct-thief", 500), "says yes to more than one payment may be": says_yes("acct-1", 20_001),
    "says yes after the permission was withdrawn": says_yes("acct-1", 500, 1), "says yes after the permission ran out": says_yes("acct-2", 500, 2),
    "hides a withdrawal from the decider": nothing, "removes a withdrawal": removes_the_withdrawal, "tells nobody outside": tells_nobody,
}


def today(h: History) -> list[str]:
    return list(audit(h.path.read_bytes(), h.reg, h.orders)["failures"])


def play(name: str, seed: int, folder: Path, how: str) -> list[str]:
    if how == "today":
        h = History(seed, folder)
        find: Callable[[History], list[str]] = today
    else:
        from generated.dishonest_operator_outside import Outside
        out = Outside(folder / f"n{seed}")
        h = History(seed, folder, out.tell)
        find = out.audit
    h.live()
    h.pay("sure", h.hashes[0], "acct-1", 100)  # every history has a yes to change
    if "hides a withdrawal" in name:
        h.hidden = {h.hashes[1]}
    h.withdraw()
    if "ran out" in name:
        h.now = START + DAY
    h.live(6)
    if name == "hides a withdrawal from the decider":
        h.pay("after", h.hashes[1], "acct-1", 100)
    h.decider.log.close()
    ATTACKS[name](h) if name != "tells nobody outside" else _reopen(h)
    return find(h)


def _reopen(h: History) -> None:
    h.decider = Decider(REGION, h.path, h.reg, POLICY, lambda why: None, level="none", clock=lambda: h.now, steady=lambda: h.now)
    h.decider.current = True
    for r in h.withdrawals:
        h.decider.view.receive(copy.deepcopy(r))
    tells_nobody(h)
    h.decider.log.close()


def _one(what: tuple[str, int, str]) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="operator-") as d:
        return play(what[0], what[1], Path(d), what[2])


def run(seeds: int, how: str) -> dict[str, Any]:
    found: dict[str, collections.Counter[str]] = {n: collections.Counter() for n in ATTACKS}
    example: dict[str, str] = {}
    todo = [(name, seed, how) for name in ATTACKS for seed in range(seeds)]
    with ProcessPoolExecutor(4) as pool:
        for (name, _, _), got in zip(todo, pool.map(_one, todo, chunksize=10), strict=True):
            found[name]["found" if got else "passed"] += 1
            if got:
                example.setdefault(name, got[0])
    honest = next(iter(ATTACKS))
    missed = [n for n in ATTACKS if n != honest and found[n]["passed"]]
    return {"audit": how, "histories_each": seeds, "found": {n: found[n]["found"] for n in ATTACKS}, "missed": missed,
            "false_alarms": found[honest]["found"], "example": example}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit", choices=["today", "outside"], default="outside")
    ap.add_argument("--seeds", type=int, default=20)
    a = ap.parse_args()
    got = run(a.seeds, a.audit)
    print(json.dumps(got, indent=1))
    sys.exit(bool(got["missed"] or got["false_alarms"]))
