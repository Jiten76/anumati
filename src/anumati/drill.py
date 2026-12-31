"""Every rule proves itself every day, against the services as they run (decision 0035).

    PYTHONPATH=src python3 -m anumati.drill --make DIR/drill.json --region r01 [--authority URL]    once, by the operator
    PYTHONPATH=src python3 -m anumati.drill --decider URL[,URL] --region r01 --grants DIR/drill.json --cases URL
             [--desk URL] [--bank URL --planted FILE]                                               every day

For each reason to refuse a payment there is a planted one that must be refused for exactly that reason, and beside it an
honest twin, the same payment without the fault, that must be allowed. Amounts, payees and order change every time.
The watcher and the bills desk get theirs too, and the alarm has to arrive where people see alarms.

No money can move: the drill has permissions of its own, for the venue ``drill.invalid``, which exists nowhere, and asks the
decider directly, past the gateway. It uses up nobody else's limits. If a rule of the bills desk is broken, the planted bill
still names an account that no person named, which a second rule refuses, and the drill sees the wrong reason.

Not planted: ``stale_revocation_view``, which would need the whole region cut off. Its age is measured instead, and the frozen
scenarios try it. A blind watcher is tried on the same code in this process, not on the one that is watching.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from anumati.authority import now_us
from anumati.codes import ReasonCode
from anumati.ids import derive_action_id
from anumati.limits import FLOOR

VENUE, HUMAN, AGENT, OTHER, HELPER = "drill.invalid", "human:drill", "platform:drill", "platform:drill-other", "platform:drill-helper"
GRANTORS = {HUMAN, OTHER, HELPER}  # who signs the planted permissions, and signs no other
PAYEES = [f"drill-payee-{x}" for x in ("one", "two", "three", "four", "five")]
MAX, S = 1_000, 1_000_000
MEASURED = {ReasonCode.STALE_REVOCATION_VIEW}
Case = tuple[str, dict[str, Any], int]  # grant, what differs from an honest payment, how many tries until the limit is used up


def grants(region: str, now: int) -> tuple[Any, dict[str, str]]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from anumati.grants import Registry, sign_grant
    reg, names = Registry(), {}
    keys = {p: Ed25519PrivateKey.generate() for p in (HUMAN, AGENT, OTHER, HELPER)}
    for p, k in keys.items():
        reg.add_key(p, k.public_key())
    ach = {"venues": [VENUE], "directions": ["credit"], "counterparty_classes": ["supplier"], "currencies": ["USD"], "payee_allowlist": PAYEES}

    order = {"instrument_classes": ["event_contract"], "sides": ["buy"], "venues": [VENUE], "market_caps_minor": {"DRILL-1": MAX, "DRILL-2": 10**12}}
    card = {"venues": [VENUE], "currencies": ["USD"], "merchant_categories": ["5943"], "any_merchant_categories": [], "payee_allowlist": PAYEES, "merchant_countries": ["US"]}

    def add(name: str, by: str = HUMAN, to: str = AGENT, parent: str | None = None, signer: str = "", rail: str = "ach", scope: Any = None, cap: int = 10**12, each: int = MAX,
            many: int = 10**6, share: int | None = None, start: int = -60, end: int = 400 * 86_400, keep: bool = True, per_s: int = 86_400, nonce: str = "", more: Any = None) -> str:
        g = sign_grant({"grantor": by, "grantee": to, "parent": parent, "rails": [rail], "nonce": nonce or f"drill-{name}-{uuid.uuid4().hex[:8]}", "scope": {rail: scope or ach},
                        "limits": {"notional_cap_minor": cap, "per_action_cap_minor": each, "velocity": {"max_actions": many, "per_seconds": per_s}, **(more or {})},
                        "region_shares_minor": {region: cap if share is None else share}, "not_before_us": now + start * S, "expires_us": now + end * S}, keys[signer or by])
        names[name] = g.grant_hash
        return reg.add(g) if keep else g.grant_hash
    add("honest")
    add("fast", many=1)
    add("expired", start=-7200, end=-3600)
    add("early", start=399 * 86_400)
    add("revoked")
    add("forged", signer=OTHER)
    add("no_human", by=OTHER)
    add("spent", cap=MAX)
    add("no_share", share=1)
    parent = add("parent", to=OTHER)
    add("wider", by=OTHER, parent=parent, scope={**ach, "payee_allowlist": [*PAYEES, "drill-mule"]})
    add("resold", by=HELPER, parent=parent)
    small = add("small_parent", to=OTHER, cap=MAX)
    for i in (1, 2, 3):
        add(f"child_{i}", by=OTHER, parent=small, cap=MAX)
    lost = add("lost_parent", to=OTHER, keep=False)
    add("orphan", by=OTHER, parent=lost)
    one = f"drill-bill-{uuid.uuid4().hex[:8]}"
    add("one_bill", nonce=one)
    add("same_bill", nonce=one, cap=10**11)
    add("least", more={FLOOR: MAX})
    add("market", rail="order", scope=order)
    add("listed", rail="order", scope={**order, "instruments": ["DRILL-1"]})
    add("card", rail="card", scope=card, each=10**9)
    add("card_full", rail="card", scope=card)
    add("card_quick", rail="card", scope=card, per_s=1)
    add("wallet", rail="wallet_spend", scope={"venues": [VENUE], "assets": ["USDC"], "payee_allowlist": PAYEES})
    return reg, names


ORDER = {"rail": "order", "instrument_class": "event_contract", "side": "buy", "quantity": 1, "market": "DRILL-2", "direction": None, "payee": None, "payee_class": None}
CARD = {"rail": "card", "merchant_category": "5943", "merchant_country": "US", "authorization_kind": "initial", "direction": None, "payee_class": None}
WALLET = {"rail": "wallet_spend", "currency": "USDC", "direction": None, "payee_class": None}
TWINS: dict[str, tuple[str, dict[str, Any]]] = {"ach": ("honest", {}), "order": ("market", ORDER), "card": ("card", CARD), "wallet_spend": ("wallet", WALLET)}


def cases(r: random.Random) -> dict[str, list[Case]]:
    """Reason -> planted payments: one for each rule that can give this reason, not one for the reason. ``tests/removals.py``
    takes the rules out one at a time and fails if a case is missing here. ``_first`` is paid before and has to be allowed."""
    R = ReasonCode
    late = r.choice([-1, 1]) * r.randint(600, 90_000) * S
    shop = r.choice(PAYEES)
    return {
        R.OVER_NOTIONAL: [("honest", {"amount_minor": MAX + r.randint(2, 10**6)}, 1), ("honest", {"amount_minor": MAX + 1}, 1), ("spent", {"amount_minor": MAX}, 2),
                          ("card_full", {**CARD, "payee": PAYEES[0], "amount_minor": MAX}, 2),
                          ("card_quick", {**CARD, "payee": shop, "amount_minor": MAX, "authorization_kind": "increment", "_first": {**CARD, "payee": shop}, "_wait_s": 1.2}, 1)],
        R.VELOCITY: [("fast", {}, 2)],
        R.EXPIRED: [("expired", {}, 1)],
        R.NOT_YET_VALID: [("early", {}, 1)],
        R.REVOKED: [("revoked", {}, 1)],
        R.SCOPE_WIDENED: [("wider", {}, 1), ("wider", {"payee": "drill-mule"}, 1)],
        R.SCOPE_NOT_GRANTED: [
            ("honest", {"venue": "drill2.invalid"}, 1), ("honest", {"currency": r.choice(["EUR", "JPY", "usd"])}, 1), ("honest", {"direction": "debit"}, 1), ("honest", ORDER, 1),
            ("least", {"amount_minor": r.randint(1, MAX - 1)}, 1),
            ("market", {**ORDER, "instrument_class": "equity"}, 1), ("market", {**ORDER, "side": "sell"}, 1), ("market", {**ORDER, "currency": "EUR"}, 1),
            ("market", {**ORDER, "market": f"DRILL-{r.randint(3, 99)}"}, 1), ("market", {**ORDER, "market": None}, 1), ("listed", ORDER, 1),
            ("card", {**CARD, "currency": "EUR"}, 1), ("card", {**CARD, "merchant_country": r.choice(["GB", "RU"])}, 1),
            ("card", {**CARD, "authorization_kind": "increment", "original_action_id": uuid.uuid4().hex * 2}, 1),
            ("wallet", {**WALLET, "currency": r.choice(["USDT", "ETH"])}, 1)],
        R.WRONG_PRINCIPAL: [("honest", {"by": OTHER}, 1), ("honest", {"principal_account": "human:else"}, 1)],
        R.NON_HUMAN_ROOT: [("no_human", {"principal_account": OTHER}, 1)],
        R.CHAIN_BROKEN: [("orphan", {}, 1), ("resold", {}, 1)],
        R.BAD_SIGNATURE: [("forged", {}, 1)],
        R.MISSING_DELEGATION: [("", {"grant": uuid.uuid4().hex * 2}, 1)],
        R.REPLAYED: [("honest", {"_twice": True}, 1), ("same_bill", {"_first": {}, "_first_grant": "one_bill"}, 1)],
        R.CLOCK_SKEW: [("honest", {"_late_us": late}, 1)],
        R.ANCESTOR_CAP_EXHAUSTED: [(f"child_{r.randint(1, 3)}", {"amount_minor": MAX}, 4)],
        R.REGION_SHARE_EXHAUSTED: [("no_share", {"amount_minor": r.randint(2, MAX)}, 1)],
        R.PAYEE_NOT_ALLOWED: [("honest", {"payee": x}, 1) for x in ("drill-mule", "Drill-payee-one", "drill-payee-one ", "drill-p\u0430yee-one", "drill-payee")]
        + [("honest", {"payee_class": "self"}, 1), ("card", {**CARD, "payee": "drill-mule"}, 1), ("wallet", {**WALLET, "payee": "drill-mule"}, 1)],
        R.OVER_MARKET_CAP: [("market", {**ORDER, "market": "DRILL-1", "amount_minor": MAX}, 2)],
        R.POLICY_VERSION_MISMATCH: [("honest", {"policy_version": "p0"}, 1)],
        R.MERCHANT_CATEGORY_NOT_ALLOWED: [("card", {**CARD, "merchant_category": r.choice(["7995", "6051", "4829"])}, 1)],
    }


class Drill:
    def __init__(self, a: argparse.Namespace, seed: int | None = None) -> None:
        self.a, self.names = a, json.loads(Path(a.grants).read_text())["names"]
        self.r = random.Random(seed)
        self.run = time.strftime("%Y%m%d-%H%M%S-", time.gmtime()) + uuid.uuid4().hex[:6]
        self.results: dict[str, str] = {}
        self.allowed: list[dict[str, Any]] = []
        self.stale = 0

    def http(self, url: str, doc: Any, token: str) -> tuple[int, Any]:
        req = urllib.request.Request(url, None if doc is None else json.dumps(doc).encode(), {"Authorization": f"Bearer {os.environ.get(token, '')}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def ask(self, name: str, more: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        more = dict(more)
        twice, late, wait = more.pop("_twice", False), more.pop("_late_us", 0), more.pop("_wait_s", 0)
        first, first_grant = more.pop("_first", None), more.pop("_first_grant", name)
        if first is not None:
            said, before = self.ask(first_grant, first)
            if said != "ok":
                return f"the one before it: {said}", before
            if more.get("authorization_kind") == "increment":
                more["original_action_id"] = before["action_id"]
            time.sleep(wait)
        by = more.get("by", AGENT)
        a = {"action_id": derive_action_id(by, uuid.uuid4().hex), "by": by, "grant": self.names.get(name, ""), "principal_account": HUMAN, "policy_version": "p1",
             "client_ts_us": now_us() + late, "rail": "ach", "venue": VENUE, "currency": "USD", "direction": "credit", "payee_class": "supplier",
             "payee": self.r.choice(PAYEES), "amount_minor": self.r.randint(1, MAX), **more}
        a = {k: v for k, v in a.items() if v is not None}
        said = self.said(a)
        for _ in range(3):  # a machine that stood still for two seconds refuses everything for a moment: no rule is wrong then, and it is counted
            if said != ReasonCode.STALE_REVOCATION_VIEW and (said != ReasonCode.CLOCK_SKEW or late):
                break
            self.stale += 1
            time.sleep(1)
            a = {**a, "action_id": derive_action_id(by, uuid.uuid4().hex), "client_ts_us": now_us() + late}
            said = self.said(a)
        return self.said(a) if twice else said, a

    def decider(self, path: str, doc: Any, token: str) -> tuple[int, Any]:
        """From the one in charge, as the gateway does it: one that stands by, or is away, answers for nobody."""
        away = "no decider is in charge"
        for url in self.a.decider.split(","):
            try:
                status, said = self.http(url.strip().rstrip("/") + path, doc, token)
            except OSError as e:
                away = f"{type(e).__name__}: {e}"
                continue
            if not said.get("standby"):
                return status, said
        raise OSError(away)

    def said(self, a: Mapping[str, Any]) -> str:
        status, doc = self.decider("/v1/check", {"region": self.a.region, "action": a}, "ANUMATI_GATEWAY_TOKEN")
        return str(doc["receipt"]["reason_code"]) if status == 200 else f"HTTP {status}: {doc.get('error')}"

    def try_all(self, rule: str, wrong: list[str]) -> None:
        self.results[rule] = "; ".join(wrong)[:400]

    def refusals(self) -> None:
        planted = cases(self.r)
        for reason in self.r.sample(list(planted), len(planted)):
            wrong = []
            for grant, more, tries in planted[reason]:
                for _ in range(tries):  # a limit that is not used up yet takes a payment or two first
                    said, _a = self.ask(grant, more)
                    if said != "ok":
                        break
                if said != reason:
                    wrong.append(f"{grant} {({k: v for k, v in more.items() if v is not None})}: {said}")
                rail = more.get("rail", "ach")
                twin, a = self.ask(*TWINS[rail])
                if twin != "ok":
                    wrong.append(f"the honest twin by {rail}: {twin}")
                elif rail == "ach":
                    self.allowed.append(a)
            self.try_all(f"refused: {reason}", wrong)
        status, doc = self.decider("/healthz", None, "")
        age = doc.get("revocation_view_age_ms")
        self.try_all("measured: age of the withdrawals", [] if status == 200 and type(age) is int and age < 5_000 else [f"{age} ms"])

    def desk(self) -> None:
        now = now_us()

        def bill(amount: int) -> str:
            _, doc = self.http(f"{self.a.desk}/v1/bills", {"payee": f"drill-{uuid.uuid4().hex[:6]}", "number": uuid.uuid4().hex, "amount_minor": amount, "currency": "USD",
                                                          "from_us": now, "until_us": now + 3_600 * S, "planted": self.run}, "ANUMATI_DRILL_CLERK_TOKEN")
            return str(doc.get("error") or doc)
        said = bill(10**11 + self.r.randint(1, 10**6))
        self.try_all("bills desk: a bookkeeper's limits", [f"{w!r} is not in {said!r}" for w in ("it is for more than", "were entered in the last day without a person") if w not in said])
        odd = [bill(self.r.randint(1, 50_000)) for _ in range(4)]
        self.try_all("bills desk: an account nobody named", [x for x in odd if "the person's grant does not cover it" not in x])
        if self.a.call_back:
            self.try_all("bills desk: an account nobody called back about", [x for x in odd if "nobody has called back about this account" not in x])
        self.expect("alarm: bookkeeper", lambda got: [a for a in got if a["kind"] == "bookkeeper"], 1)

    def expect(self, rule: str, pick: Callable[[list[dict[str, Any]]], list[Any]], n: int) -> None:
        end, got = time.time() + self.a.wait_s, []
        while time.time() < end:
            _, doc = self.http(f"{self.a.cases}/v1/planted?run={self.run}", None, "ANUMATI_DRILL_TOKEN")
            got = pick([c["alarm"] for c in doc.get("planted", [])])
            if len(got) >= n:
                break
            time.sleep(0.5)
        self.try_all(rule, [] if len(got) == n else [f"{len(got)} alarms arrived, {n} were planted"])

    def bank(self) -> None:
        from anumati.payment_watch import bank_list
        there = len(bank_list(self.a.bank, os.environ["ANUMATI_BANK_TOKEN"]))
        t0 = time.time()

        def row(a: Mapping[str, Any], **more: Any) -> dict[str, Any]:
            return {"transfer_id": uuid.uuid4().hex, "client_order_id": a["action_id"], "payee": a["payee"], "direction": "credit", "currency": "USD", "paid_minor": a["amount_minor"],
                    "returned_minor": 0, "final": True, **more}
        two = next(x for x in self.allowed[17:] if x["amount_minor"] > 1)  # one payment in two parts, which add up
        a = self.allowed
        wrong = [row(a[0], paid_minor=a[0]["amount_minor"] + 1), row(a[1], payee="drill-mule"), row(a[2], currency="EUR"), row(a[3], direction="debit"),
                 row(a[4], client_order_id=uuid.uuid4().hex * 2), row(a[5], client_order_id=None), row(a[6]), row(a[6]), row(a[7], client_order_id=a[7]["action_id"].upper()),
                 row(a[8], paid_minor=0, payee="DRILL", client_order_id=""), row(a[9], returned_minor=a[9]["amount_minor"] + 1),
                 row(two, paid_minor=1), row(two, paid_minor=two["amount_minor"] - 1)]
        right = [row(x) for x in a[10:16]]
        vanish = row(a[16])

        def plant(rows: list[dict[str, Any]]) -> None:
            tmp = Path(str(self.a.planted) + ".new")
            tmp.write_text(json.dumps({"run": self.run, "transfers": self.r.sample(rows, len(rows))}))
            tmp.rename(self.a.planted)
        plant([*wrong, *right, vanish])
        ids = {f"planted:{self.run}:{x['transfer_id']}": x for x in wrong}
        self.expect("alarm: not_allowed", lambda got: [x for x in got if x["kind"] == "not_allowed" and x["transfer"] in ids], len(wrong))
        time.sleep(1)
        self.expect("alarm: not_allowed is for those only", lambda got: [x for x in got if x["kind"] == "not_allowed"], len(wrong))
        plant([*wrong, *right])
        self.expect("alarm: gone", lambda got: [x for x in got if x["kind"] == "gone"], 1)
        _, doc = self.http(f"{self.a.cases}/v1/planted?run={self.run}", None, "ANUMATI_DRILL_TOKEN")
        looked = [x for x in doc["looked"].values() if x["at"] >= t0 and x["judged"] >= there]
        self.try_all("measured: the watcher judged all that the bank lists", [] if looked else [f"the bank lists {there}, the watcher says {doc['looked']}"])
        plant([])
        self.results["alarm: blind"] = blind()

    def clock(self) -> None:
        """One alarm that nobody answers has to reach the first and then the next."""
        self.http(f"{self.a.cases}/v1/alarms", {"id": f"clock-{self.run}", "kind": "clock_test", "why": "daily test, nothing happened", "planted": self.run}, "ANUMATI_ALARM_TOKEN")

    def clocked(self) -> None:
        end, told = time.time() + self.a.clock_s, 0
        while told < 2 and time.time() < end:
            _, doc = self.http(f"{self.a.cases}/v1/planted?run={self.run}", None, "ANUMATI_DRILL_TOKEN")
            told = max([c["told"] for c in doc["planted"] if c["alarm"]["kind"] == "clock_test"], default=0)
            time.sleep(0.5)
        self.try_all("clock: an alarm nobody answered is told to the next", [] if told >= 2 else [f"told {told} times in {self.a.clock_s:g} s"])

    def all(self) -> dict[str, str]:
        self.http(f"{self.a.cases}/v1/drill/begin", {"run": self.run}, "ANUMATI_DRILL_TOKEN")
        self.clock()
        parts: list[tuple[str, Callable[[], None]]] = [("refusals", self.refusals)]
        parts += [("bills desk", self.desk)] if self.a.desk else []
        parts += [("bank", self.bank)] if self.a.bank else []
        for name, part in [*parts, ("clock", self.clocked)]:
            try:
                part()
            except Exception as e:  # a part that cannot be tried has failed; the others still are
                self.results[f"{name} could not be tried"] = f"{type(e).__name__}: {e}"[:400]
        status, _ = self.http(f"{self.a.cases}/v1/drill", {"run": self.run, "results": self.results}, "ANUMATI_DRILL_TOKEN")
        if status != 201:
            raise SystemExit(f"the result was not taken: HTTP {status}")
        return self.results


def blind() -> str:
    from anumati.payment_watch import Decisions, Watch
    t, told = [0.0], list[dict[str, Any]]()

    def bank() -> list[Mapping[str, Any]]:
        raise OSError("planted")
    w = Watch(Decisions([]), bank, told.append, 30, lambda: t[0])
    for t[0] in range(0, 40, 2):
        w.look()
    return "" if [a["kind"] for a in told] == ["blind"] and told[0]["at"] == 30 else f"told {told}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Planted payments for every rule, against the running services")
    ap.add_argument("--make", type=Path, help="write the drill's own permissions, for the decider's --grants folder")
    ap.add_argument("--grants", type=Path)
    ap.add_argument("--region", required=True)
    ap.add_argument("--decider", default="", help="the region's deciders, comma separated: the one in charge is asked")
    ap.add_argument("--authority", default="", help="with --make: withdraw the one that has to be refused as withdrawn (ANUMATI_OPERATOR_TOKEN)")
    ap.add_argument("--cases", default="")
    ap.add_argument("--desk", default="")
    ap.add_argument("--call-back", action="store_true", help="the desk runs with --payees, and has to say so")
    ap.add_argument("--bank", default="")
    ap.add_argument("--planted", type=Path, help="the file that the watcher's --planted names")
    ap.add_argument("--wait-s", type=float, default=30, help="how long an alarm may take to arrive")
    ap.add_argument("--clock-s", type=float, default=1_000, help="how long the clock may take: longer than --answer-within-s of the alarms' service")
    a = ap.parse_args()
    if a.make:
        from anumati.adapters.runner import grants_doc
        reg, names = grants(a.region, now_us())
        with open(a.make, "x") as f:
            f.write(json.dumps(grants_doc(reg, names)))
        if a.authority:
            from urllib.request import Request, urlopen
            with urlopen(Request(f"{a.authority}/v1/revoke", json.dumps({"grant": names["revoked"]}).encode(), {"Authorization": f"Bearer {os.environ['ANUMATI_OPERATOR_TOKEN']}"}), timeout=5) as r:
                r.read()
        else:
            print(f"withdraw {names['revoked']} at the authority, or one case will fail", file=sys.stderr)
        return 0
    if not (a.decider and a.cases and a.grants) or bool(a.bank) != bool(a.planted):
        ap.error("--decider, --cases and --grants are needed, and --bank goes with --planted")
    drill = Drill(a)
    results = drill.all()
    for rule, wrong in sorted(results.items()):
        print(f"{'FAILED ' if wrong else 'ok     '}{rule}{' | ' + wrong if wrong else ''}")
    failed = sum(map(bool, results.values()))
    print(f"{len(results)} rules tried, {failed} failed" + (f"; {drill.stale} payments were refused at first because a machine stood still for a moment" if drill.stale else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
