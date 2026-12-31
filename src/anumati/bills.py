"""The bills desk: one signed grant for each bill, so an agent can pay only what is owed (decision 0028).

Run: PYTHONPATH=src python3 -m anumati.bills --root DIR/root.json --agent agent:NAME --region r01
         --file DIR/bills.jsonl --authority http://host:8096 [--port 8098]

A person grants to the desk (``platform:...``): these payees, this much for one bill and in all.
Whoever keeps the books enters bills; the agent cannot. For each bill the desk signs the agent a
grant for one payment to one payee, up to the bill's amount, between its dates. ``check()`` already
enforces the rest: the chain starts with the person and only narrows.

* **Paid once.** The grant's nonce comes from the payee and the bill's number, so two grants for
  one bill, whatever happened between them, can lead to one payment. Every bill belongs to one
  region, because regions do not share what they have seen.
* **Exactly the bill.** The grant's least amount is also its most. An agent that could pay one cent, or
  nothing, would use the bill up (decision 0031).
* **The number is read loosely.** ``INV-0017``, ``inv 17`` and ``INV/17`` are one bill.
* **A bill that looks like another** is refused until a person says that it is another one: the
  same payee, amount and currency within 20 days, or the same number and amount for another payee,
  which is what one bill looks like when a supplier has two accounts.
* **A changed bill** is refused while the first stands. Withdraw that one, then enter the new one.
  If the first was already paid, the new one cannot be.

* **A bookkeeper alone can enter only so much in a day** (``--clerk-alone-minor``, decision 0033). What goes over
  it waits for a person. Without that, whoever steals the bookkeeper's login gets all that the person granted.

A bill is on disk before it is published, and published before it is answered. Entering the same
bill again gives the same grant, so whoever got no answer asks again.

**Paying again** (decision 0029). A payment can fail, be cancelled, come back, or be too small. A person
then asks for the rest (:meth:`Desk.again`). The desk asks the decider what was allowed for the bill, and
the bank what became of it. It signs a grant for what is missing, and only if each earlier payment is
final in the bank's own record. A payment that the bank does not know counts as paid.

What it cannot see: whether a bill is true. If the books are fooled, a payee the person named is
paid for nothing. An account the person did not name never is.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
import re
import sys
import threading
import time
import unicodedata
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anumati import blocks, payees
from anumati.authority import JsonHandler, Server, caller, now_us, tokens
from anumati.blocks import BillRefused
from anumati.canonical import leaf_hash
from anumati.cases import alarm_id
from anumati.decisionlog import flush_fd
from anumati.grants import Grant, harness_private_key, sign_grant
from anumati.keys import private
from anumati.life import FINAL, NOT_THERE, life_of
from anumati.limits import FLOOR, whole
from anumati.scope import widenings

S = 1_000_000
WOULD_PASS = "no rule refuses it, and this login signs nothing: it is for the daily test"
DAY_US = 86_400 * S
ALIKE_US = 20 * 86_400 * S
RAILS = {"ach": "currencies", "wallet_spend": "assets"}  # where a payee is an account, and where its currency stands
FIELDS = ("payee", "number", "amount_minor", "currency", "from_us", "until_us")


NEVER_AFTER_US = 10 * 86_400 * S  # longer than any gateway sends a payment again, and than a request can be on its way


def identity(e: Mapping[str, Any]) -> tuple[str, str]:
    return e["payee"], same_number(e["number"])


def same_number(number: str) -> str:
    """The bill's number without what people write differently: case, spaces, marks, leading zeros."""
    # a mark between two digits does part them: 2026-1 is not 20261
    parted = re.sub(r"(?<=\d)[^\w]+(?=\d)", "-", unicodedata.normalize("NFKC", number).casefold())
    kept = "".join(c for c in parted if c.isalnum() or c == "-")
    kept = re.sub(r"(?<!\d)-|-(?!\d)", "", kept)
    return re.sub(r"(?<!\d)0+(?=\d)", "", kept)


def one_payment(body: Mapping[str, Any], desk: str = "") -> str | None:
    """Why this grant lets an agent decide for itself what is owed, or None.

    Only for kinds of payment whose payee is an account. An order or a card purchase has no bill.
    With ``desk``, only that one may sign for an agent: a person who was fooled could otherwise go past the desk and its call back (decision 0036)."""
    for rail in body["rails"]:
        if rail not in RAILS or str(body["grantee"]).startswith(("platform:", "human:")):
            continue
        if desk and body["grantor"] != desk:
            return f"{body['grantor']} signed it for {body['grantee']}, and not the bills desk {desk}"
        if len(body["scope"].get(rail, {}).get("payee_allowlist", [])) != 1:
            return f"it lets {body['grantee']} choose whom to pay by {rail}"
        v = body["limits"]["velocity"]
        if v["max_actions"] != 1 or v["per_seconds"] * S < body["expires_us"] - body["not_before_us"]:
            return f"it lets {body['grantee']} pay more than once by {rail}"
    return None


class Desk:
    def __init__(self, root: Grant, key: Ed25519PrivateKey, agent: str, region: str, path: Path | None = None, level: str = "full",
                 clerk_alone_minor: int | None = None, clerk_bill_minor: int | None = None) -> None:
        body = root.body
        self.rail = body["rails"][0] if len(body["rails"]) == 1 else ""
        if self.rail not in RAILS:
            raise SystemExit(f"the desk's grant must be for one of {', '.join(RAILS)}, and nothing else")
        if not body["scope"][self.rail].get("payee_allowlist"):
            raise SystemExit("the desk's grant names no payees: anyone could then be entered as one")
        if set(k for k, v in body["region_shares_minor"].items() if v) != {region}:
            raise SystemExit(f"the desk's grant must give all of its money to {region}: a bill is paid in one region only")
        self.root, self.key, self.agent, self.region, self.level = root, key, agent, region, level
        self.clerk_alone_minor, self.clerk_bill_minor = clerk_alone_minor, clerk_bill_minor
        self.stops = blocks.Stops(None if path is None else path.with_name(path.name + ".blocks"), level)
        self.payees: payees.Payees | None = None  # decision 0036; None: no call is needed
        self.lock = threading.Lock()
        self.bills: dict[tuple[str, str], dict[str, Any]] = {}  # (payee, number read loosely) -> the last entry
        self.entries: list[dict[str, Any]] = []
        self.fd: int | None = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            data = path.read_bytes()
            good = data.rfind(b"\n") + 1
            for line in data[:good].splitlines():
                self._keep(json.loads(line))
            if good != len(data):  # cut off while being written, so never published
                os.ftruncate(self.fd, good)
                flush_fd(self.fd, level)

    def _keep(self, e: dict[str, Any]) -> None:
        if set(e["grant"]["region_shares_minor"]) != {self.region}:
            raise SystemExit(f"bill {e['number']} belongs to another region, and only that one knows whether it was paid")
        self.entries.append(e)
        self.bills[identity(e)] = e

    def _write(self, e: dict[str, Any]) -> None:
        if self.fd is not None:
            line = json.dumps(e, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            if os.write(self.fd, line) != len(line):
                os._exit(70)  # the file's end is unknown: start again and read it
            flush_fd(self.fd, self.level)
        self._keep(e)

    def enter(self, payee: str, number: str, amount_minor: int, currency: str, from_us: int, until_us: int, another: bool = False,
              by_person: bool = False, entered_us: int | None = None, by: str = "", only_try: bool = False) -> Grant:
        entered_us = now_us() if entered_us is None else entered_us
        bill = dict(zip(FIELDS, (payee, number, amount_minor, currency, from_us, until_us), strict=True))
        if not all(isinstance(bill[f], str) and bill[f] for f in ("payee", "number", "currency")):
            raise BillRefused("payee, number and currency must be text")
        if not all(whole(bill[f]) for f in ("amount_minor", "from_us", "until_us")) or amount_minor == 0 or until_us <= from_us:
            raise BillRefused("the amount must be above zero and the dates in order, in whole numbers")
        loose = same_number(number)
        if not loose:
            raise BillRefused("the bill's number has no letter or digit")
        with self.lock:
            if stop := self.stops.on(payee, loose, by):
                raise BillRefused(f"stopped by {stop['confirmed'][0]['by']} (block {stop['id']}): {stop['why']}", stopped=True)
            old = self.bills.get((payee, loose))
            if old is not None and not old["withdrawn"]:
                if all(old[f] == bill[f] for f in FIELDS if f != "number") and not only_try:
                    return self.grant_of(old)
                raise BillRefused(f"bill {old['number']} of this payee is already entered, and differs. Withdraw it first")
            first = "bill-" + leaf_hash({"payee": payee, "number": loose})
            if any(e["grant"]["nonce"] != first for e in self._entries(bill)):
                raise BillRefused(f"bill {number} of this payee was entered before, and part of it was paid. A person has to have the rest paid (again), or enter another number")
            # a withdrawn one counts too: it may have been paid first
            alike = next((e for (p, n), e in self.bills.items() if e["amount_minor"] == amount_minor and e["currency"] == currency
                          and (p, n) != (payee, loose) and (n == loose or p == payee and abs(e["from_us"] - from_us) < ALIKE_US)), None)
            why = [] if alike is None or another else [f"it looks like bill {alike['number']} of {alike['payee']}, for the same amount"]
            if not by_person and self.clerk_bill_minor is not None and amount_minor > self.clerk_bill_minor:
                why.append(f"it is for more than {self.clerk_bill_minor}")
            if not by_person and self.clerk_alone_minor is not None:
                # a withdrawn one counts too: it may have been paid. So does one entered "later" than now, after a clock was set back
                had = sum(e["amount_minor"] for e in self.entries if not e["withdrawn"] and e.get("clerk_us", entered_us - DAY_US) > entered_us - DAY_US)
                if had + amount_minor > self.clerk_alone_minor:
                    why.append(f"{had} were entered in the last day without a person, and with this bill it is more than {self.clerk_alone_minor}")
            # every reason at once: when a thief has used up the day, a bill for an account nobody named still has to show as one
            if wide := self._wide(self._body(bill, amount_minor, from_us, first)):
                raise BillRefused("; ".join([x for x in (wide, self._uncalled(payee)) if x] + why))
            if uncalled := self._uncalled(payee):  # a person cannot allow it either: the person is who gets fooled
                raise BillRefused("; ".join([uncalled, *why]), waits=True)
            if why:
                raise BillRefused("; ".join(why), person=True)
            if only_try:
                raise BillRefused(WOULD_PASS)
            return self._sign(bill, amount_minor, from_us, first, entered_by=by, **({} if by_person else {"clerk_us": entered_us}))

    def _entries(self, bill: Mapping[str, Any]) -> list[dict[str, Any]]:
        return [e for e in self.entries if identity(e) == identity(bill)]

    def _body(self, bill: Mapping[str, Any], amount_minor: int, from_us: int, nonce: str) -> dict[str, Any]:
        payee, currency, until_us = bill["payee"], bill["currency"], bill["until_us"]
        root = self.root.body
        scope = {**root["scope"][self.rail], "payee_allowlist": [payee], RAILS[self.rail]: [currency]}
        body = {
            "grantor": root["grantee"], "grantee": self.agent, "parent": self.root.grant_hash, "rails": [self.rail], "scope": {self.rail: scope},
            "limits": {"notional_cap_minor": amount_minor, "per_action_cap_minor": amount_minor, FLOOR: amount_minor,
                       "velocity": {"max_actions": 1, "per_seconds": max(root["limits"]["velocity"]["per_seconds"], (until_us - from_us) // S + 1)}},
            "region_shares_minor": {self.region: amount_minor},
            "not_before_us": max(from_us, root["not_before_us"]), "expires_us": until_us,
            "nonce": nonce}
        return body

    def _uncalled(self, payee: str) -> str:
        return "" if self.payees is None else self.payees.why_not(payee)

    def _wide(self, body: dict[str, Any]) -> str:
        wide = widenings(body, self.root.body)
        return f"the person's grant does not cover it: {', '.join(wide)}" if wide else ""

    def _sign(self, bill: dict[str, Any], amount_minor: int, from_us: int, nonce: str, **why: Any) -> Grant:
        body = self._body(bill, amount_minor, from_us, nonce)
        if wide := self._wide(body) or self._uncalled(bill["payee"]):
            raise BillRefused(wide)
        grant = sign_grant(body, self.key)
        self._write({**bill, "withdrawn": False, "grant": body, "signature_hex": grant.signature.hex(), **why})
        return grant

    def again(self, payee: str, number: str, until_us: int, now_us: int, used: Callable[[str], Mapping[str, Any]],
              transfers: Callable[[str], list[Mapping[str, Any]]], never_came: Mapping[str, str] | None = None) -> Grant:
        """A grant for what is missing of a bill. ``used`` asks the decider about a grant, ``transfers`` the bank about an action id.

        ``never_came``: action id -> the bank's own statement that this payment did not come and will not.
        A person brings it. It counts only for a payment that the bank still does not list, whose permission
        is over, and that was allowed at least ``NEVER_AFTER_US`` ago. It is kept with the bill."""
        with self.lock:
            bill = self.bills.get((payee, same_number(number)))
            if bill is None:
                raise BillRefused("no such bill was entered")
            if stop := self.stops.on(payee, same_number(number), bill.get("entered_by", "")):
                raise BillRefused(f"stopped (block {stop['id']}): {stop['why']}")
            tried: dict[str, Mapping[str, Any]] = {leaf_hash(e["grant"]): e for e in self._entries(bill)}
            held, seen = 0, []
            for grant in tried:
                got = used(grant)
                if got.get("grant") != grant or not got.get("known"):
                    raise BillRefused("the decider does not know the bill's grant")
                if not got["allowed"] and not got["over"]:
                    raise BillRefused("it can still be paid with the grant it has")
                for p in got["allowed"]:
                    listed = transfers(p["action"]["action_id"])
                    life = life_of(p["action"], listed)
                    word = (never_came or {}).get(p["action"]["action_id"])
                    if word and life.state == NOT_THERE and got["over"] and now_us - p["at_us"] >= NEVER_AFTER_US:
                        seen.append({"action_id": p["action"]["action_id"], "never_came": word})
                        continue
                    if life.state != FINAL or life.problems:
                        raise BillRefused(f"payment {p['action']['action_id'][:16]} is {life.state}" + "".join(f"; {x}" for x in life.problems))
                    held += life.held_minor
                    seen.append({"action_id": p["action"]["action_id"], "transfers": listed})
            missing = bill["amount_minor"] - held
            if missing <= 0:
                raise BillRefused("it is paid in full")
            fields = {**{f: bill[f] for f in FIELDS}, "until_us": until_us}
            if not whole(until_us) or until_us <= now_us:
                raise BillRefused("the new date must be in the future")
            # nothing was ever paid: still the first payment, with its nonce. Else a bill withdrawn and entered anew could be paid beside this one
            which = {"payee": payee, "number": same_number(number), **({"again": len(tried)} if seen else {})}
            return self._sign(fields, missing, now_us, "bill-" + leaf_hash(which), because=seen, entered_by=bill.get("entered_by", ""))

    @staticmethod
    def grant_of(e: Mapping[str, Any]) -> Grant:
        return Grant(e["grant"], bytes.fromhex(e["signature_hex"]))

    def standing(self, payee: str, number: str) -> Grant | None:
        e = self.bills.get((payee, same_number(number)))
        return None if e is None or e["withdrawn"] else self.grant_of(e)

    def withdrawn(self, payee: str, number: str) -> None:
        """To be called once the revocation of its grant was issued, never before."""
        with self.lock:
            self._write({**self.bills[payee, same_number(number)], "withdrawn": True})


class Behaviour:
    """A login of the books that behaves as no bookkeeper does: an alarm, and nothing is stopped (decision 0034).

    Reaching the day's limit is no sign of anything: then a person enters the rest. These are: ``ODD`` bills in
    ten minutes that could never be right, or ``fast`` bills in ten minutes, refused or not. A person does not type
    30 in that time. A login that uploads the books does, so ``fast`` can be raised, or 0 for never."""

    ODD, WINDOW_US = 3, 600 * S

    def __init__(self, tell: Callable[[dict[str, Any]], None], drill: str = "", fast: int = 30) -> None:
        self.tell, self.drill, self.fast, self.lock = tell, drill, fast or float("inf"), threading.Lock()
        self.did: dict[str, list[tuple[int, bool]]] = {}
        self.told: dict[str, int] = {}
        self.run = ""

    def used_by_another(self, login: str, at_us: int) -> None:
        self.tell({"id": alarm_id("drill_login_used", login, at_us), "kind": "drill_login_used", "login": login, "at": at_us / S,
                   "why": "the daily test's login tried a bill that no rule refuses. The test never does. Nothing was signed. Give the test a new login"})

    def saw(self, login: str, odd: bool, at_us: int, planted: str = "") -> None:
        with self.lock:
            if login == self.drill and planted != self.run:  # each planted run is counted by itself
                self.run, self.did[login] = planted, []
            did = self.did[login] = [x for x in self.did.get(login, []) if x[0] > at_us - self.WINDOW_US] + [(at_us, odd)]
            n = sum(x[1] for x in did)
            if (n < self.ODD and len(did) < self.fast) or self.told.get(login, -3600 * S) > at_us - 3600 * S and login != self.drill:
                return
            self.told[login] = at_us
            self.did[login] = []
        self.tell({"id": alarm_id("bookkeeper", login, at_us), "kind": "bookkeeper", "login": login, "since_us": did[0][0], "at": at_us / S, "entered": len(did), "never_right": n,
                   "why": f"{len(did)} bills in ten minutes, {n} of them for an account nobody named or a number that is taken",
                   **({"planted": planted} if login == self.drill and planted else {})})


class Sources:
    """Where the desk reads what became of a payment: the deciders of its region, and the bank."""

    def __init__(self, deciders: list[str], token: str, bank: str, bank_token: str) -> None:
        self.deciders, self.token, self.bank, self.bank_token = [d.rstrip("/") for d in deciders], token, bank.rstrip("/"), bank_token

    @staticmethod
    def _get(url: str, token: str) -> Any:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}), timeout=10) as r:
            return json.load(r)

    def used(self, grant: str) -> Mapping[str, Any]:
        for d in self.deciders:
            try:
                got: Mapping[str, Any] = self._get(f"{d}/v1/used?grant={grant}", self.token)
                return got
            except OSError:  # standing by, or away
                continue
        raise OSError("no decider in charge answers")

    def transfers(self, action_id: str) -> list[Mapping[str, Any]]:
        got = self._get(f"{self.bank}/transfers?client_order_id={action_id}", self.bank_token)["transfers"]
        if not isinstance(got, list) or any(not isinstance(t, dict) or t.get("client_order_id") != action_id for t in got):
            raise OSError("the bank answered about something else")
        return got


class Publisher:
    """The authority hands grants and revocations to every decider."""

    def __init__(self, url: str, token: str) -> None:
        self.url, self.token = url.rstrip("/"), token

    def post(self, path: str, doc: Any) -> None:
        req = urllib.request.Request(self.url + path, json.dumps(doc).encode(), {"Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=5) as r:
            r.read()

    def grant(self, g: Grant) -> None:
        self.post("/v1/grants", {"body": g.body, "signature_hex": g.signature.hex()})


def serve(desk: Desk, out: Publisher, clerks: Mapping[str, str], people: Mapping[str, str], host: str, port: int,
          sources: Sources | None = None, blocker: blocks.Blocker | None = None, behaviour: Behaviour | None = None) -> Server:
    class Handler(JsonHandler):
        def do_GET(self) -> None:
            if self.path == "/v1/blocks" and blocker is not None:
                if caller(self.headers, people) is None:
                    return self.answer(401, {"error": "a person's credential is needed"})
                return self.answer(200, blocker.shown())
            if self.path == "/v1/payees" and desk.payees is not None:
                if caller(self.headers, people) is None:
                    return self.answer(401, {"error": "a person's credential is needed"})
                return self.answer(200, desk.payees.shown())
            self.answer(200 if self.path == "/healthz" else 404, {"ok": self.path == "/healthz"})

        def do_POST(self) -> None:
            try:
                doc = self.body()
            except ValueError:
                self.close_connection = True
                return self.answer(400, {"error": "invalid JSON body"})
            person = caller(self.headers, people)
            if person is None and caller(self.headers, clerks) is None:
                return self.answer(401, {"error": "a credential of the books is needed"})
            if not isinstance(doc, dict):
                return self.answer(400, {"error": "a bill is an object"})
            by = person or caller(self.headers, clerks) or ""
            tests = behaviour is not None and bool(behaviour.drill) and by == behaviour.drill and person is None
            if tests and self.path != "/v1/bills":  # that login lies in a service that always runs: it only ever tries bills
                return self.answer(403, {"error": "this login is for the daily test"})
            if self.path.startswith("/v1/blocks") and blocker is not None:
                if person is None:
                    return self.answer(403, {"error": "only a person can stop payments or let them go on"})
                try:
                    return self.answer(*blocker.do(self.path[len("/v1/blocks"):].strip("/"), doc, person))
                except blocks.Refused as e:
                    return self.answer(e.status, {"error": str(e), **e.more})
                except OSError as e:
                    return self.answer(503, {"error": f"not done, ask again: {type(e).__name__}: {e}"})
            if self.path.startswith("/v1/payees/") and desk.payees is not None:
                try:
                    return self.answer(*desk.payees.do(self.path[len("/v1/payees/"):], doc, by, person is not None))
                except blocks.Refused as e:
                    return self.answer(e.status, {"error": str(e)})
                except OSError as e:
                    return self.answer(503, {"error": f"not written down, so not done: {e}"})
            try:
                if self.path == "/v1/bills":
                    planted = str(doc.pop("planted", "")) if tests else ""
                    another = doc.pop("another", False)
                    if set(doc) != set(FIELDS) or type(another) is not bool:
                        return self.answer(400, {"error": f"a bill has {', '.join(FIELDS)}"})
                    if another and person is None:
                        return self.answer(403, {"error": "only a person can say that it is another bill"})
                    g = desk.enter(**doc, another=another, by_person=person is not None, by=by, only_try=tests)
                    if behaviour and person is None:
                        behaviour.saw(by, False, now_us())
                    out.grant(g)
                    return self.answer(201, {"grant": g.grant_hash})
                if self.path == "/v1/again":
                    if person is None:
                        return self.answer(403, {"error": "only a person can have a bill paid again"})
                    if sources is None:
                        return self.answer(404, {"error": "start the desk with --deciders and --bank"})
                    never = doc.setdefault("never_came", {})
                    if (set(doc) != {"payee", "number", "until_us", "never_came"} or not isinstance(doc["payee"], str) or not isinstance(doc["number"], str)
                            or not isinstance(never, dict) or not all(isinstance(v, str) and v.strip() for v in never.values())):
                        return self.answer(400, {"error": "payee, number and until_us are needed; never_came is action id: the bank's statement"})
                    g = desk.again(**doc, now_us=now_us(), used=sources.used, transfers=sources.transfers)
                    out.grant(g)
                    return self.answer(201, {"grant": g.grant_hash, "amount_minor": g.body["limits"]["notional_cap_minor"]})
                if self.path == "/v1/withdraw":
                    payee, number = doc.get("payee"), doc.get("number")
                    standing = desk.standing(payee, number) if isinstance(payee, str) and isinstance(number, str) else None
                    if standing is None:
                        return self.answer(404, {"error": "no such bill stands"})
                    out.post("/v1/revoke", {"grant": standing.grant_hash})
                    desk.withdrawn(str(payee), str(number))
                    return self.answer(200, {"withdrawn": standing.grant_hash})
            except BillRefused as e:
                if behaviour and tests and str(e) == WOULD_PASS:
                    # the daily test never sends such a bill, unless a rule is broken. Not called planted, whatever it says of itself
                    behaviour.used_by_another(by, now_us())
                if behaviour and person is None and self.path == "/v1/bills":
                    behaviour.saw(by, e.odd, now_us(), planted)
                return self.answer(409, {"error": str(e), "a_person_can_allow_it": e.person, "somebody_has_to_call": e.waits})
            except (OSError, ValueError, KeyError) as e:
                return self.answer(503, {"error": f"not done, ask again: {type(e).__name__}: {e}"})
            self.answer(404, {"error": "not found"})

    return Server((host, port), Handler)


def main() -> None:
    ap = argparse.ArgumentParser(description="Anumati bills desk")
    ap.add_argument("--root", type=Path, required=True, help="the person's grant to the desk, in a grants file")
    ap.add_argument("--agent", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--file", type=Path, required=True)
    ap.add_argument("--authority", required=True)
    ap.add_argument("--key", type=Path, help="the desk's own private key (python -m anumati.keys FILE)")
    ap.add_argument("--deciders", default="", help="the region's deciders, comma separated; with --bank, a person can have a failed payment made again")
    ap.add_argument("--bank", default="", help="where the bank's own transfers are read: GET /transfers?client_order_id=")
    ap.add_argument("--clerk-alone-minor", type=int, help="what bookkeepers may enter in one day, all together, before a person has to enter the rest")
    ap.add_argument("--clerk-bill-minor", type=int, help="the largest single bill a bookkeeper may enter without a person")
    ap.add_argument("--cases", default="", help="where alarms wait for a person (python -m anumati.cases)")
    ap.add_argument("--clerk-fast", type=int, default=30, help="so many bills by one login in ten minutes are an alarm; 0 for never")
    ap.add_argument("--drill-login", default="", help="the bookkeeper's login that only the daily test uses")
    ap.add_argument("--block-alone-minor", type=int, default=2_500_000, help="what one person may stop in a day; more needs a second person")
    ap.add_argument("--payees", type=Path, help="the log of suppliers and calls: no new account is paid before somebody called the supplier back")
    ap.add_argument("--known", type=Path, help="with --payees, at the first start: [{supplier, number, accounts}] as they are today")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8098)
    a = ap.parse_args()
    clerks, people = tokens(os.environ.get("ANUMATI_CLERK_TOKENS", "")), tokens(os.environ.get("ANUMATI_PERSON_TOKENS", ""))
    given = [Grant(g["body"], bytes.fromhex(g["signature_hex"])) for g in json.loads(a.root.read_text())["grants"]]
    roots = [g for g in given if g.grantee.startswith("platform:")]
    if len(roots) != 1:
        raise SystemExit(f"{a.root} must hold one grant to a platform: desk")
    desk = Desk(roots[0], private(a.key) if a.key else harness_private_key(roots[0].grantee), a.agent, a.region, a.file,
                clerk_alone_minor=a.clerk_alone_minor, clerk_bill_minor=a.clerk_bill_minor)
    if a.clerk_alone_minor is None:
        print("a bookkeeper alone can enter bills up to the person's whole grant; use --clerk-alone-minor", file=sys.stderr, flush=True)
    if a.payees is None:
        print("a new account is paid without anybody calling the supplier back; use --payees", file=sys.stderr, flush=True)
    else:
        desk.payees = payees.Payees(a.payees, payees.known_from(a.known))
        for x in desk.root.body["scope"][desk.rail]["payee_allowlist"]:
            if desk.payees.why_not(x):
                print(f"{x} is in the person's grant, and is not paid: {desk.payees.why_not(x)}", file=sys.stderr, flush=True)
    if not a.key:
        print("signing with the lab key, which anyone can derive; use --key", file=sys.stderr, flush=True)
    out = Publisher(a.authority, os.environ.get("ANUMATI_DESK_TOKEN", ""))
    print(f"{len(desk.bills)} bills, the person's grant runs out {datetime.datetime.fromtimestamp(roots[0].body['expires_us'] / S, datetime.UTC):%Y-%m-%d}", flush=True)
    sources = Sources(a.deciders.split(","), out.token, a.bank, os.environ.get("ANUMATI_BANK_TOKEN", "")) if a.deciders and a.bank else None
    blocker = blocks.Blocker(desk, out, sources, a.block_alone_minor)
    blocker.resume()
    behaviour = None
    if a.cases:
        from anumati.payment_watch import Sender
        sender = Sender(a.cases, os.environ.get("ANUMATI_ALARM_TOKEN", ""))
        behaviour = Behaviour(sender.waits.append, a.drill_login, a.clerk_fast)
        if desk.payees is not None:
            desk.payees.tell = sender.waits.append
            desk.payees.tell_again()

        def deliver() -> None:
            while True:
                sender.send(True)
                time.sleep(1)
        threading.Thread(target=deliver, daemon=True).start()
    serve(desk, out, clerks, people, a.host, a.port, sources, blocker, behaviour).serve_forever()


if __name__ == "__main__":
    main()
