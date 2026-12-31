"""A person stops payments, exactly as many as needed, and lets them go on again (decision 0034).

Part of the bills desk (:mod:`anumati.bills`), with a person's credential:

* ``POST /v1/blocks/plan`` ``{"scope": S}`` or ``{"alarm": A}``: what it would stop. Changes nothing;
* ``POST /v1/blocks`` ``{"scope": S, "why": text, "at_most_minor": N, "alarm": id}``: stop it. Above
  ``--block-alone-minor``, all blocks of one person in a day together, it waits for a second person;
* ``POST /v1/blocks/confirm`` ``{"id": block, "at_most_minor": N}``: the second person. The same for lifting;
* ``POST /v1/blocks/lift`` ``{"id": block, "why": text}``: every stopped bill still owed can be paid again, once.

A scope is ``{"bill": {"payee", "number"}}``, ``{"payee": P}``, ``{"entered_by": login, "since_us": T}`` or
``{"all": true}``. While it stands, no new bill in it is signed either.

Stopping withdraws each bill's own permission. A payment allowed a moment before may still leave: the
answer says which bills were paid and which were stopped, as the decider tells it afterwards.

``FILE.blocks`` holds every step. Each line names the one before, so a changed or missing line shows. That
does not show lines cut off the end: every answer carries the last line's mark, and ``python -m anumati.blocks
FILE.blocks --mark M`` says whether the file still holds it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
import uuid
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any

from anumati.authority import now_us
from anumati.decisionlog import flush_fd

if TYPE_CHECKING:
    from anumati.bills import Desk, Publisher, Sources

DAY_US = 86_400_000_000
WAITS_US = 900_000_000  # for the second person
SEEN_WITHIN_S = 10
OUTSIDE = ("This payment did not ask Anumati, so nothing that is stopped here stops the next one. Call the bank to hold the account's "
           "payments, change the bank's key, and compare the gateway's tool table with the reviewed one")


class BillRefused(ValueError):
    """Nothing was signed. ``person`` is true if a person may say that it is right after all.

    It lives here because ``python -m anumati.bills`` loads that file twice, and a class of the second copy catches nothing of the first."""

    def __init__(self, why: str, person: bool = False, stopped: bool = False, waits: bool = False) -> None:
        super().__init__(why)
        self.person, self.stopped, self.waits = person, stopped, waits  # waits: for a call to the supplier
        self.odd = not (person or stopped or waits)  # it could never be right


class Refused(ValueError):
    def __init__(self, why: str, status: int = 400, **more: Any) -> None:
        super().__init__(why)
        self.status, self.more = status, more


class Chain:
    """Lines that each name the one before. ``ValueError`` if one was changed or taken out."""

    def __init__(self, path: Path | None, level: str = "full") -> None:
        self.level, self.mark, self.lines, self.fd = level, "", [], None  # type: ignore[var-annotated]
        self.marks: set[str] = set()
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        data = path.read_bytes()
        good = data.rfind(b"\n") + 1
        for n, line in enumerate(data[:good].splitlines(), 1):
            doc = json.loads(line)
            if doc.get("before") != self.mark:
                raise ValueError(f"{path}: line {n} does not follow the one before it")
            self._keep(doc, line)
        if good != len(data):  # cut off while being written, so nobody was told of it
            os.ftruncate(self.fd, good)
            flush_fd(self.fd, level)

    def _keep(self, doc: dict[str, Any], line: bytes) -> None:
        self.mark = hashlib.sha256(line).hexdigest()
        self.marks.add(self.mark)
        self.lines.append(doc)

    def write(self, kind: str, **what: Any) -> dict[str, Any]:
        return self.write_all([(kind, what)])[0]

    def write_all(self, entries: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
        """All of them, and one wait for the disk."""
        docs, data, before = [], [], self.mark
        for kind, what in entries:
            docs.append({"kind": kind, "at_us": now_us(), **what, "before": before})
            data.append(json.dumps(docs[-1], sort_keys=True, separators=(",", ":")).encode())
            before = hashlib.sha256(data[-1]).hexdigest()
        out = b"".join(line + b"\n" for line in data)
        if self.fd is not None and out:
            if os.write(self.fd, out) != len(out):
                os._exit(70)  # the file's end is unknown: start again and read it
            flush_fd(self.fd, self.level)
        for doc, line in zip(docs, data, strict=True):
            self._keep(doc, line)
        return docs


def scope_of(doc: Any) -> dict[str, Any]:
    from anumati.bills import same_number
    ok = isinstance(doc, dict) and (
        set(doc) == {"bill"} and isinstance(doc["bill"], dict) and set(doc["bill"]) == {"payee", "number"} and all(isinstance(x, str) and x for x in doc["bill"].values())
        or set(doc) == {"payee"} and isinstance(doc["payee"], str) and doc["payee"]
        or set(doc) in ({"entered_by"}, {"entered_by", "since_us"}) and isinstance(doc["entered_by"], str) and doc["entered_by"] and type(doc.get("since_us", 0)) is int
        or doc == {"all": True} and doc["all"] is True)
    if not ok:
        raise Refused("a scope is one bill, one payee, one login, or all")
    if "bill" in doc:
        return {"bill": {"payee": doc["bill"]["payee"], "number": same_number(doc["bill"]["number"])}}
    return dict(doc)


def covers(scope: Mapping[str, Any], payee: str, number: str, by: str, entered_us: int | None = None) -> bool:
    """``number`` as :func:`anumati.bills.same_number` reads it. A new bill has no ``entered_us``."""
    if "bill" in scope:
        return bool(scope["bill"] == {"payee": payee, "number": number})
    if "payee" in scope:
        return bool(scope["payee"] == payee)
    if "entered_by" in scope:
        return bool(scope["entered_by"] == by and (entered_us is None or entered_us >= scope.get("since_us", 0)))
    return True


class Stops:
    """The blocks that stand, as the file tells it. The desk asks :meth:`on` before it signs."""

    def __init__(self, path: Path | None, level: str = "full") -> None:
        self.log = Chain(path, level)
        self.blocks: dict[str, dict[str, Any]] = {}
        self.stopped: dict[tuple[str, str], str] = {}  # bill -> the block that withdrew its permission
        for doc in self.log.lines:
            self._keep(doc)

    def write(self, kind: str, **what: Any) -> None:
        self._keep(self.log.write(kind, **what))

    def _keep(self, d: Mapping[str, Any]) -> None:
        kind, b = d["kind"], self.blocks.get(d.get("block", ""))
        if kind == "asked":
            self.blocks[d["block"]] = {"id": d["block"], "scope": d["scope"], "why": d["why"], "alarm": d["alarm"], "state": "waits for a second person",
                                       "asked_us": d["at_us"], "confirmed": [], "sum_minor": 0}
        elif b is None:
            return
        elif kind == "confirmed":
            b["confirmed"].append({"by": d["by"], "at_us": d["at_us"]})
        elif kind == "began":
            b.update(state="stands", began_us=d["at_us"], sum_minor=d["sum_minor"])
        elif kind == "lift_asked":
            b.update(lift={"why": d["why"], "asked_us": d["at_us"], "confirmed": []})
        elif kind == "lift_confirmed":
            b["lift"]["confirmed"].append({"by": d["by"], "at_us": d["at_us"]})
        elif kind == "lifted":
            b["state"] = "lifted"
        elif kind == "bill" and d["outcome"] == "stopping":
            self.stopped[d["payee"], d["number"]] = d["block"]
        elif kind == "bill" and d["outcome"] in ("goes on", "already paid", "withdrawn by the books"):
            self.stopped.pop((d["payee"], d["number"]), None)

    def on(self, payee: str, number: str, by: str, entered_us: int | None = None) -> dict[str, Any] | None:
        return next((b for b in self.blocks.values() if b["state"] == "stands" and covers(b["scope"], payee, number, by, entered_us)), None)


class Blocker:
    def __init__(self, desk: Desk, out: Publisher, sources: Sources | None, alone_minor: int) -> None:
        self.desk, self.out, self.sources, self.alone_minor = desk, out, sources, alone_minor
        self.lock = threading.Lock()  # one step at a time; the desk's own lock is held only for its lists

    # ---- what it would do

    def _bills(self, scope: Mapping[str, Any]) -> list[dict[str, Any]]:
        now = now_us()
        with self.desk.lock:
            return [{"key": key, "entry": e} for key, e in self.desk.bills.items()
                    if not e["withdrawn"] and e["until_us"] > now and key not in self.desk.stops.stopped
                    and covers(scope, *key, e.get("entered_by", ""), e.get("clerk_us", e["grant"]["not_before_us"]))]

    def _paid(self, entry: Mapping[str, Any]) -> tuple[bool | None, bool]:
        """(was a payment allowed under its permission, is the permission over). None if the decider does not say."""
        if self.sources is None:
            return None, False
        try:
            got = self.sources.used(self.desk.grant_of(entry).grant_hash)
            return bool(got["allowed"]) if got.get("known") else False, bool(got.get("over"))
        except (OSError, ValueError, KeyError):
            return None, False

    def plan(self, scope: Mapping[str, Any]) -> dict[str, Any]:
        found = self._bills(scope)
        with ThreadPoolExecutor(8) as pool:
            for b, (paid, _) in zip(found, pool.map(lambda b: self._paid(b["entry"]), found), strict=True):
                b["paid"] = paid
        stops, left = [b for b in found if b["paid"] is not True], [b for b in found if b["paid"]]
        total = sum(b["entry"]["amount_minor"] for b in stops)
        return {"scope": dict(scope), "stops_minor": total, "stops_bills": len(stops), "suppliers": sorted({b["key"][0] for b in stops}),
                "already_allowed_minor": sum(b["entry"]["amount_minor"] for b in left), "already_allowed_bills": len(left),
                "not_known_if_paid": sum(b["paid"] is None for b in stops),
                "bills": [{"payee": b["entry"]["payee"], "number": b["entry"]["number"], "amount_minor": b["entry"]["amount_minor"], "entered_by": b["entry"].get("entered_by", "")}
                          for b in sorted(stops, key=lambda b: -b["entry"]["amount_minor"])][:200],
                "new_bills": "none in this scope will be signed while it stands", "needs_two_people": self._two(scope, total, None), "_found": {b["key"] for b in stops}, "_left": {b["key"] for b in left}}

    def _two(self, scope: Mapping[str, Any], total: int, person: str | None) -> bool:
        """Many small blocks of one person count as one large one."""
        day = now_us() - DAY_US
        had = sum(b["sum_minor"] for b in self.desk.stops.blocks.values() if b.get("began_us", 0) > day and [c["by"] for c in b["confirmed"]] == [person])
        return "all" in scope or had + total > self.alone_minor

    def for_alarm(self, alarm: Mapping[str, Any]) -> dict[str, Any]:
        """The smallest scope first. Nothing if no block here can help."""
        if alarm.get("kind") in ("not_allowed", "gone") and not alarm.get("allowed"):
            return {"helps": False, "why": OUTSIDE, "plans": []}
        scopes: list[dict[str, Any]] = []
        with self.desk.lock:
            grants = {self.desk.grant_of(e).grant_hash: e for e in self.desk.entries} if alarm.get("grant") else {}
        e = grants.get(alarm.get("grant", ""))
        if e is not None:
            scopes = [scope_of({"bill": {"payee": e["payee"], "number": e["number"]}}), {"payee": e["payee"]}]
            if e.get("entered_by"):
                scopes.append({"entered_by": e["entered_by"]})
        elif alarm.get("login"):
            scopes = [{"entered_by": alarm["login"], "since_us": alarm["since_us"]}] if type(alarm.get("since_us")) is int else []
            scopes.append({"entered_by": alarm["login"]})
        scopes.append({"all": True})
        return {"helps": True, "plans": [{k: v for k, v in self.plan(s).items() if k[0] != "_"} for s in scopes]}

    # ---- a person decides

    def do(self, what: str, doc: Mapping[str, Any], person: str) -> tuple[int, dict[str, Any]]:
        if what == "plan":
            if set(doc) == {"alarm"} and isinstance(doc["alarm"], dict):
                return 200, self.for_alarm(doc["alarm"])
            return 200, {k: v for k, v in self.plan(scope_of(doc.get("scope"))).items() if k[0] != "_"}
        why = doc.get("why")
        if what in ("", "lift") and not (isinstance(why, str) and why.strip()):
            raise Refused("say why: it is kept with the block")
        with self.lock:
            if what == "":
                return self._ask(scope_of(doc.get("scope")), str(why), doc, person)
            b = self.desk.stops.blocks.get(str(doc.get("id")))
            if b is None:
                raise Refused("no such block", 404)
            if what == "confirm":
                return self._second(b, doc, person)
            if what == "lift":
                return self._lift(b, str(why), person)
        raise Refused("not found", 404)

    def _within(self, plan: Mapping[str, Any], doc: Mapping[str, Any]) -> None:
        most = doc.get("at_most_minor")
        if type(most) is not int:
            raise Refused("at_most_minor is needed: the largest sum you agree to stop")
        if plan["stops_minor"] > most:
            raise Refused(f"it would stop {plan['stops_minor']} by now, you agreed to {most}. Nothing was stopped", 409, plan={k: v for k, v in plan.items() if k[0] != "_"})

    def _ask(self, scope: dict[str, Any], why: str, doc: Mapping[str, Any], person: str) -> tuple[int, dict[str, Any]]:
        stops = self.desk.stops
        same = next((b for b in stops.blocks.values() if b["state"] == "stands" and b["scope"] == scope), None)
        if same is not None:
            done = self._result(same)
            return 202 if done is None else 200, {"block": same["id"], "state": same["state"], "not_finished": done is None, **(done or {}), "mark": stops.log.mark}
        plan = self.plan(scope)
        self._within(plan, doc)
        bid = uuid.uuid4().hex[:12]
        stops.write("asked", block=bid, scope=scope, why=why, alarm=doc.get("alarm"), by=person, plan={k: v for k, v in plan.items() if k[0] != "_" and k != "new_bills"})
        stops.write("confirmed", block=bid, by=person, at_most_minor=doc["at_most_minor"])
        if self._two(scope, plan["stops_minor"], person):
            return 202, {"block": bid, "state": "waits for a second person", "nothing_is_stopped_yet": True, "mark": stops.log.mark}
        return self._begin(stops.blocks[bid], plan, doc["at_most_minor"])

    def _second(self, b: dict[str, Any], doc: Mapping[str, Any], person: str) -> tuple[int, dict[str, Any]]:
        stops = self.desk.stops
        lift = b.get("lift") if b["state"] == "stands" else None
        waits = lift if lift is not None else b if b["state"] == "waits for a second person" else None
        if waits is None:
            raise Refused(f"nothing waits here: the block {b['state']}", 409)
        if now_us() - waits["asked_us"] > WAITS_US:
            raise Refused("it was asked too long ago; ask again", 409)
        if person in [c["by"] for c in waits["confirmed"]]:
            raise Refused("another person has to confirm it", 403)
        if lift is not None:
            stops.write("lift_confirmed", block=b["id"], by=person)
            return self._go_on(b)
        plan = self.plan(b["scope"])
        self._within(plan, doc)
        stops.write("confirmed", block=b["id"], by=person, at_most_minor=doc["at_most_minor"])
        return self._begin(b, plan, doc["at_most_minor"])

    # ---- stop

    def _begin(self, b: dict[str, Any], plan: Mapping[str, Any], most: int) -> tuple[int, dict[str, Any]]:
        t0 = time.monotonic()
        # from this line on the desk signs nothing in the scope, so a bill entered since the plan is found now
        self.desk.stops.write("began", block=b["id"], sum_minor=plan["stops_minor"])
        since = [x for x in self._bills(b["scope"]) if x["key"] not in plan["_found"] and x["key"] not in plan["_left"]]
        now_minor = plan["stops_minor"] + sum(x["entry"]["amount_minor"] for x in since)
        if now_minor > most:
            self.desk.stops.write("lifted", block=b["id"], because="bills entered meanwhile made it more than was agreed to")
            raise Refused(f"it would stop {now_minor} by now, you agreed to {most}. Nothing was stopped", 409)
        try:
            return 201, self._stop(b, t0, plan["_left"])
        except OSError as e:  # nothing new is signed from now on, but what was signed can still be paid
            self._later(b)
            return 202, {"block": b["id"], "state": "stands", "not_finished": True, "why": f"the withdrawals could not be sent yet, trying until they are: {type(e).__name__}: {e}",
                         "mark": self.desk.stops.log.mark}

    def _stop(self, b: dict[str, Any], t0: float, left: Any = ()) -> dict[str, Any]:
        """``left``: bills whose one payment was allowed already. There is nothing to withdraw."""
        stops = self.desk.stops
        for x in self._bills(b["scope"]):
            if x["key"] in left:
                continue
            stops.write("bill", block=b["id"], payee=x["key"][0], number=x["key"][1], amount_minor=x["entry"]["amount_minor"], outcome="stopping")
        mine = [k for k, v in stops.stopped.items() if v == b["id"]]
        entries = {k: self.desk.bills[k] for k in mine}
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda k: self.out.post("/v1/revoke", {"grant": self.desk.grant_of(entries[k]).grant_hash}), mine))
        asked = round(time.monotonic() - t0, 2)
        waits, paid, end = dict(entries), {}, time.monotonic() + SEEN_WITHIN_S
        while waits:
            with ThreadPoolExecutor(8) as pool:
                for k, (was, over) in zip(list(waits), pool.map(lambda k: self._paid(entries[k]), list(waits)), strict=True):
                    if over:
                        paid[k] = bool(was)
                        del waits[k]
            if time.monotonic() > end:
                break
            if waits:
                time.sleep(0.2)
        for k, was in paid.items():
            stops.write("bill", block=b["id"], payee=k[0], number=k[1], amount_minor=entries[k]["amount_minor"], outcome="already paid" if was else "stopped")

        def total(keys: Any) -> int:
            return sum(entries[k]["amount_minor"] for k in keys)
        held, gone = [k for k, was in paid.items() if not was], [k for k, was in paid.items() if was]
        out = {"stopped_bills": len(held), "stopped_minor": total(held), "paid_before_it_stopped": len(gone), "paid_before_it_stopped_minor": total(gone),
               "not_confirmed_by_the_decider": len(waits), "withdrawn_after_s": asked, "all_seen_after_s": round(time.monotonic() - t0, 2)}
        stops.write("result", block=b["id"], **out)
        return {"block": b["id"], "state": "stands", "not_finished": False, **out, "mark": stops.log.mark}

    def resume(self) -> None:
        """After a crash: whatever a standing block still has to withdraw."""
        for b in self.desk.stops.blocks.values():
            if b["state"] == "stands" and self._result(b) is None:
                self._later(b)

    def _result(self, b: Mapping[str, Any]) -> dict[str, Any] | None:
        """What the block did. None as long as it has not finished."""
        found = [d for d in self.desk.stops.log.lines if d["kind"] == "result" and d["block"] == b["id"]]
        return {k: v for k, v in found[-1].items() if k not in ("kind", "at_us", "before", "block")} if found else None

    def _later(self, b: dict[str, Any]) -> None:
        threading.Thread(target=self._again, args=(b,), daemon=True).start()

    def _again(self, b: dict[str, Any]) -> None:
        while True:
            try:
                with self.lock:
                    if b["state"] == "stands":  # else it was lifted meanwhile
                        self._stop(b, time.monotonic())
                return
            except OSError as e:
                print(f"block {b['id']} is not finished, trying again: {e}", file=sys.stderr, flush=True)
                time.sleep(1)

    # ---- and go on

    def _lift(self, b: dict[str, Any], why: str, person: str) -> tuple[int, dict[str, Any]]:
        stops = self.desk.stops
        if b["state"] == "lifted":
            return self._go_on(b)  # asked again: whatever could not go on the first time
        if b["state"] != "stands":
            raise Refused(f"the block {b['state']}", 409)
        stops.write("lift_asked", block=b["id"], why=why, by=person)
        stops.write("lift_confirmed", block=b["id"], by=person)
        # who stopped it alone may let it go on alone; else two again
        if len(b["confirmed"]) > 1 or b["sum_minor"] > self.alone_minor:
            return 202, {"block": b["id"], "state": "waits for a second person", "still_stopped": True, "mark": stops.log.mark}
        return self._go_on(b)

    def _go_on(self, b: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from anumati.bills import same_number
        stops, desk = self.desk.stops, self.desk
        if self.sources is None:
            raise Refused("start the desk with --deciders and --bank: without them nobody knows what was paid", 409)
        if b["state"] != "lifted":
            stops.write("lifted", block=b["id"])
        on, still = [], []
        for (payee, number) in list(stops.stopped):
            e = desk.bills[payee, number]
            if stops.on(payee, number, e.get("entered_by", ""), e.get("clerk_us", e["grant"]["not_before_us"])):
                continue  # another block stands
            if e["withdrawn"]:
                stops.write("bill", block=b["id"], payee=payee, number=number, amount_minor=e["amount_minor"], outcome="withdrawn by the books")
                continue
            now = now_us()
            until = min(max(e["until_us"], now + DAY_US), desk.root.body["expires_us"])
            try:
                g = desk.again(payee, e["number"], until, now, self.sources.used, self.sources.transfers)
                self.out.grant(g)
            except (BillRefused, OSError) as x:
                if str(x) == "it is paid in full":
                    stops.write("bill", block=b["id"], payee=payee, number=number, amount_minor=e["amount_minor"], outcome="already paid")
                    continue
                still.append({"payee": payee, "number": same_number(number), "why": str(x)})
                stops.write("bill", block=b["id"], payee=payee, number=number, amount_minor=e["amount_minor"], outcome="cannot go on", because=str(x))
                continue
            on.append({"payee": payee, "number": e["number"], "grant": g.grant_hash})
            stops.write("bill", block=b["id"], payee=payee, number=number, amount_minor=e["amount_minor"], outcome="goes on", grant=g.grant_hash)
        return 200, {"block": b["id"], "state": "lifted", "go_on": len(on), "permissions": on, "cannot_go_on": still, "mark": stops.log.mark}

    def shown(self) -> dict[str, Any]:
        stops = self.desk.stops
        return {"blocks": [{**b, "holds": sum(v == b["id"] for v in stops.stopped.values())} for b in stops.blocks.values()], "mark": stops.log.mark}


def main() -> int:
    ap = argparse.ArgumentParser(description="Read a log of blocks, and check that no line was changed or taken out")
    ap.add_argument("file", type=Path)
    ap.add_argument("--mark", help="the mark of an answer that somebody kept: the file must still hold that line")
    a = ap.parse_args()
    before, marks = "", set()
    for n, line in enumerate(a.file.read_bytes().splitlines(), 1):
        doc = json.loads(line)
        if doc.pop("before") != before:
            print(f"BROKEN: line {n} does not follow the one before it")
            return 1
        before = hashlib.sha256(line).hexdigest()
        marks.add(before)
        print(time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(doc.pop("at_us") / 1e6)), doc.pop("kind"), json.dumps(doc, sort_keys=True))
    if a.mark and a.mark not in marks:
        print("BROKEN: the line with that mark is not there any more")
        return 1
    print("every line follows the one before it")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
