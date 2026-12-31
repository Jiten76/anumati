"""Somebody calls back before a new account is paid (decision 0036). Part of the bills desk, switched on with ``--payees FILE``.

The file is a log in which each line names the one before (:class:`anumati.blocks.Chain`). It starts from ``--known``, the suppliers
with their numbers and accounts as they are today, which is read only while the log is empty.

* ``POST /v1/payees/ask``: ``supplier``, ``why`` and either ``account`` (perhaps with ``replaces``, the old one, and ``number_lost``) or ``number``, a new
  telephone number. A bookkeeper or a person. ``said_number`` is a number that came with the request: it is kept, and never used.
* ``POST /v1/payees/called``: ``id``, ``said`` ("yes" or "no") and, for a yes, ``heard``: what the supplier read out. A person who did not ask.
  Where no number was on record, or it is said to be lost, also ``number`` and ``source``: which one was called, and where it was found.
  The number that came with the request is refused.
* ``POST /v1/payees/close``: ``account``, ``why``. A person. No bill is signed for it any more. What was signed is stopped with a block.
* ``GET /v1/payees``: a person. What is asked is not shown there, or the caller could read it to the supplier instead of listening.
"""

from __future__ import annotations

import json
import threading
import unicodedata
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from anumati.authority import now_us
from anumati.blocks import Chain, Refused

DAY_US = 86_400_000_000
YOUNG_US = 30 * DAY_US  # a number changed later than this needs two callers for an account
OPEN_US = 14 * DAY_US  # a request nobody called about
WRONG = 3
MOST_OPEN = 20  # requests of one login


def plain(text: str) -> str:
    """An account or a number as it is read out: without spaces, marks and case."""
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())


def _text(doc: Mapping[str, Any], *names: str) -> list[str]:
    got = [doc.get(n) for n in names]
    if not all(isinstance(x, str) and plain(x) and len(x) <= 200 for x in got):
        raise Refused(f"{', '.join(names)} must be text")
    return [str(x).strip() for x in got]


class Payees:
    def __init__(self, path: Path | None, known: Any = (), tell: Callable[[dict[str, Any]], None] = lambda a: None, level: str = "full", now: Callable[[], int] = now_us) -> None:
        self.log, self.tell, self.now, self.lock = Chain(path, level), tell, now, threading.Lock()
        self.suppliers: dict[str, dict[str, Any]] = {}  # name without marks -> name, number, since when
        self.accounts: dict[str, dict[str, Any]] = {}  # the account exactly as it is paid -> supplier, open or closed
        self.asked: dict[str, dict[str, Any]] = {}
        for d in self.log.lines:
            self._keep(d)
        if not self.log.lines:
            self.log.write_all([("opened", {})])
            for s in known:
                name, number = _text(s, "supplier", "number")
                accounts = s.get("accounts")
                if not isinstance(accounts, list) or not all(isinstance(a, str) and plain(a) for a in accounts) or plain(name) in self.suppliers or any(self._owner(a) for a in accounts):
                    raise ValueError(f"--known: {name} is there twice, or has no list of accounts, or shares one")
                self._write("known", supplier=name, number=number, accounts=accounts)

    # ---- what the log says

    def _write(self, kind: str, **what: Any) -> None:
        self._keep(self.log.write(kind, t=self.now(), **what))

    def _keep(self, d: Mapping[str, Any]) -> None:
        kind = d["kind"]
        if kind == "known":
            self.suppliers[plain(d["supplier"])] = {"supplier": d["supplier"], "number": d["number"], "since_us": 0}
            for a in d["accounts"]:
                self.accounts[a] = {"supplier": d["supplier"], "state": "open"}
        elif kind == "asked":
            self.asked[d["id"]] = {**{k: d[k] for k in ("id", "supplier", "what", "value", "replaces", "call", "needs", "by", "why", "said_number")}, "at_us": d["t"], "state": "open", "calls": [], "wrong": 0, "lost": d.get("lost", "")}
        elif kind == "called":
            r = self.asked[d["id"]]
            r["calls"].append({k: d[k] for k in ("by", "number", "source")})
            if len(r["calls"]) >= r["needs"]:
                r["state"] = "confirmed"
                self._confirmed(r, d["t"])
        elif kind == "wrong":
            r = self.asked[d["id"]]
            r["wrong"] += 1
            if r["wrong"] >= WRONG:  # this line ends it, so that a crash right after it gives no further try
                r["state"] = "what the supplier read out was not what was asked for"
        elif kind == "over":
            self.asked[d["id"]]["state"] = d["because"]
        elif kind == "closed":
            self.accounts[d["account"]]["state"] = "closed"

    def _confirmed(self, r: Mapping[str, Any], at: int) -> None:
        s = self.suppliers.setdefault(plain(r["supplier"]), {"supplier": r["supplier"], "number": "", "since_us": at})
        if r["what"] == "number":
            s.update(number=r["value"], since_us=at)
            return
        if not r["call"]:
            s.update(number=r["calls"][0]["number"], since_us=at)
        self.accounts[r["value"]] = {"supplier": s["supplier"], "state": "open"}
        if r["replaces"]:
            self.accounts[r["replaces"]]["state"] = "closed"

    def _owner(self, account: str) -> str:
        """Whose it is. Two spellings of one account are one."""
        return next((x["supplier"] for a, x in self.accounts.items() if plain(a) == plain(account)), "")

    def why_not(self, account: str) -> str:
        """Asked before a bill is signed. Empty if the account may be paid."""
        x = self.accounts.get(account)
        if x is None:
            return "nobody has called back about this account"
        return "" if x["state"] == "open" else "this account was closed"

    # ---- somebody asks

    def ask(self, doc: Mapping[str, Any], by: str) -> dict[str, Any]:
        name, why = _text(doc, "supplier", "why")
        what = "number" if "number" in doc else "account"
        (value,) = _text(doc, what)
        lost, replaces, said = doc.get("number_lost", False), doc.get("replaces", ""), doc.get("said_number", "")
        if set(doc) - {"supplier", "why", what, "number_lost", "replaces", "said_number"} or type(lost) is not bool or not isinstance(replaces, str) or not isinstance(said, str) or len(said) > 200:
            raise Refused("a request has supplier, why and account or number, and perhaps number_lost, replaces, said_number")
        with self.lock:
            s, now = self.suppliers.get(plain(name)), self.now()
            if what == "number" and (s is None or lost or replaces):
                raise Refused("a new number is confirmed at the old one. Without the old one, ask for the account with number_lost", 409)
            if s is not None and s["supplier"] != name:
                raise Refused(f"there is a supplier {s['supplier']}. If it is the same, write it the same", 409)
            if what == "account" and (owner := self._owner(value)):
                x = self.accounts.get(value)
                if x is None or x["state"] == "open" or owner != name:
                    raise Refused(f"this account is on record already, of {owner}", 409)
            if replaces and self.accounts.get(replaces, {}).get("supplier") != name:
                raise Refused("the account to replace is not one of this supplier", 409)
            still = [r for r in self.asked.values() if self._state(r) == "open"]
            if any(plain(r["value"]) == plain(value) or what == r["what"] == "number" and plain(r["supplier"]) == plain(name) for r in still):
                raise Refused("this is asked already", 409)
            if sum(r["by"] == by for r in still) >= MOST_OPEN:
                raise Refused("too many requests of this login are open", 409)
            call = "" if s is None or lost else s["number"]
            needs = 1 if s is not None and call and now - s["since_us"] >= YOUNG_US else 2
            rid = uuid.uuid4().hex[:12]
            self._write("asked", id=rid, supplier=name, what=what, value=value, replaces=replaces, call=call, needs=needs, by=by, why=why, said_number=said, lost=s["number"] if s is not None and lost else "")
        self._tell(self.asked[rid])
        return {"id": rid, "state": "open", "callers_needed": needs, "mark": self.log.mark}

    def _tell(self, r: Mapping[str, Any]) -> None:
        """The id is the same each time, so whoever keeps the alarms opens one case."""
        about = {"at": r["at_us"] / 1e6, "request": r["id"], "supplier": r["supplier"]}
        if r["state"] == "open":
            self.tell({"id": f"callback:{r['id']}", "kind": "call_back_due", **about, "callers_needed": r["needs"], **({"said_to_be_lost": r["lost"]} if r["lost"] else {}),
                       "why": "somebody has to call this supplier back"})
        elif r["state"] != "confirmed":
            self.tell({"id": f"callback-over:{r['id']}", "kind": "call_back_failed", **about, "login": r["by"], "since_us": r["at_us"], "said_number": r["said_number"], "why": r["state"]})

    def tell_again(self) -> None:
        """After a start: what a crash may have kept from being told."""
        for r in self.asked.values():
            self._tell(r)

    def _state(self, r: Mapping[str, Any]) -> str:
        return "too old" if r["state"] == "open" and self.now() - r["at_us"] > OPEN_US else str(r["state"])

    # ---- somebody called

    def called(self, doc: Mapping[str, Any], by: str) -> dict[str, Any]:
        if set(doc) - {"id", "said", "heard", "number", "source"} or doc.get("said") not in ("yes", "no"):
            raise Refused("a call has id, said (yes or no) and, for a yes, heard: what the supplier read out")
        with self.lock:
            r = self.asked.get(str(doc.get("id")))
            if r is None:
                raise Refused("no such request", 404)
            if self._state(r) != "open":
                raise Refused(f"this request is over: {self._state(r)}", 409)
            if r["by"] == by:
                raise Refused("whoever asked cannot make the call", 403)
            if any(c["by"] == by for c in r["calls"]):
                raise Refused("another person has to make the second call", 403)
            if doc["said"] == "no":
                return self._over(r, "the supplier knows nothing of it", by)
            number = source = ""
            if r["call"]:
                if "number" in doc or "source" in doc:
                    raise Refused("call the number on record, not another one. If it does not work any more, ask again with number_lost", 409)
            else:
                number, source = _text(doc, "number", "source")
                if r["said_number"] and plain(number) == plain(r["said_number"]):
                    raise Refused("that is the number that came with the request. Call another one of theirs, found somewhere else", 409)
                if r["calls"] and plain(r["calls"][0]["number"]) != plain(number):
                    return self._over(r, "two people found different numbers", by)
            (heard,) = _text(doc, "heard")
            if plain(heard) != plain(r["value"]):
                self._write("wrong", id=r["id"], by=by)
                if r["state"] != "open":
                    self._tell(r)
                    return {"id": r["id"], "state": r["state"], "callers_needed": 0, "mark": self.log.mark}
                raise Refused("that is not what was asked for. Have the supplier read it out again. Do not read it to them", 409)
            self._write("called", id=r["id"], by=by, number=number, source=source)
            return {"id": r["id"], "state": r["state"], "callers_needed": r["needs"] - len(r["calls"]), "mark": self.log.mark}

    def _over(self, r: Mapping[str, Any], because: str, by: str) -> dict[str, Any]:
        self._write("over", id=r["id"], because=because, by=by)
        self._tell(r)
        return {"id": r["id"], "state": because, "callers_needed": 0, "mark": self.log.mark}

    def close(self, doc: Mapping[str, Any], by: str) -> dict[str, Any]:
        account, why = _text(doc, "account", "why")
        with self.lock:
            if self.accounts.get(account, {}).get("state") != "open":
                raise Refused("no such account is open", 404)
            self._write("closed", account=account, why=why, by=by)
            return {"closed": account, "still_signed": "bills that were signed before are stopped with a block on this payee", "mark": self.log.mark}

    def shown(self) -> dict[str, Any]:
        with self.lock:
            return {"suppliers": [{**s, "accounts": [a for a, x in self.accounts.items() if x["supplier"] == s["supplier"] and x["state"] == "open"]} for s in self.suppliers.values()],
                    "asked": [{"id": r["id"], "supplier": r["supplier"], "what": r["what"], "asked_by": r["by"], "why": r["why"], "state": self._state(r), "called_by": [c["by"] for c in r["calls"]],
                               "callers_needed": max(0, r["needs"] - len(r["calls"])), "call": self._whom(r),
                               "closes": r["replaces"], "number_in_the_request_not_to_be_called": r["said_number"],
                               "have_them_read_out": f"the {r['what']}"} for r in self.asked.values()], "mark": self.log.mark}

    @staticmethod
    def _whom(r: Mapping[str, Any]) -> str:
        if r["lost"]:
            return f"{r['by']} says that the number on record, {r['lost']}, is lost. Try it first. Else look one up yourself, not in the request, and say where"
        return str(r["call"]) or "no number on record: look it up yourself, not in the request, and say where"

    def do(self, what: str, doc: Mapping[str, Any], by: str, person: bool) -> tuple[int, dict[str, Any]]:
        if what == "ask":
            return 201, self.ask(doc, by)
        if not person:
            raise Refused("only a person can record a call or close an account", 403)
        if what == "called":
            return 200, self.called(doc, by)
        if what == "close":
            return 200, self.close(doc, by)
        raise Refused("not found", 404)


def known_from(path: Path | None) -> Any:
    doc = [] if path is None else json.loads(path.read_text())
    if not isinstance(doc, list) or not all(isinstance(x, dict) for x in doc):
        raise ValueError(f"{path} must be a list of suppliers with supplier, number and accounts")
    return doc
