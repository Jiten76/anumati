"""Alarms wait here until a person has answered them (decision 0034).

Run: PYTHONPATH=src python3 -m anumati.cases --file DIR/cases.jsonl [--answer-within-s 900]
         [--tell URL] [--tell-next URL] [--drill-within-s 90000] [--watcher-within-s 60] [--port 8099]

* ``POST /v1/alarms`` (``ANUMATI_ALARM_TOKENS``): an alarm, with an ``id``, or ``{"alarms": [..]}``. The same id again is the same alarm;
* ``POST /v1/alive`` (the same tokens): a watcher says that it looked;
* ``GET /v1/open``, ``POST /v1/answer`` ``{"id", "what", "why"}`` (``ANUMATI_PERSON_TOKENS``): ``what`` is one of ``WHAT``;
* ``POST /v1/drill/begin`` ``{"run"}``, ``GET /v1/planted?run=R``, ``POST /v1/drill`` (``ANUMATI_DRILL_TOKENS``): the daily planted cases.

An alarm counts as planted only if it names a run that the drill began here in the last hour. It is kept and not told to anybody,
except one of the kind ``clock_test``, which goes the whole way to both. All others are real, whatever they say.

It opens an alarm by itself when the day's planted cases failed or did not run, and when a watcher is silent. An alarm nobody answered
in ``--answer-within-s`` is told to ``--tell-next``, and again after each such time, until somebody answers.
A message that could not be delivered is tried again. Every step is in the file, each line naming the one before
(:class:`anumati.blocks.Chain`; ``python -m anumati.blocks FILE`` reads and checks it).

It stops no payment. A person does, at the bills desk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from anumati.authority import JsonHandler, Server, caller, tokens
from anumati.blocks import Chain

WHAT = ("false alarm", "stopped", "handled outside")
_ID = re.compile(r"[\w:.-]{1,80}\Z")


def alarm_id(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:16]


class Cases:
    def __init__(self, path: Path | None, answer_within_s: float, first: Callable[[dict[str, Any]], None], after: Callable[[dict[str, Any]], None],
                 drill_within_s: float | None = None, watcher_within_s: float | None = None, now: Callable[[], float] = time.time, level: str = "full") -> None:
        self.log, self.lock, self.now = Chain(path, level), threading.Lock(), now
        self.within, self.first, self.after = answer_within_s, first, after
        self.drill_within_s, self.watcher_within_s = drill_within_s, watcher_within_s
        self.cases: dict[str, dict[str, Any]] = {}
        self.began = now()
        self.alive: dict[str, float] = {}
        self.runs: dict[str, float] = {}
        self.judged: dict[str, tuple[float, int]] = {}
        if not self.log.lines:
            self.log.write("opened", t=self.began)
        self.drilled = self.log.lines[0]["t"]  # not from this start: a service started every day would never miss its test
        for d in self.log.lines:
            self._keep(d)

    def _write(self, kind: str, **what: Any) -> None:
        self._write_all([(kind, {"t": self.now(), **what})])

    def _write_all(self, entries: list[tuple[str, dict[str, Any]]]) -> None:
        for d in self.log.write_all(entries):
            self._keep(d)

    def _keep(self, d: Mapping[str, Any]) -> None:
        kind, c = d["kind"], self.cases.get(d.get("id", ""))
        if kind == "alarm":
            self.cases[d["id"]] = {"id": d["id"], "alarm": d["alarm"], "opened": d["t"], "told": 0, "due": d["t"], "answer": None, "planted": d.get("planted", "")}
        elif kind == "told" and c:
            c.update(told=c["told"] + 1, due=d["t"] + self.within)
        elif kind == "answered" and c:
            c["answer"] = {k: d[k] for k in ("by", "what", "why", "after_s", "t")}
        elif kind == "drill_began":
            self.runs[d["run"]] = d["t"]
        elif kind == "drill":
            self.drilled = max(self.drilled, d["t"])
        elif kind == "watching":
            self.alive.setdefault(d["who"], d["t"])

    def alarm(self, *alarms: Mapping[str, Any]) -> int:
        """How many of them are new."""
        with self.lock:
            new = {i: dict(a) for a in reversed(alarms) if (i := self._name(a)) not in self.cases}
            now, runs = self.now(), {str(a.get("planted", "")) for a in new.values()}
            open_runs = {r for r in runs if now - self.runs.get(r, float("-inf")) < 3600}
            self._write_all([("alarm", {"t": now, "id": i, "alarm": a, "planted": p if (p := str(a.get("planted", ""))) in open_runs else ""}) for i, a in reversed(new.items())])
            return len(new)

    def _name(self, a: Mapping[str, Any]) -> str:
        """An alarm's id can be worked out. Under one that another service has used, it is still an alarm of its own:
        else whoever holds one service's credential could speak first and swallow what another has to say."""
        had = self.cases.get(a["id"])
        return str(a["id"]) if had is None or had["alarm"].get("from") == a.get("from") else f"{a['id']}-{a.get('from')}"

    def begin(self, run: str) -> None:
        with self.lock:
            self._write("drill_began", run=run)

    def lives(self, who: str, judged: int | None = None) -> None:
        with self.lock:
            if who not in self.alive:
                self._write("watching", who=who)  # from now on its silence is an alarm, also after a restart
            self.alive[who] = self.now()
            if judged is not None:  # only a watcher says how many payments it judged
                self.judged[who] = (self.now(), judged)

    def answer(self, cid: str, by: str, what: str, why: str) -> dict[str, Any] | None:
        with self.lock:
            c = self.cases.get(cid)
            if c is not None and c["answer"] is None:
                self._write("answered", id=cid, by=by, what=what, why=why, after_s=round(self.now() - c["opened"], 1))
            return c

    def drill(self, by: str, results: Mapping[str, str], run: str) -> None:
        """``results``: rule -> "" if its planted case was found and its honest twin was not, else what went wrong."""
        wrong = {k: v for k, v in results.items() if v}
        with self.lock:
            self._write("drill", by=by, run=run, rules=len(results), wrong=wrong)
        if wrong:
            self.alarm({"id": alarm_id("rule_silent", run), "kind": "rule_silent", "rules": wrong, "why": "a planted case was not found, or an honest one was refused"})

    def tick(self) -> None:
        now = self.now()
        if self.drill_within_s is not None and now - self.drilled > self.drill_within_s:
            self.alarm({"id": alarm_id("no_drill", self.drilled), "kind": "no_drill", "why": f"the planted cases last ran {(now - self.drilled) / 3600:.1f} hours ago"})
        for who, at in list(self.alive.items()) if self.watcher_within_s is not None else ():
            if now - max(at, self.began) > (self.watcher_within_s or 0):
                self.alarm({"id": alarm_id("watcher_silent", who, max(at, self.began)), "kind": "watcher_silent", "who": who, "why": "it has not said that it looked"})
        with self.lock:
            due = [c for c in self.cases.values() if c["answer"] is None and c["due"] <= now
                   and (not c["planted"] or c["alarm"]["kind"] == "clock_test" and c["told"] < 2)]
        told = []
        for c in due:
            where = self.first if not c["told"] else self.after
            try:
                where({"id": c["id"], "unanswered_s": round(now - c["opened"], 1), "times_told": c["told"], **c["alarm"]})
            except OSError as e:  # still due, so the next tick tries again
                print(f"alarm {c['id']} could not be told: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                break  # nor will the others go there now
            told.append(("told", {"t": self.now(), "id": c["id"], "to": "the first" if not c["told"] else "the next"}))
        with self.lock:
            self._write_all(told)

    def open(self) -> list[dict[str, Any]]:
        with self.lock:
            return [{**c, "open_s": round(self.now() - c["opened"], 1)} for c in self.cases.values() if c["answer"] is None and not c["planted"]]


def serve(cases: Cases, senders: Mapping[str, str], people: Mapping[str, str], drills: Mapping[str, str], host: str, port: int) -> Server:
    class Handler(JsonHandler):
        def do_GET(self) -> None:
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/healthz":
                return self.answer(200, {"ok": True, "open": len(cases.open()), "mark": cases.log.mark})
            if url.path == "/v1/open" and caller(self.headers, people):
                return self.answer(200, {"open": cases.open(), "mark": cases.log.mark})
            if url.path == "/v1/planted" and caller(self.headers, drills):
                run = urllib.parse.parse_qs(url.query).get("run", [""])[0]
                return self.answer(200, {"planted": [c for c in list(cases.cases.values()) if run and c["planted"] == run],
                                         "looked": {w: {"at": t, "judged": n} for w, (t, n) in list(cases.judged.items())}})
            self.answer(401 if url.path in ("/v1/open", "/v1/planted") else 404, {"error": "a credential is needed, or there is no such page"})

        def do_POST(self) -> None:
            try:
                doc = self.body()
            except ValueError:
                self.close_connection = True
                return self.answer(400, {"error": "invalid JSON body"})
            known = {"/v1/alarms": {**senders, **drills}, "/v1/alive": senders, "/v1/answer": people, "/v1/drill": drills, "/v1/drill/begin": drills}.get(self.path)
            if known is None:
                return self.answer(404, {"error": "not found"})
            who = caller(self.headers, known)
            if who is None:
                return self.answer(401, {"error": "a credential is needed"})
            if not isinstance(doc, dict):
                return self.answer(400, {"error": "an object is needed"})
            if self.path == "/v1/alive":
                cases.lives(who, doc["judged"] if type(doc.get("judged")) is int else None)
                return self.answer(200, {"ok": True})
            if self.path == "/v1/alarms":
                some = doc["alarms"] if set(doc) == {"alarms"} else [doc]
                if not isinstance(some, list) or not all(isinstance(a, dict) and isinstance(a.get("id"), str) and _ID.match(a["id"]) and isinstance(a.get("kind"), str) for a in some):
                    return self.answer(400, {"error": "an alarm has an id and a kind"})
                # the daily test's login lies in a service that always runs: it can test the clock, in a run it began, and no more
                if caller(self.headers, senders) is None and not all(a["kind"] == "clock_test" and a["id"] == f"clock-{a.get('planted')}" and cases.runs.get(str(a["planted"]), 0) > cases.now() - 3600 for a in some):
                    return self.answer(403, {"error": "this login is for the daily test"})
                new = cases.alarm(*({**a, "from": who} for a in some))
                return self.answer(201 if new else 200, {"new": new})
            if self.path == "/v1/drill/begin":
                if not isinstance(doc.get("run"), str) or not _ID.match(doc["run"]):
                    return self.answer(400, {"error": "run is needed"})
                cases.begin(doc["run"])
                return self.answer(201, {"ok": True})
            if self.path == "/v1/drill":
                got = doc.get("results")
                if not isinstance(got, dict) or not got or not all(isinstance(v, str) for v in got.values()) or not isinstance(doc.get("run"), str):
                    return self.answer(400, {"error": "run and results are needed: rule -> empty, or what went wrong"})
                cases.drill(who, got, doc["run"])
                return self.answer(201, {"ok": True})
            if doc.get("what") not in WHAT or not isinstance(doc.get("why"), str) or not doc["why"].strip():
                return self.answer(400, {"error": f"what is one of {', '.join(WHAT)}, and why says what you found"})
            c = cases.answer(str(doc.get("id")), who, doc["what"], doc["why"])
            self.answer(404 if c is None else 200, {"error": "no such alarm"} if c is None else {"answer": c["answer"], "mark": cases.log.mark})

    return Server((host, port), Handler)


def teller(url: str) -> Callable[[dict[str, Any]], None]:
    def tell(doc: dict[str, Any]) -> None:
        print(json.dumps(doc, sort_keys=True), flush=True)
        if url:
            with urllib.request.urlopen(urllib.request.Request(url, json.dumps(doc).encode(), {"Content-Type": "application/json"}), timeout=5) as r:
                r.read()
    return tell


def main() -> None:
    ap = argparse.ArgumentParser(description="Alarms, until a person has answered them")
    ap.add_argument("--file", type=Path, required=True)
    ap.add_argument("--answer-within-s", type=float, default=900)
    ap.add_argument("--tell", default="", help="a new alarm is posted here")
    ap.add_argument("--tell-next", default="", help="one that nobody answered in time is posted here: somebody else")
    ap.add_argument("--drill-within-s", type=float, default=90_000, help="the planted cases have to come at least this often; 25 hours")
    ap.add_argument("--watcher-within-s", type=float, default=60)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8099)
    a = ap.parse_args()
    if not a.tell_next:
        print("an alarm that nobody answers is told to nobody else; use --tell-next", file=sys.stderr, flush=True)
    cases = Cases(a.file, a.answer_within_s, teller(a.tell), teller(a.tell_next), a.drill_within_s, a.watcher_within_s)

    def clock() -> None:
        while True:
            try:
                cases.tick()
            except Exception as e:  # the clock must not stop: say it, and go on
                print(f"clock: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            time.sleep(1)
    threading.Thread(target=clock, daemon=True).start()
    env = os.environ.get
    serve(cases, tokens(env("ANUMATI_ALARM_TOKENS", "")), tokens(env("ANUMATI_PERSON_TOKENS", "")), tokens(env("ANUMATI_DRILL_TOKENS", "")), a.host, a.port).serve_forever()


if __name__ == "__main__":
    main()
