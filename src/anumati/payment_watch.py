"""Name a payment that nobody allowed while there is still time to act (decision 0033).

Run: PYTHONPATH=src python3 -m anumati.payment_watch --log r01.log [--log ...] --bank http://bank --alarms FILE
         [--cases http://cases:8099] [--planted FILE] [--every-s 2] [--blind-after-s 30]

``payment_audit`` and ``life`` find such a payment when somebody runs them. This one runs all the time.
It reads the bank's own list, then the decisions. A payment is decided and written down before it
leaves, so one that the bank lists and the decisions do not hold was made without asking: with the
bank's key, or by a gateway whose protection was switched off. There is nothing to wait for.

An alarm is a line in ``--alarms`` and on standard output, once for each transfer and each thing that is wrong with it:

* ``not_allowed``  no decision allows it, or it differs from what was allowed;
* ``gone``         the bank had listed it and does not any more;
* ``blind``        the bank or the decisions could not be read for ``--blind-after-s``. ``sees_again`` ends it.

It stops nothing (decision 0034). ``--cases`` sends each alarm to :mod:`anumati.cases`, where it waits for a person, and
says after every look that it looked. ``ALARMS.seen`` holds what the bank has listed, so that a transfer that
vanishes while the watcher is down is still missed.

``--planted FILE`` is a list of transfers that the daily test (:mod:`anumati.drill`) wants to see judged like the bank's. They
are judged by the same code and their alarms say ``planted``. What the bank lists is never taken for planted.

It takes the decision log at its word. Whether that was changed is for the notaries and ``outside_audit``.
The tokens are ``ANUMATI_BANK_TOKEN`` and, for ``--cases``, ``ANUMATI_ALARM_TOKEN``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from anumati.cases import alarm_id
from anumati.decisionlog import read_frames
from anumati.life import life_of


class Decisions:
    """What the logs allow, read on from where the last look ended."""

    def __init__(self, paths: list[Path]) -> None:
        self.at = {p: (0, 0) for p in paths}  # path -> (which file, how far)
        self.allowed: dict[str, Mapping[str, Any]] = {}
        self.grant: dict[str, str] = {}

    def read(self) -> None:
        read = 0
        errors = []
        for path, (inode, off) in self.at.items():
            try:
                with open(path, "rb") as f:
                    st = os.fstat(f.fileno())
                    if st.st_ino != inode or st.st_size < off:  # another file stands there, or it was cut
                        off = 0
                    f.seek(off)
                    docs, good, _ = read_frames(f.read())
            except (OSError, ValueError) as e:
                errors.append(f"{path}: {e}")
                continue
            for d in docs:
                r = d["receipt"]
                if r["decision"] == "allow":
                    self.allowed.setdefault(r["action"]["action_id"], r["action"])
                    self.grant.setdefault(r["action"]["action_id"], (r.get("delegation_chain") or [""])[-1])
            self.at[path] = (st.st_ino, off + good)
            read += 1
        if not read:
            raise OSError("; ".join(errors))


PLANTED = "planted:"


class Watch:
    def __init__(self, decisions: Decisions, bank: Callable[[], list[Mapping[str, Any]]], tell: Callable[[dict[str, Any]], None],
                 blind_after_s: float = 30, now: Callable[[], float] = time.time, planted: Callable[[], tuple[str, list[Mapping[str, Any]]]] | None = None,
                 seen: Path | None = None, told: Iterable[Mapping[str, Any]] = ()) -> None:
        self.decisions, self.bank, self.tell, self.planted, self.seen = decisions, bank, tell, planted, seen
        self.blind_after_s, self.now = blind_after_s, now
        self.saw, self.blind, self.judged = now(), False, 0
        self.told: set[tuple[str, str]] = {(a["transfer"], a["why"]) for a in told if a.get("transfer")}
        self.listed: dict[str, Mapping[str, Any]] = {}
        self.run = ""
        if seen is not None and seen.exists():
            for line in seen.read_bytes().split(b"\n")[:-1]:  # a line cut off is one the bank still lists
                t = json.loads(line)
                self.listed[str(t["transfer_id"])] = t

    def look(self) -> bool:
        """True if both lists were read."""
        try:
            transfers = self.bank()  # first: whatever it lists was decided before the decisions are read
            if any(str(t.get("transfer_id")).startswith(PLANTED) for t in transfers):
                raise ValueError("the bank lists a transfer under a name that is kept for planted ones")
            self.decisions.read()
        except (OSError, ValueError, KeyError, TypeError) as e:
            if not self.blind and self.now() - self.saw >= self.blind_after_s:
                self.blind = True
                self.tell({"id": alarm_id("blind", self.saw), "kind": "blind", "why": f"{type(e).__name__}: {e}", "since": self.saw, "at": self.now()})
            return False
        self.saw = self.now()
        if self.blind:
            self.blind = False
            self.tell({"id": alarm_id("sees_again", self.saw), "kind": "sees_again", "at": self.now()})
        rows = self._planted()
        self._judge([*transfers, *rows])
        self.judged = len(transfers)
        return True

    def _planted(self) -> list[Mapping[str, Any]]:
        """Never in the way of the real ones: a list that cannot be read is no list."""
        if self.planted is None:
            return []
        try:
            run, rows = self.planted()
            rows = [{**t, "transfer_id": f"{PLANTED}{run}:{t['transfer_id']}"} for t in rows]
        except (OSError, ValueError, KeyError, TypeError):
            return [t for k, t in self.listed.items() if k.startswith(PLANTED)]
        if run != self.run:  # yesterday's are over: nothing of theirs is missed
            self.run, self.listed = run, {k: t for k, t in self.listed.items() if not k.startswith(PLANTED)}
        return rows

    def _judge(self, transfers: list[Mapping[str, Any]]) -> None:
        under: dict[str, list[Mapping[str, Any]]] = {}
        seen = {}
        for t in transfers:
            seen[str(t.get("transfer_id"))] = t
            under.setdefault(str(t.get("client_order_id")), []).append(t)
        for aid, found in under.items():
            action = self.decisions.allowed.get(aid)
            why = ("no payment was allowed under its id",) if action is None else life_of(action, found).problems
            for t in found if why else ():
                self._alarm("not_allowed", t, "; ".join(why))
        for tid in self.listed.keys() - seen.keys():
            self._alarm("gone", self.listed[tid], "the bank does not list it any more")
        new = [t for k, t in seen.items() if k not in self.listed]
        self.listed |= seen
        real = b"".join(json.dumps(t).encode() + b"\n" for t in new if not str(t.get("transfer_id")).startswith(PLANTED))
        if self.seen is not None and real:
            with open(self.seen, "ab") as f:
                f.write(real)

    def _alarm(self, kind: str, t: Mapping[str, Any], why: str) -> None:
        tid, aid = str(t.get("transfer_id")), str(t.get("client_order_id"))
        if (tid, why) not in self.told:
            planted = {"planted": tid[len(PLANTED):].partition(":")[0]} if tid.startswith(PLANTED) else {}
            self.tell({"id": alarm_id(kind, tid, why), "kind": kind, "transfer": tid, "payee": t.get("payee"), "paid_minor": t.get("paid_minor"), "why": why, "at": self.now(),
                       "action_id": aid, "allowed": aid in self.decisions.allowed, "grant": self.decisions.grant.get(aid, ""), **planted})
            self.told.add((tid, why))  # after it was told: one that could not be written is told again


def bank_list(url: str, token: str) -> list[Mapping[str, Any]]:
    req = urllib.request.Request(url.rstrip("/") + "/transfers", headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        got = json.load(r)["transfers"]
    if not isinstance(got, list) or not all(isinstance(t, dict) and t.get("transfer_id") for t in got):
        raise ValueError("the bank's list cannot be read")
    return got


class Sender:
    """Alarms on their way to the people. The file holds each before it is sent, and one not taken is sent again."""

    def __init__(self, url: str, token: str, earlier: Iterable[dict[str, Any]] = ()) -> None:
        self.url, self.token = url.rstrip("/"), token
        self.waits = [a for a in earlier if a.get("id")]  # the other side knows which of them it has

    def _post(self, path: str, doc: Any) -> None:
        req = urllib.request.Request(self.url + path, json.dumps(doc).encode(), {"Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=5) as r:
            r.read()

    def send(self, looked: bool, judged: int | None = None) -> None:
        try:
            while self.waits:
                some = self.waits[:200]
                self._post("/v1/alarms", {"alarms": some})
                del self.waits[:len(some)]
            if looked:  # when it cannot see, its silence is noticed as well
                self._post("/v1/alive", {} if judged is None else {"judged": judged})
        except OSError as e:
            print(f"{len(self.waits)} alarms wait, the people's service does not take them: {e}", file=sys.stderr, flush=True)


def lines_of(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_bytes().split(b"\n")[:-1]] if path.exists() else []


def main() -> None:
    ap = argparse.ArgumentParser(description="Name payments that nobody allowed, as they appear at the bank")
    ap.add_argument("--log", type=Path, action="append", required=True, help="a decider's log; give every decider's, one of them must be readable")
    ap.add_argument("--bank", required=True)
    ap.add_argument("--alarms", type=Path, required=True)
    ap.add_argument("--every-s", type=float, default=2)
    ap.add_argument("--blind-after-s", type=float, default=30)
    ap.add_argument("--cases", default="", help="where alarms wait for a person")
    ap.add_argument("--planted", type=Path, help="the daily test's own transfers")
    a = ap.parse_args()
    token = os.environ["ANUMATI_BANK_TOKEN"]
    a.alarms.parent.mkdir(parents=True, exist_ok=True)
    earlier = lines_of(a.alarms)
    sender = Sender(a.cases, os.environ.get("ANUMATI_ALARM_TOKEN", ""), earlier) if a.cases else None

    def tell(alarm: dict[str, Any]) -> None:
        line = json.dumps(alarm, sort_keys=True)
        print(line, flush=True)
        with open(a.alarms, "a") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        if sender is not None:
            sender.waits.append(alarm)

    def planted() -> tuple[str, list[Mapping[str, Any]]]:
        doc = json.loads(a.planted.read_text())
        return str(doc["run"]), list(doc["transfers"])
    watch = Watch(Decisions(a.log), lambda: bank_list(a.bank, token), tell, a.blind_after_s,
                  planted=planted if a.planted else None, seen=a.alarms.with_name(a.alarms.name + ".seen"), told=earlier)
    print(f"watching {a.bank} every {a.every_s:g} s", file=sys.stderr, flush=True)
    while True:
        looked = watch.look()
        if sender is not None:
            sender.send(looked, watch.judged)
        time.sleep(a.every_s)


if __name__ == "__main__":
    main()
