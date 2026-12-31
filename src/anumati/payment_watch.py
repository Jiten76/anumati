"""Name a payment that nobody allowed while there is still time to act (decision 0033).

Run: PYTHONPATH=src python3 -m anumati.payment_watch --log r01.log [--log ...] --bank http://bank --alarms FILE
         [--every-s 2] [--blind-after-s 30] [--stop GRANT --authority http://authority:8096]

``payment_audit`` and ``life`` find such a payment when somebody runs them. This one runs all the time.
It reads the bank's own list, then the decisions. A payment is decided and written down before it
leaves, so one that the bank lists and the decisions do not hold was made without asking: with the
bank's key, or by a gateway whose protection was switched off. There is nothing to wait for.

An alarm is a line in ``--alarms`` and on standard output, once for each transfer and each thing that is wrong with it:

* ``not_allowed``  no decision allows it, or it differs from what was allowed;
* ``gone``         the bank had listed it and does not any more;
* ``blind``        the bank or the decisions could not be read for ``--blind-after-s``. ``sees_again`` ends it.

``--stop`` has the permission withdrawn at the first ``not_allowed`` or ``gone``. That stops what still
asks Anumati. It does not stop a thief who has the bank's key: only the bank can do that.

It takes the decision log at its word. Whether that was changed is for the notaries and ``outside_audit``.
The bank tokens are ``ANUMATI_BANK_TOKEN`` and, for ``--stop``, ``ANUMATI_OPERATOR_TOKEN``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from anumati.decisionlog import read_frames
from anumati.life import life_of


class Decisions:
    """What the logs allow, read on from where the last look ended."""

    def __init__(self, paths: list[Path]) -> None:
        self.at = {p: (0, 0) for p in paths}  # path -> (which file, how far)
        self.allowed: dict[str, Mapping[str, Any]] = {}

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
            self.at[path] = (st.st_ino, off + good)
            read += 1
        if not read:
            raise OSError("; ".join(errors))


class Watch:
    def __init__(self, decisions: Decisions, bank: Callable[[], list[Mapping[str, Any]]], tell: Callable[[dict[str, Any]], None],
                 stop: Callable[[], None] | None = None, blind_after_s: float = 30, now: Callable[[], float] = time.time) -> None:
        self.decisions, self.bank, self.tell, self.stop = decisions, bank, tell, stop
        self.blind_after_s, self.now = blind_after_s, now
        self.saw, self.blind, self.stopped = now(), False, False
        self.told: set[tuple[str, str]] = set()
        self.listed: dict[str, Mapping[str, Any]] = {}

    def look(self) -> None:
        try:
            transfers = self.bank()  # first: whatever it lists was decided before the decisions are read
            self.decisions.read()
        except (OSError, ValueError, KeyError, TypeError) as e:
            if not self.blind and self.now() - self.saw >= self.blind_after_s:
                self.blind = True
                self.tell({"kind": "blind", "why": f"{type(e).__name__}: {e}", "since": self.saw, "at": self.now()})
        else:
            self.saw = self.now()
            if self.blind:
                self.blind = False
                self.tell({"kind": "sees_again", "at": self.now()})
            self._judge(transfers)
        if self.told and self.stop is not None and not self.stopped:
            try:
                self.stop()
            except OSError as e:
                print(f"the permission could not be withdrawn, trying again: {e}", file=sys.stderr, flush=True)
            else:
                self.stopped = True
                self.tell({"kind": "stopped", "at": self.now()})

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
        self.listed |= seen

    def _alarm(self, kind: str, t: Mapping[str, Any], why: str) -> None:
        tid = str(t.get("transfer_id"))
        if (tid, why) not in self.told:
            self.tell({"kind": kind, "transfer": tid, "payee": t.get("payee"), "paid_minor": t.get("paid_minor"), "why": why, "at": self.now()})
            self.told.add((tid, why))  # after it was told: one that could not be written is told again


def bank_list(url: str, token: str) -> list[Mapping[str, Any]]:
    req = urllib.request.Request(url.rstrip("/") + "/transfers", headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        got = json.load(r)["transfers"]
    if not isinstance(got, list) or not all(isinstance(t, dict) and t.get("transfer_id") for t in got):
        raise ValueError("the bank's list cannot be read")
    return got


def withdraw(url: str, token: str, grant: str) -> None:
    req = urllib.request.Request(url.rstrip("/") + "/v1/revoke", json.dumps({"grant": grant}).encode(), {"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        r.read()


def main() -> None:
    ap = argparse.ArgumentParser(description="Name payments that nobody allowed, as they appear at the bank")
    ap.add_argument("--log", type=Path, action="append", required=True, help="a decider's log; give every decider's, one of them must be readable")
    ap.add_argument("--bank", required=True)
    ap.add_argument("--alarms", type=Path, required=True)
    ap.add_argument("--every-s", type=float, default=2)
    ap.add_argument("--blind-after-s", type=float, default=30)
    ap.add_argument("--stop", metavar="GRANT", help="have this permission withdrawn at the first alarm about a payment")
    ap.add_argument("--authority", default="http://authority:8096")
    a = ap.parse_args()
    token, operator = os.environ["ANUMATI_BANK_TOKEN"], os.environ["ANUMATI_OPERATOR_TOKEN"] if a.stop else ""

    def tell(alarm: dict[str, Any]) -> None:
        line = json.dumps(alarm, sort_keys=True)
        print(line, flush=True)
        with open(a.alarms, "a") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
    watch = Watch(Decisions(a.log), lambda: bank_list(a.bank, token), tell,
                  (lambda: withdraw(a.authority, operator, a.stop)) if a.stop else None, a.blind_after_s)
    print(f"watching {a.bank} every {a.every_s:g} s", file=sys.stderr, flush=True)
    while True:
        watch.look()
        time.sleep(a.every_s)


if __name__ == "__main__":
    main()
