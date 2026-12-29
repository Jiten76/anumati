"""Every order of events, up to a size: do the rules of :mod:`anumati.quorum_rules` hold?

Run: PYTHONPATH=src python3 -m anumati.quorum_model [--report FILE] [--quick]

This does not sample. From the start state it takes every step that could come next, and every
step after that, until no new state is left. Lost, late, repeated and reordered messages need no
steps of their own: a request stays possible for ever once it could have been sent, an answer
need never be acted on, and a decider that stopped is one that takes no more steps. A keeper
that crashes and keeps its disk has lost nothing it said, so that is no step either.

Checked in every state:

* **one history**: of any two answers released, one was decided knowing the other (Q1, Q3)
* **no ignored decision**: each answer rests on the last decision its gateway had seen (Q6)

With ``forget`` a keeper is put back once to any earlier state. Then one history cannot hold in
general, for calls already under way, and only the second is checked. Rules left out one at a
time must be noticed.

The size is a bound, not a proof for every size: each case below says how many keepers, takeovers
and records it covers.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from anumati import quorum_rules as rules

Record = tuple[int, int]  # (term, which record of that term)
Log = tuple[Record, ...]
WEAKER = ("old-decider", "promise-twice", "longest-log", "one-keeper", "own-copy", "unmatched", "gateway-memory")


@dataclass(frozen=True)
class Case:
    keepers: int
    terms: int  # deciders that may take over, one after another or at once
    records: int  # that each may write
    forget: bool = False
    weaken: str = ""


# State: keepers ((promised, log), ...), deciders by term, what was released, the gateway's memory.
# A decider: () not started; (0, replies) asking; (1, log, start, held, marks) in charge.
State = tuple[Any, ...]


def tip(log: Log, n: int) -> Log | None:
    """The model names a log up to a record by that log itself, which no hash can confuse."""
    return log[:n] if n else None


def tips(log: Log) -> list[Log]:
    return [log[:i] for i in range(1, len(log) + 1)]


def put(t: tuple[Any, ...], i: int, v: Any) -> tuple[Any, ...]:
    return (*t[:i], v, *t[i + 1:])


def steps(s: State, c: Case) -> Iterator[tuple[str, State]]:
    keepers, deciders, released, seen, forgot = s
    need = 1 if c.weaken == "one-keeper" else rules.majority(c.keepers)
    for d in range(c.terms):
        term, me = d + 1, deciders[d]
        if not me:
            yield f"{term} starts", (keepers, put(deciders, d, (0, (None,) * c.keepers)), released, seen, forgot)
            continue
        if me[0] == 0:
            replies = me[1]
            for k in range(c.keepers):
                promised, log = keepers[k]
                if replies[k] is None and (rules.may_promise(promised, term) or c.weaken == "promise-twice"):
                    kept = promised if c.weaken == "old-decider" else term
                    yield f"keeper {k} promises {term}", (put(keepers, k, (kept, log)), put(deciders, d, (0, put(replies, k, log))), released, seen, forgot)
            got = [r for r in replies if r is not None]
            if len(got) >= need:
                sizes = [(0 if c.weaken == "longest-log" else r[-1][0] if r else 0, len(r)) for r in got]
                log = () if c.weaken == "own-copy" else got[rules.fullest(sizes)]
                yield f"{term} is in charge with {log}", (keepers, put(deciders, d, (1, log, len(log), (0,) * c.keepers, ())), released, seen, forgot)
            continue
        _, log, start, held, marks = me
        if len(log) - start < c.records and (rules.knows(tips(log), (len(seen), seen)) or c.weaken == "gateway-memory"):
            yield f"{term} decides", (keepers, put(deciders, d, (1, (*log, (term, len(log) - start)), start, held, (*marks, seen))), released, seen, forgot)
        for k in range(c.keepers):
            promised, theirs = keepers[k]
            for at in range(len(log) + 1):
                for upto in range(at, len(log) + 1):
                    where = rules.place(promised, tips(theirs), term, at, tip(log, at), tips(log)[at:upto])
                    if where == rules.GAP and c.weaken == "unmatched":
                        where = (min(at, len(theirs)), 0)
                    if isinstance(where, str):
                        continue
                    keep, skip = where
                    now = (*theirs[:keep], *log[at:upto][skip:])
                    after = (put(keepers, k, (promised if c.weaken == "old-decider" else term, now)),
                             put(deciders, d, (1, log, start, put(held, k, max(held[k], upto)), marks)), released, seen, forgot)
                    if after != s:
                        yield f"keeper {k} takes {term}'s records {at} to {upto}", after
        confirmed = [h for h in held if h]
        safe = sorted(held)[-1] if c.weaken == "one-keeper" else rules.secured(confirmed, c.keepers)
        for n in range(start + 1, min(safe, len(log)) + 1):
            answer = (log[:n], marks[n - start - 1])
            if answer not in released:
                more = max(seen, log[:n], key=len)
                yield f"{term} releases {log[:n]}", (keepers, deciders, released | {answer}, more, forgot)
    if c.forget and not forgot:
        for k in range(c.keepers):
            promised, log = keepers[k]
            for n in range(len(log) + 1):
                for p in range(promised + 1):
                    if (p, log[:n]) != (promised, log) and p >= (log[n - 1][0] if n else 0):
                        yield f"keeper {k} is put back to {(p, log[:n])}", (put(keepers, k, (p, log[:n])), deciders, released, seen, True)


def same(s: State) -> State:
    """Keepers have no roles, so states that differ only in which keeper is which are one state."""
    keepers, deciders, *rest = s
    order = sorted(range(len(keepers)), key=lambda k: (keepers[k], [
        () if not d else (d[1][k] is not None, d[1][k] or ()) if d[0] == 0 else (d[3][k],) for d in deciders]))
    if order == list(range(len(keepers))):
        return s
    return (tuple(keepers[k] for k in order), tuple(
        d if not d else (0, tuple(d[1][k] for k in order)) if d[0] == 0 else (1, d[1], d[2], tuple(d[3][k] for k in order), d[4])
        for d in deciders), *rest)


def wrong(s: State, c: Case) -> str | None:
    released = sorted(s[2], key=lambda a: len(a[0]))
    for log, mark in released:
        if log[:len(mark)] != mark:
            return f"{log} was released to a gateway that had seen {mark}"
    if not c.forget:
        for (a, _), (b, _) in zip(released, released[1:], strict=False):
            if b[:len(a)] != a:
                return f"two histories: {a} and {b}"
    return None


def explore(c: Case) -> dict[str, Any]:
    """Every state that can be reached, widest first, so a failure comes with a shortest way to it.
    In that way "keeper 0" is not always the same one: they change places (:func:`same`)."""
    first: State = (((0, ()),) * c.keepers, ((),) * c.terms, frozenset(), (), False)
    came: dict[State, tuple[State, str] | None] = {first: None}
    todo, releases, began = [first], 0, time.monotonic()
    while todo:
        nxt: list[State] = []
        for s in todo:
            for what, after in steps(s, c):
                after = same(after)
                if after in came:
                    continue
                came[after] = (s, what)
                releases += len(after[2]) > len(s[2])
                if why := wrong(after, c):
                    path, at = [], after
                    while (back := came[at]) is not None:
                        path.append(back[1])
                        at = back[0]
                    return {**asdict(c), "states": len(came), "holds": False, "why": why, "path": path[::-1]}
                nxt.append(after)
        todo = nxt
    return {**asdict(c), "states": len(came), "holds": True, "states_that_release": releases, "seconds": round(time.monotonic() - began, 1)}


QUICK = (Case(3, 2, 1), Case(3, 2, 2), Case(3, 3, 1), Case(5, 2, 1), Case(3, 2, 1, forget=True))
FULL = (Case(3, 2, 3), Case(5, 3, 1), Case(3, 3, 1, forget=True))  # minutes
# the smallest size at which leaving out each rule shows
WEAKENED = tuple({"longest-log": Case(3, 3, 1, weaken=w), "unmatched": Case(3, 2, 2, weaken=w),
                  "gateway-memory": Case(3, 2, 1, True, w)}.get(w, Case(3, 2, 1, weaken=w)) for w in WEAKER)


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--quick", action="store_true", help="leave out the three sizes that take minutes")
    ap.add_argument("--report", type=Path)
    a = ap.parse_args()
    ok, out = True, []
    cases = (*QUICK, *WEAKENED, *(() if a.quick else FULL))
    with ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        for c, got in zip(cases, pool.map(explore, cases), strict=True):
            good = got["holds"] == (not c.weaken)
            ok &= good
            out.append(got)
            size = f"{c.keepers} keepers, {c.terms} takeovers, {c.records} decision{'s' * (c.records > 1)} each{', one keeper put back' * c.forget}"
            said = f"every order of events holds, {got['states']} states" if got["holds"] else f"broken after {len(got['path'])} steps"
            print(f"{'ok  ' if good else 'FAIL'} {f'without {c.weaken}: ' * bool(c.weaken)}{size}: {said}", flush=True)
            if not good:
                print(json.dumps(got, indent=1), flush=True)
    if a.report:
        a.report.write_text(json.dumps(out, indent=1) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
