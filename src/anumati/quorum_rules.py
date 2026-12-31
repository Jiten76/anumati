"""The rules that keep one decider per region, and nothing else (decision 0027).

Pure functions, no files, no network, no clock. The keeper (:mod:`anumati.keeper`) and the
decider's side of it (:mod:`anumati.quorum`) call them, and so does the program that walks
through every order of events (:mod:`anumati.quorum_model`). What is proven there is this code.

A **term** is the number of one decider's time in charge; every start takes a higher one. A
**tip** names a log up to one record: the hash of the tip before it, the term it was written
in, and the record. So two logs with one tip are the same log up to there.
"""

from __future__ import annotations

from collections.abc import Hashable, Sequence
from typing import TypeVar

Tip = TypeVar("Tip", bound=Hashable)

OLD = "old"  # another decider has taken over
GAP = "gap"  # the keeper's log is not the one these records follow


def majority(keepers: int) -> int:
    return keepers // 2 + 1


def may_promise(promised: int, term: int) -> bool:
    """A keeper gives each term away once, and never a lower one after a higher."""
    return term > promised


def place(promised: int, tips: Sequence[Tip], term: int, at: int, before: Tip | None, new: Sequence[Tip]) -> str | tuple[int, int]:
    """Where a keeper puts records that follow its first ``at``: ``(keep, skip)``, meaning keep
    that many of its own and add ``new[skip:]``. Records it already has are not cut, so a
    message that comes twice or late does no harm."""
    if term < promised:
        return OLD
    if not follows(tips, at, before):
        return GAP
    for i, tip in enumerate(new):
        if at + i >= len(tips) or tips[at + i] != tip:
            return at + i, i
    return len(tips), len(new)


def follows(tips: Sequence[Tip], at: int, before: Tip | None) -> bool:
    """Is ``before`` the name of the first ``at`` records of this log? Then they are the same records."""
    return at <= len(tips) and (at == 0 or tips[at - 1] == before)


def held_by_majority(lengths: Sequence[int], keepers: int) -> int:
    """How far one that stands by reads. Not a promise that these records keep their place: when it
    takes charge, :func:`follows` must say so."""
    return sorted(lengths, reverse=True)[majority(keepers) - 1] if len(lengths) >= majority(keepers) else 0


def fullest(logs: Sequence[tuple[int, int]]) -> int:
    """Which of a majority's logs, each ``(last term, length)``, a new decider continues from.
    The term counts first: a longer log can end in records that were never secured."""
    return max(range(len(logs)), key=lambda i: logs[i])


def secured(held: Sequence[int], keepers: int) -> int:
    """How many records a majority holds. ``held`` counts only what keepers confirmed in this
    decider's own term. An answer may leave when its record, written in this term, is among
    them; that also secures every record before it."""
    return sorted(held, reverse=True)[majority(keepers) - 1] if len(held) >= majority(keepers) else 0


def knows(tips: Sequence[Tip], seen: tuple[int, Tip] | None) -> bool:
    """Does this log hold the last decision a gateway has seen, ``(length, tip)``?"""
    return seen is None or seen[0] == 0 or (seen[0] <= len(tips) and tips[seen[0] - 1] == seen[1])
