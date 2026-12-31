"""The watcher that names a payment nobody allowed, and what a bookkeeper may enter alone (decision 0033)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_bills import DAY, desk, enter

from anumati.bills import BillRefused
from anumati.decisionlog import frame
from anumati.payment_watch import Decisions, Watch


def _decide(log: Path, aid: str, decision: str = "allow", amount: int = 500) -> None:
    doc = {"receipt": {"decision": decision, "action": {"action_id": aid, "amount_minor": amount, "payee": "acct-1", "direction": "credit", "currency": "USD"}}}
    with open(log, "ab") as f:
        f.write(frame(json.dumps(doc).encode()))


def _moved(tid: str, aid: str | None, amount: int = 500, payee: str = "acct-1") -> dict[str, Any]:
    return {"transfer_id": tid, "client_order_id": aid, "payee": payee, "direction": "credit", "currency": "USD", "paid_minor": amount, "returned_minor": 0, "final": True}


class Lab:
    def __init__(self, tmp_path: Path, **more: Any) -> None:
        self.log, self.bank, self.told, self.t, self.broken = tmp_path / "r01.log", [], [], 1000.0, None  # type: ignore[var-annotated]
        self.log.touch()
        self.watch = Watch(Decisions([self.log, tmp_path / "the-other.log"]), self.list, self.told.append, blind_after_s=10, now=lambda: self.t, **more)

    def list(self) -> list[Any]:
        if self.broken:
            raise self.broken
        return list(self.bank)

    def look(self) -> list[tuple[str, Any]]:
        had = len(self.told)
        self.t += 2
        self.watch.look()
        return [(a["kind"], a.get("transfer")) for a in self.told[had:]]


def test_an_allowed_payment_is_quiet_and_any_other_is_named_once(tmp_path):
    lab = Lab(tmp_path)
    _decide(lab.log, "a1")
    _decide(lab.log, "a2", "deny")
    lab.bank += [_moved("B1", "a1")]
    assert lab.look() == []
    lab.bank += [_moved("B2", "a2"), _moved("B3", "zzz"), _moved("B4", None)]
    assert lab.look() == [("not_allowed", "B2"), ("not_allowed", "B3"), ("not_allowed", "B4")]
    assert lab.look() == []
    _decide(lab.log, "a5")  # the log is read on from where it was
    lab.bank += [_moved("B5", "a5")]
    assert lab.look() == []


def test_a_payment_made_during_the_look_is_quiet(tmp_path):
    lab = Lab(tmp_path)

    def bank() -> list[Any]:  # decided, then paid, just before the bank answers
        _decide(lab.log, "a1")
        return [_moved("B1", "a1")]
    lab.watch.bank = bank
    assert lab.look() == []


@pytest.mark.parametrize("other", [{"amount": 501}, {"payee": "acct-2"}])
def test_a_payment_that_differs_from_what_was_allowed_is_named(tmp_path, other):
    lab = Lab(tmp_path)
    _decide(lab.log, "a1")
    lab.bank = [_moved("B1", "a1", **other)]
    assert lab.look() == [("not_allowed", "B1")]


def test_two_payments_under_one_id_and_one_that_vanishes(tmp_path):
    lab = Lab(tmp_path)
    _decide(lab.log, "a1")
    lab.bank = [_moved("B1", "a1")]
    assert lab.look() == []
    lab.bank += [_moved("B2", "a1")]
    assert lab.look() == [("not_allowed", "B1"), ("not_allowed", "B2")]
    lab.bank.pop(0)
    assert ("gone", "B1") in lab.look()


@pytest.mark.parametrize("what", ["bank", "decisions"])
def test_it_says_when_it_cannot_see(tmp_path, what):
    lab = Lab(tmp_path)
    assert lab.look() == []
    if what == "bank":
        lab.broken = OSError("away")
    else:
        lab.log.rename(tmp_path / "kept")
    got = [lab.look() for _ in range(8)]
    assert [x for x in got if x] == [[("blind", None)]] and got.index([("blind", None)]) == 4
    lab.broken = None
    if what == "decisions":
        (tmp_path / "kept").rename(lab.log)
    lab.bank = [_moved("B1", "never")]
    assert lab.look() == [("sees_again", None), ("not_allowed", "B1")]


def test_a_log_that_was_replaced_is_read_from_its_start_and_a_half_written_line_is_read_later(tmp_path):
    lab = Lab(tmp_path)
    _decide(lab.log, "a1")
    assert lab.look() == []
    new = tmp_path / "new"
    _decide(new, "a1")
    _decide(new, "a2")
    new.rename(lab.log)
    lab.bank = [_moved("B1", "a1"), _moved("B2", "a2")]
    assert lab.look() == []
    _decide(lab.log, "a3")
    whole = lab.log.read_bytes()
    lab.log.write_bytes(whole[:-5])
    assert lab.look() == []
    lab.log.write_bytes(whole)
    lab.bank += [_moved("B3", "a3")]
    assert lab.look() == []


def test_after_a_restart_nothing_is_told_twice_and_what_vanished_meanwhile_is_missed(tmp_path):
    seen = tmp_path / "seen"
    lab = Lab(tmp_path, seen=seen)
    _decide(lab.log, "a1")
    lab.bank = [_moved("B1", "a1"), _moved("B2", "never"), _moved("B3", "never")]
    assert lab.look() == [("not_allowed", "B2"), ("not_allowed", "B3")]
    earlier = list(lab.told)
    with open(seen, "ab") as f:
        f.write(b'{"transfer_id": "cut o')
    again = Lab(tmp_path, seen=seen, told=earlier)
    again.bank = lab.bank[1:]
    assert again.look() == [("gone", "B1")]
    assert again.look() == []


def test_planted_transfers_are_judged_like_real_ones_and_never_in_their_way(tmp_path):
    rows: list[Any] = [[_moved("P1", "never"), _moved("P2", "a1")]]
    run = ["r1"]

    def planted():
        if isinstance(rows[0], Exception):
            raise rows[0]
        return run[0], rows[0]
    seen = tmp_path / "seen"
    lab = Lab(tmp_path, planted=planted, seen=seen)
    _decide(lab.log, "a1")
    lab.bank = [_moved("B1", "never")]
    assert sorted(lab.look()) == [("not_allowed", "B1"), ("not_allowed", "planted:r1:P1")]
    assert [a.get("planted") for a in sorted(lab.told, key=lambda a: a["transfer"])] == [None, "r1"]
    assert b"planted" not in seen.read_bytes()
    assert lab.watch.judged == 1
    rows[0] = [_moved("P1", "never")]
    assert lab.look() == [("gone", "planted:r1:P2")]
    for broken in (OSError("no file"), ValueError("half a file")):  # the real one is judged all the same, and nothing planted is missed
        rows[0] = broken
        lab.bank.append(_moved(f"B{len(lab.bank) + 1}", "never"))
        assert lab.look() == [("not_allowed", f"B{len(lab.bank)}")]
    run[0], rows[0] = "r2", [_moved("P9", "a1")]
    assert lab.look() == []
    # a thief who names a transfer at the bank as if it were planted gets an alarm, not silence
    lab.bank.append({**_moved("x", "never"), "transfer_id": "planted:r2:P1"})
    lab.look()
    lab.t += 11
    assert lab.look() == [("blind", None)]


def test_an_alarm_says_which_permission_and_whether_a_block_could_help(tmp_path):
    lab = Lab(tmp_path)
    _decide(lab.log, "a1")
    lab.bank = [{**_moved("B1", "a1"), "payee": "thief"}, _moved("B2", "never")]
    lab.look()
    assert [(a["allowed"], a["action_id"]) for a in lab.told] == [(True, "a1"), (False, "never")] and lab.told[1]["grant"] == ""


def test_an_alarm_that_could_not_be_written_is_told_again(tmp_path):
    lab = Lab(tmp_path)
    lab.bank = [_moved("B1", "never")]
    good, lab.watch.tell = lab.watch.tell, lambda a: (_ for _ in ()).throw(OSError("disk full"))
    with pytest.raises(OSError):
        lab.look()
    lab.watch.tell = good
    assert lab.look() == [("not_allowed", "B1")]


def test_a_bookkeeper_alone_enters_only_so_much_in_a_day(tmp_path):
    d = desk(tmp_path / "bills.jsonl")
    d.clerk_alone_minor = 10_000
    at = 10 * DAY
    enter(d, "A-1", 6_000, entered_us=at)
    with pytest.raises(BillRefused, match="without a person") as e:
        enter(d, "A-2", 4_001, entered_us=at + 1)
    assert e.value.person
    enter(d, "A-3", 4_000, entered_us=at + 2)
    d.withdrawn("acct-1", "A-3")  # makes no room: it may have been paid
    again = desk(tmp_path / "other.jsonl")
    assert again.clerk_alone_minor is None
    for one in (d,):
        with pytest.raises(BillRefused, match="without a person"):
            enter(one, "A-4", 1, entered_us=at + 3)
        enter(one, "A-5", 9_000, entered_us=at + 4, by_person=True)  # a person's do not count
        with pytest.raises(BillRefused, match="without a person"):
            enter(one, "A-6", 1, entered_us=at - 5 * DAY)  # nor does a clock that was set back
        enter(one, "A-7", 10_000, entered_us=at + DAY + 2)



def test_a_person_is_told_everything_that_is_unusual():
    d = desk()
    d.clerk_alone_minor = 5_000
    enter(d, "A-1", 5_000, entered_us=0)
    with pytest.raises(BillRefused, match="looks like.*without a person"):
        enter(d, "A-2", 5_000, entered_us=1)
    with pytest.raises(BillRefused, match="looks like"):
        enter(d, "A-2", 5_000, entered_us=1, by_person=True)
