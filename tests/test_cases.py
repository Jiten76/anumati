"""Alarms wait for a person (decision 0034, H1, H7, H9; decision 0035, D7)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest
from test_decider_service import _http

from anumati import cases as C
from anumati.bills import Behaviour, S


class Room:
    def __init__(self, d: Path, **more: Any) -> None:
        self.t, self.first, self.after, self.down, self.d, self.more = 1_000.0, [], [], False, d, more  # type: ignore[var-annotated]
        self.open()

    def open(self) -> None:
        self.c = C.Cases(self.d / "cases.jsonl", 60, lambda a: self.tell(self.first, a), lambda a: self.tell(self.after, a), now=lambda: self.t, level="os", **self.more)

    def tell(self, to: list[Any], a: Any) -> None:
        if self.down:
            raise OSError("no line")
        to.append(a["id"])

    def pass_(self, s: float, step: float = 1) -> None:
        end = self.t + s
        while self.t < end:
            self.t += step
            self.c.tick()


def _alarm(i: str, **more: Any) -> dict[str, Any]:
    return {"id": i, "kind": "not_allowed", "why": "t", **more}


def test_an_unanswered_alarm_goes_to_the_next_again_and_again_until_somebody_answers(tmp_path: Path) -> None:
    r = Room(tmp_path)
    assert r.c.alarm(_alarm("a")) and not r.c.alarm(_alarm("a", why="another text"))
    r.pass_(59)
    assert (r.first, r.after) == (["a"], [])
    r.pass_(130)
    assert (r.first, r.after) == (["a"], ["a", "a", "a"])
    told = len(r.after)
    assert r.c.answer("a", "maria", "false alarm", "a test of the bank")
    r.pass_(300)
    assert len(r.after) == told and not r.c.open()
    r.c.answer("a", "omar", "stopped", "later")
    assert r.c.cases["a"]["answer"]["by"] == "maria", "the first answer stands"


def test_a_message_that_did_not_arrive_is_sent_again_and_a_restart_forgets_nothing(tmp_path: Path) -> None:
    r = Room(tmp_path)
    r.down = True
    r.c.alarm(_alarm("a"))
    r.pass_(20)
    assert not r.first and r.c.cases["a"]["told"] == 0
    r.down = False
    r.pass_(2)
    assert r.first == ["a"]
    r.pass_(30)
    r.open()  # started again halfway through the minute: neither told anew nor given a new minute
    r.pass_(20)
    assert (r.first, r.after) == (["a"], [])
    r.pass_(15)
    assert r.after == ["a"] and [c["id"] for c in r.c.open()] == ["a"]


def test_silence_is_an_alarm(tmp_path: Path) -> None:
    r = Room(tmp_path, drill_within_s=500, watcher_within_s=30)
    r.c.lives("watch")
    for _ in range(4):
        r.pass_(25)
        r.c.lives("watch")
    assert not r.c.open()
    r.pass_(40)
    assert [c["alarm"]["kind"] for c in r.c.open()] == ["watcher_silent"]
    r.open()  # after a restart its silence still counts, from then on
    r.pass_(40)
    assert sorted(c["alarm"]["kind"] for c in r.c.open()) == ["watcher_silent", "watcher_silent"]
    r.pass_(400)
    assert "no_drill" in [c["alarm"]["kind"] for c in r.c.open()]
    r.c.drill("drill", {"a": "", "b": "found nothing"}, "run-1")
    bad = [c["alarm"] for c in r.c.open() if c["alarm"]["kind"] == "rule_silent"]
    assert len(bad) == 1 and bad[0]["rules"] == {"b": "found nothing"}
    n = len([c for c in r.c.open() if c["alarm"]["kind"] == "no_drill"])
    r.pass_(400)
    assert len([c for c in r.c.open() if c["alarm"]["kind"] == "no_drill"]) == n


def test_an_alarm_cannot_hide_behind_the_word_planted(tmp_path: Path) -> None:
    r = Room(tmp_path)
    r.c.alarm(_alarm("real", planted="made-up"))
    r.c.begin("run-1")
    r.c.alarm(_alarm("p", planted="run-1"))
    r.c.alarm(_alarm("clock", kind="clock_test", planted="run-1"))
    r.pass_(300)
    assert r.first.count("p") == r.after.count("p") == 0 and "real" in r.first and "real" in r.after
    assert (r.first.count("clock"), r.after.count("clock")) == (1, 1), "a test goes the whole way, once"
    assert [c["id"] for c in r.c.open()] == ["real"]
    r.pass_(3_700, step=60)
    r.c.alarm(_alarm("late", planted="run-1"))
    assert "late" in [c["id"] for c in r.c.open()], "the run is over by then"


def test_a_changed_or_missing_line_is_named(tmp_path: Path) -> None:
    r = Room(tmp_path)
    for i in "abc":
        r.c.alarm(_alarm(i))
    r.c.answer("a", "maria", "false alarm", "x")
    mark = r.c.log.mark
    f = tmp_path / "cases.jsonl"
    lines = f.read_bytes().splitlines(keepends=True)
    for bad in (lines[:1] + lines[2:], [*lines[:2], lines[2].replace(b'"b"', b'"x"'), *lines[3:]]):
        f.write_bytes(b"".join(bad))
        with pytest.raises((SystemExit, ValueError)):
            r.open()
    # the last line has none after it: the mark that the answer gave shows it
    f.write_bytes(b"".join([*lines[:-1], lines[-1].replace(b"maria", b"omar ")]))
    r.open()
    assert r.c.log.mark != mark and mark not in r.c.log.marks


def test_who_may_do_what(tmp_path: Path) -> None:
    r = Room(tmp_path)
    s = C.serve(r.c, C.tokens("watch=w"), C.tokens("maria=p"), C.tokens("drill=d"), "127.0.0.1", 0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    u = f"http://127.0.0.1:{s.server_port}"
    try:
        assert _http(u + "/v1/alarms", _alarm("a"), "w")[0] == 201 and _http(u + "/v1/alarms", _alarm("a"), "w")[0] == 200
        for path, doc, ok in (("/v1/alarms", _alarm("b"), "w"), ("/v1/answer", {"id": "a", "what": "stopped", "why": "x"}, "p"), ("/v1/drill/begin", {"run": "r"}, "d"),
                              ("/v1/drill", {"run": "r", "results": {"a": ""}}, "d")):
            for token in {"w", "p", "d", "nobody"} - {ok}:
                # the daily test may file its clock alarm there, and nothing like this one
                assert _http(u + path, doc, token)[0] == (403 if (path, token) == ("/v1/alarms", "d") else 401), (path, token)
        assert _http(u + "/v1/answer", {"id": "a", "what": "stopped", "why": " "}, "p")[0] == 400
        assert _http(u + "/v1/answer", {"id": "a", "what": "looked at it", "why": "x"}, "p")[0] == 400
        assert _http(u + "/v1/answer", {"id": "zz", "what": "stopped", "why": "x"}, "p")[0] == 404
        assert _http(u + "/v1/drill", {"run": "r", "results": {}}, "d")[0] == 400, "a run that tried nothing is no run"
        assert _http(u + "/v1/answer", {"id": "a", "what": "stopped", "why": "block 1"}, "p")[0] == 200
        assert json.loads((tmp_path / "cases.jsonl").read_text().splitlines()[-1])["by"] == "maria"
    finally:
        s.shutdown()


def test_a_bookkeepers_login_that_behaves_as_no_bookkeeper_does() -> None:
    told: list[dict[str, Any]] = []
    b = Behaviour(told.append, "drill")
    # typing errors over a day, and a full day's 46 bills one a minute, are no alarm
    for m in range(480):
        b.saw("maria", m % 120 == 0, m * 60 * S) if m % 10 == 0 else None
    for m in range(46):
        b.saw("omar", False, m * 60 * S)
    assert not told
    for s in range(3):
        b.saw("night", True, (1_000 + s * 199) * S)
    assert [(a["login"], a["never_right"]) for a in told] == [("night", 3)]
    for s in range(40):
        b.saw("night", True, (1_500 + s) * S)
    assert len(told) == 1, "one alarm an hour, not one for each"
    for s in range(30):
        b.saw("omar", False, (90_000 + s) * S)
    assert (told[-1]["login"], told[-1]["entered"]) == ("omar", 30)
    b.saw("maria", True, 200_000 * S, "run-1")
    assert not any(a.get("planted") for a in told)
    for s in range(3):
        b.saw("drill", True, (200_000 + s) * S, "run-1")
    assert told[-1]["planted"] == "run-1"
    quiet = Behaviour(told.append, fast=0)
    n = len(told)
    for s in range(500):
        quiet.saw("upload", False, s * S)
    assert len(told) == n


def test_three_hundred_at_once_are_one_wait_for_the_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from anumati import blocks
    waits: list[int] = []
    monkeypatch.setattr(blocks, "flush_fd", lambda *a: waits.append(1))
    r = Room(tmp_path)
    waits.clear()
    assert r.c.alarm(*(_alarm(f"a{i % 300}") for i in range(600))) == 300 and len(waits) == 1
    r.c.tick()
    assert len(waits) == 2 and len(r.first) == 300 and [c["id"] for c in r.c.open()][:3] == ["a0", "a1", "a2"]
    r.open()
    assert len(r.c.open()) == 300


def test_each_planted_run_is_counted_by_itself() -> None:
    told: list[dict[str, Any]] = []
    b = Behaviour(told.append, "drill")
    for run in range(6):
        for i in range(5):
            b.saw("drill", True, (run * 10 + i) * 1_000_000, f"run-{run}")
    assert [a["planted"] for a in told] == [f"run-{r}" for r in range(6)]
