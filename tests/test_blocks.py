"""A person stops payments (decision 0034), against real processes while an agent goes on paying."""

from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from test_bills import AGENT, Office, desk, person
from test_bills import enter as entered
from test_decider_service import REGION, ROOT, _http

from anumati.blocks import DAY_US, Blocker, Chain, Refused
from anumati.canonical import leaf_hash
from anumati.ids import derive_action_id

MARIA, OMAR, TINA = "maria-t", "omar-t", "tina-t"


class Firm(Office):
    """The office of test_bills with a bank, two bookkeepers and three people."""

    def __init__(self, d: Path, alone: int = 40_000) -> None:
        super().__init__(d)
        self.alone, self.moved = alone, []  # type: ignore[var-annotated]
        self.more: list[str] = []
        self.given([person(payees=("acct-1", "acct-2", "acct-3"), total=10_000_000)])
        firm = self

        class Bank(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None: ...

            def do_GET(self) -> None:
                aid = self.path.rpartition("=")[2]
                body = json.dumps({"transfers": [t for t in list(firm.moved) if t["client_order_id"] == aid]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.bank = ThreadingHTTPServer(("127.0.0.1", 0), Bank)
        threading.Thread(target=self.bank.serve_forever, daemon=True).start()

    def start(self, name: str, wait: bool = True) -> None:
        if name != "bills":
            return super().start(name, wait)
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_CLERK_TOKENS": "books=c-test,night=n-test",
               "ANUMATI_PERSON_TOKENS": f"maria={MARIA},omar={OMAR},tina={TINA}", "ANUMATI_DESK_TOKEN": "d-test"}
        self.procs[name] = subprocess.Popen([
            sys.executable, "-m", "anumati.bills", "--root", str(self.d / "grants" / "g.json"), "--agent", AGENT, "--region", REGION, "--file", str(self.d / "bills.jsonl"),
            "--authority", self.url("authority", ""), "--deciders", self.url("decider", ""), "--bank", f"http://127.0.0.1:{self.bank.server_port}",
            "--block-alone-minor", str(self.alone), *self.more, "--host", "127.0.0.1", "--port", str(self.ports[name])], env=env, stderr=open(self.d / "bills.err", "ab"))
        self.answers(name)

    def pay(self, grant: str, key: str, amount: int = 5_000, payee: str = "acct-1") -> str:
        said = self.settle(grant, key, amount, payee)
        if said == "ok":
            self.moved.append({"transfer_id": f"T{len(self.moved)}", "client_order_id": derive_action_id(AGENT, key), "payee": payee, "paid_minor": amount,
                               "direction": "credit", "currency": "USD", "returned_minor": 0, "final": True})
        return said

    def ask(self, path: str, token: str = MARIA, **doc: Any) -> tuple[int, dict[str, Any]]:
        return _http(self.url("bills", "/v1/blocks" + path), doc, token)

    def log(self) -> list[dict[str, Any]]:
        return Chain(self.d / "bills.jsonl.blocks", "os").lines

    def entered(self, number: str, amount: int = 5_000, payee: str = "acct-1", token: str = "c-test") -> str:
        status, doc = self.bill(number, amount, payee, token)
        assert status == 201, doc
        return str(doc["grant"])

    def can_pay(self, grant: str, key: str, amount: int = 5_000, payee: str = "acct-1") -> str:
        end = time.time() + 10
        while (said := self.pay(grant, key, amount, payee)) in ("missing_delegation", "HTTP 503") and time.time() < end:
            time.sleep(0.05)
        return said


@pytest.fixture()
def firm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Firm]:
    monkeypatch.setenv("ANUMATI_DESK_TOKENS", "desk=d-test")
    f = Firm(tmp_path)
    try:
        for n in ("decider", "bills"):  # the authority runs already
            f.start(n)
        yield f
    finally:
        f.stop() if hasattr(f, "stop") else [p.kill() for p in f.procs.values()]
        f.bank.shutdown()


def test_each_scope_stops_all_of_it_and_nothing_else(firm: Firm) -> None:
    amount = {(p, n, w): 1_000 + n * 100 + 10 * int(p[-1]) + (w == "B") for p in ("acct-1", "acct-2") for n in range(1, 4) for w in "AB"}
    g = {(p, n, w): firm.entered(f"{w}-{n}", a, p, "c-test" if w == "A" else "n-test") for (p, n, w), a in amount.items()}
    scopes: list[tuple[dict[str, Any], Any]] = [
        ({"bill": {"payee": "acct-1", "number": "a 01"}}, lambda k: k == ("acct-1", 1, "A")),
        ({"payee": "acct-2"}, lambda k: k[0] == "acct-2"),
        ({"entered_by": "night"}, lambda k: k[2] == "B")]
    for scope, inside in scopes:
        want = {k for k in g if inside(k)}
        total = sum(amount[k] for k in want)
        status, plan = firm.ask("/plan", scope=scope)
        assert (status, plan["stops_bills"], plan["stops_minor"], plan["needs_two_people"]) == (200, len(want), total, False)
        assert firm.ask("", scope=scope, why="t", at_most_minor=total - 1)[0] == 409
        status, done = firm.ask("", scope=scope, why="looks wrong", at_most_minor=total, alarm="al-1")
        assert (status, done["stopped_bills"], done["stopped_minor"], done["not_confirmed_by_the_decider"]) == (201, len(want), total, 0), done
        # what is outside goes on being entered, and what is inside does not, not even by a person
        for payee, who in (("acct-1", "c-test"), ("acct-2", "c-test"), ("acct-1", "n-test"), ("acct-3", MARIA)):
            number = f"N{random.random()}"
            got = firm.bill(number, random.randint(1, 900), payee, who)
            inside_new = {"payee": payee == "acct-2", "entered_by": who == "n-test"}.get(next(iter(scope)), False)
            assert (got[0] == 409 and done["block"] in got[1]["error"]) if inside_new else got[0] == 201, (scope, payee, who, got)
            if got[0] == 201:
                assert _http(firm.url("bills", "/v1/withdraw"), {"payee": payee, "number": number}, "c-test")[0] == 200
        status, lifted = firm.ask("/lift", id=done["block"], why="checked with the supplier")
        assert (status, lifted["go_on"], lifted["cannot_go_on"]) == (200, len(want), [])
    # every one of the twelve can be paid once, with the permission it has now
    for (p, n, w), a in amount.items():
        number = f"{w}-{n}"
        entry = [json.loads(x) for x in (firm.d / "bills.jsonl").read_text().splitlines()]
        last = [e for e in entry if e["number"] == number and e["payee"] == p][-1]
        assert firm.can_pay(leaf_hash(last["grant"]), f"pay-{p}-{number}", a, p) == "ok"
        assert firm.pay(leaf_hash(last["grant"]), f"again-{p}-{number}", a, p) != "ok"
        if g[p, n, w] != leaf_hash(last["grant"]):
            assert firm.pay(g[p, n, w], f"old-{p}-{number}", a, p) in ("revoked", "replayed")
    assert sorted(t["paid_minor"] for t in firm.moved) == sorted(amount.values())


def test_stopped_while_an_agent_is_paying(firm: Firm) -> None:
    """Whatever the block says was stopped was not paid, and what it says was paid was. After lifting all are paid once."""
    bills = {f"R-{i}": firm.entered(f"R-{i}", 101 + i, "acct-2") for i in range(60)}
    other = {f"O-{i}": firm.entered(f"O-{i}", 501 + i, "acct-3") for i in range(20)}
    firm.can_pay(bills["R-0"], "R-0", 101, "acct-2")
    said: dict[str, str] = {}

    def agent(x: tuple[str, str]) -> None:
        n, grant = x
        time.sleep(random.random() * 5)  # a withdrawal counts after 2 s: some are paid, some are stopped
        i = int(n[2:])
        said[n] = firm.can_pay(grant, n, (501 if n[0] == "O" else 101) + i, "acct-3" if n[0] == "O" else "acct-2")
    with ThreadPoolExecutor(16) as pool:
        work = [pool.submit(agent, x) for x in [*bills.items(), *other.items()]]
        time.sleep(0.3)
        status, done = firm.ask("", scope={"payee": "acct-2"}, why="account under attack", at_most_minor=40_000)
        [w.result() for w in work]
    assert status == 201 and done["not_confirmed_by_the_decider"] == 0
    assert all(said[n] == "ok" for n in other), "outside the scope nothing was refused"
    paid = {t["paid_minor"] for t in firm.moved if t["payee"] == "acct-2"}
    lines = firm.log()
    stopped = {d["amount_minor"] for d in lines if d["kind"] == "bill" and d["outcome"] == "stopped"}
    late = {d["amount_minor"] for d in lines if d["kind"] == "bill" and d["outcome"] == "already paid"}
    assert stopped and paid and not stopped & paid and late <= paid
    assert stopped | paid == {101 + i for i in range(60)}
    assert firm.ask("/lift", id=done["block"], why="over")[1]["go_on"] == len(stopped)
    entries = {e["number"]: e for e in map(json.loads, (firm.d / "bills.jsonl").read_text().splitlines())}
    for i in range(60):
        firm.can_pay(leaf_hash(entries[f"R-{i}"]["grant"]), f"second-{i}", 101 + i, "acct-2")
    assert Counter(t["paid_minor"] for t in firm.moved if t["payee"] == "acct-2") == Counter(101 + i for i in range(60))


def test_a_large_one_needs_two_people_and_small_ones_add_up(firm: Firm) -> None:
    for i in range(5):
        firm.entered(f"L-{i}", 9_001 + i, "acct-1")
        firm.entered(f"M-{i}", 9_101 + i, "acct-2")
    scope = {"payee": "acct-1"}
    assert firm.ask("/plan", scope=scope)[1]["needs_two_people"]
    status, b = firm.ask("", scope=scope, why="attack", at_most_minor=50_000)
    assert (status, b["nothing_is_stopped_yet"]) == (202, True)
    assert firm.bill("L-9", 100)[0] == 201, "nothing is stopped yet"
    assert firm.ask("/confirm", id=b["block"], at_most_minor=50_000)[0] == 403, "the same person twice"
    assert firm.ask("/confirm", token="c-test", id=b["block"], at_most_minor=50_000)[0] == 403
    assert firm.ask("/confirm", token="nobody", id=b["block"], at_most_minor=50_000)[0] == 401
    assert firm.ask("/confirm", token=OMAR, id=b["block"], at_most_minor=1_000)[0] == 409
    assert firm.ask("/confirm", token=OMAR, id=b["block"], at_most_minor=50_000)[0] == 201
    assert firm.ask("/confirm", token=TINA, id=b["block"], at_most_minor=50_000)[0] == 409, "it stands already"
    assert firm.ask("/lift", id=b["block"], why="over")[0] == 202
    assert firm.bill("L-8", 100)[0] == 409, "still stopped"
    assert firm.ask("/confirm", id=b["block"])[0] == 403
    assert firm.ask("/confirm", token=TINA, id=b["block"])[1]["go_on"] == 6
    # one person, one bill at a time: 4 of 9,100 are within 40,000, the fifth is not
    got = [firm.ask("", scope={"bill": {"payee": "acct-2", "number": f"M-{i}"}}, why="one", at_most_minor=10_000)[0] for i in range(5)]
    assert got == [201, 201, 201, 201, 202]
    assert firm.ask("", scope={"all": True}, why="all", at_most_minor=1, token=TINA)[0] == 409
    assert firm.ask("", scope={"all": True}, why="all", at_most_minor=10**9, token=TINA)[0] == 202


def test_two_blocks_over_one_bill(firm: Firm) -> None:
    firm.entered("X-1", 700, "acct-1", "n-test")
    firm.entered("X-2", 701, "acct-1", "c-test")
    one = firm.ask("", scope={"payee": "acct-1"}, why="a", at_most_minor=5_000)[1]["block"]
    two = firm.ask("", scope={"entered_by": "night"}, why="b", at_most_minor=5_000)[1]["block"]
    lifted = firm.ask("/lift", id=one, why="c")[1]
    assert (lifted["go_on"], lifted["cannot_go_on"]) == (1, []), "the other one still stands over X-1"
    assert firm.ask("/lift", id=two, why="d")[1]["go_on"] == 1
    assert firm.ask("/lift", id=two, why="d")[1]["go_on"] == 0


def test_what_the_books_withdrew_while_it_was_stopped_is_not_paid_afterwards(firm: Firm) -> None:
    """After a theft: the invented bills are withdrawn, the block is lifted, and only the real ones go on."""
    g = {n: firm.entered(n, 700 + i, "acct-1") for i, n in enumerate(("REAL", "INVENTED"))}
    b = firm.ask("", scope={"payee": "acct-1"}, why="a", at_most_minor=5_000)[1]["block"]
    assert _http(firm.url("bills", "/v1/withdraw"), {"payee": "acct-1", "number": "INVENTED"}, MARIA)[0] == 200
    lifted = firm.ask("/lift", id=b, why="c")[1]
    assert [p["number"] for p in lifted["permissions"]] == ["REAL"]
    assert firm.can_pay(lifted["permissions"][0]["grant"], "real", 700) == "ok"
    assert firm.pay(g["INVENTED"], "invented", 701) != "ok"
    assert [t["paid_minor"] for t in firm.moved] == [700]


def test_a_request_for_a_second_person_grows_old(firm: Firm) -> None:
    firm.entered("OLD-1", 50_000)
    b = firm.ask("", scope={"payee": "acct-1"}, why="a", at_most_minor=50_000)[1]["block"]
    firm.procs["bills"].kill()
    firm.procs["bills"].wait()
    f, before, out = firm.d / "bills.jsonl.blocks", "", []
    for line in f.read_bytes().splitlines():  # the same log, sixteen minutes older
        doc = json.loads(line)
        out.append(json.dumps({**doc, "at_us": doc["at_us"] - 16 * 60_000_000, "before": before}, sort_keys=True, separators=(",", ":")).encode())
        before = hashlib.sha256(out[-1]).hexdigest()
    f.write_bytes(b"\n".join(out) + b"\n")
    firm.start("bills")
    status, doc = firm.ask("/confirm", token=OMAR, id=b, at_most_minor=50_000)
    assert status == 409 and "too long ago" in doc["error"]


def test_it_works_without_the_decider_and_survives_kills(firm: Firm) -> None:
    grants = [firm.entered(f"K-{i}", 300 + i, "acct-1") for i in range(20)]
    firm.can_pay(grants[0], "K-0", 300)
    firm.procs["decider"].kill()
    firm.procs["decider"].wait()
    status, plan = firm.ask("/plan", scope={"payee": "acct-1"})
    assert (status, plan["not_known_if_paid"], plan["stops_bills"]) == (200, 20, 20)
    asked = threading.Thread(target=lambda: pytest.raises(OSError, firm.ask, "", scope={"payee": "acct-1"}, why="blind", at_most_minor=10_000))
    asked.start()
    time.sleep(1)
    firm.procs["bills"].kill()  # in the middle of it
    firm.procs["bills"].wait()
    asked.join()
    firm.start("bills")
    firm.start("decider")
    time.sleep(2)
    assert [firm.pay(g, f"after-{i}", 300 + i) for i, g in enumerate(grants)][1:] == ["revoked"] * 19
    assert firm.bill("K-99", 100)[0] == 409, "the block stands after the kill"
    end = time.time() + 15
    while not any(d["kind"] == "result" for d in firm.log()) and time.time() < end:
        time.sleep(0.2)
    b = firm.log()[0]["block"]
    assert firm.ask("/lift", id=b, why="over")[1]["go_on"] == 19


@pytest.mark.parametrize("crash", [False, True])
def test_the_withdrawals_are_sent_although_the_authority_was_away(firm: Firm, crash: bool) -> None:
    """The block stands at once, says that it is not finished, and finishes by itself, also after a crash."""
    g = firm.entered("AW-1", 300)
    firm.procs["authority"].kill()
    firm.procs["authority"].wait()
    status, b = firm.ask("", scope={"payee": "acct-1"}, why="attack", at_most_minor=10_000)
    assert (status, b["not_finished"]) == (202, True), b
    status, same = firm.ask("", scope={"payee": "acct-1"}, why="attack", at_most_minor=10_000)
    assert (status, same["block"], same["not_finished"]) == (202, b["block"], True), "asked again: still not finished"
    if crash:
        firm.procs["bills"].kill()
        firm.procs["bills"].wait()
    firm.start("authority")
    if crash:
        firm.start("bills")
    end = time.time() + 25
    while not any(d["kind"] == "result" for d in firm.log()) and time.time() < end:
        time.sleep(0.2)
    assert [d["stopped_bills"] for d in firm.log() if d["kind"] == "result"] == [1]
    assert firm.can_pay(g, "AW-1", 300) == "revoked" and not firm.moved
    status, same = firm.ask("", scope={"payee": "acct-1"}, why="attack", at_most_minor=10_000)
    assert (status, same["not_finished"], same["stopped_bills"]) == (200, False, 1)


def test_lifting_goes_on_past_a_bill_that_was_paid_after_all(firm: Firm) -> None:
    """The decider was away while it was stopped, so nobody knew. One such bill must not keep the others stopped."""
    grants = [firm.entered(f"P-{i}", 300 + i, "acct-1") for i in range(3)]
    assert firm.can_pay(grants[0], "P-0", 300) == "ok"
    firm.procs["decider"].kill()
    firm.procs["decider"].wait()
    status, b = firm.ask("", scope={"payee": "acct-1"}, why="blind", at_most_minor=10_000)
    assert (status, b["not_confirmed_by_the_decider"]) == (201, 3)
    firm.start("decider")
    status, lifted = firm.ask("/lift", id=b["block"], why="over")
    assert (status, lifted["go_on"], lifted["cannot_go_on"]) == (200, 2, [])
    assert [d["number"] for d in firm.log() if d["kind"] == "bill" and d["outcome"] == "already paid"] == ["p0"]


def test_what_it_says_about_an_alarm(firm: Firm) -> None:
    g = firm.entered("AL-1", 5_000, "acct-1", "n-test")
    firm.entered("AL-2", 6_000, "acct-1", "c-test")
    outside = firm.ask("/plan", alarm={"kind": "not_allowed", "allowed": False, "transfer": "T9"})[1]
    assert (outside["helps"], outside["plans"]) == (False, []) and "bank" in outside["why"]
    inside = firm.ask("/plan", alarm={"kind": "not_allowed", "allowed": True, "grant": g})[1]
    assert [next(iter(p["scope"])) for p in inside["plans"]] == ["bill", "payee", "entered_by", "all"]
    assert [p["stops_minor"] for p in inside["plans"]] == [5_000, 11_000, 5_000, 11_000]
    since = firm.ask("/plan", alarm={"kind": "bookkeeper", "login": "night", "since_us": time.time_ns() // 1000 + DAY_US})[1]
    assert [p["stops_bills"] for p in since["plans"]] == [0, 1, 2]


def test_odd_requests_stop_nothing(firm: Firm) -> None:
    firm.entered("ODD-1", 5_000)
    for scope in (None, {}, [], "all", {"all": False}, {"all": 1}, {"payee": ""}, {"payee": 1}, {"payee": "acct-1", "all": True}, {"bill": {"payee": "acct-1"}}, {"entered_by": "books", "since_us": "0"}):
        assert firm.ask("", scope=scope, why="x", at_most_minor=10**9)[0] == 400, scope
    for more in ({}, {"why": " ", "at_most_minor": 9}, {"why": "x"}, {"why": "x", "at_most_minor": True}, {"why": "x", "at_most_minor": "9"}):
        assert firm.ask("", scope={"payee": "acct-1"}, **more)[0] == 400, more
    assert firm.ask("", scope={"payee": "acct-1"}, why="x", at_most_minor=9999, token="c-test")[0] == 403
    assert firm.ask("/lift", id="zzz", why="x")[0] == 404
    assert firm.log() == []


def test_a_changed_or_missing_line_shows(firm: Firm, tmp_path: Path) -> None:
    firm.entered("LOG-1", 5_000)
    b = firm.ask("", scope={"payee": "acct-1"}, why="x", at_most_minor=9_999)[1]
    firm.ask("/lift", id=b["block"], why="y")
    f = firm.d / "bills.jsonl.blocks"
    raw = f.read_bytes().splitlines(keepends=True)

    changed = tmp_path / "changed"
    changed.write_bytes(b"".join([raw[0].replace(b'"why":"x"', b'"why":"z"'), *raw[1:]]))
    with pytest.raises(ValueError, match="line 2 does not follow"):  # so a desk with such a file does not start
        Chain(changed, "os")

    def check(lines: list[bytes], *more: str) -> int:
        (tmp_path / "copy").write_bytes(b"".join(lines))
        return subprocess.run([sys.executable, "-m", "anumati.blocks", str(tmp_path / "copy"), *more], env={"PYTHONPATH": str(ROOT / "src")}, capture_output=True, check=False).returncode
    assert check(raw, "--mark", b["mark"]) == 0 and len(raw) > 6
    assert all(check(raw[:i] + raw[i + 1:]) for i in range(len(raw) - 1))
    assert all(check(raw[:i] + [raw[i].replace(b'"at_us":1', b'"at_us":2')] + raw[i + 1:]) for i in range(len(raw) - 1))
    assert check(raw[:3]) == 0 and check(raw[:3], "--mark", b["mark"]) == 1, "lines cut off the end show against a mark somebody kept"
    kinds = [json.loads(x)["kind"] for x in raw]
    assert kinds == ["asked", "confirmed", "began", "bill", "bill", "result", "lift_asked", "lift_confirmed", "lifted", "bill"]


def enter(d: Any, number: str, amount: int) -> None:
    entered(d, number, amount, start=time.time_ns() // 1000)


def test_a_bill_entered_between_the_plan_and_the_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The person agreed to a sum. What was entered while they pressed the button counts too, or the block would hold more than they saw."""
    d = desk(tmp_path / "bills.jsonl", now=time.time_ns() // 1000)
    enter(d, "A", 700)
    b = Blocker(d, None, None, 40_000)  # type: ignore[arg-type]
    plan = b.plan

    def slow(scope: Any) -> dict[str, Any]:
        got = plan(scope)
        enter(d, "B", 900)
        return got
    monkeypatch.setattr(b, "plan", slow)
    with pytest.raises(Refused, match="1600 by now, you agreed to 1000"):
        b.do("", {"scope": {"payee": "acct-1"}, "why": "x", "at_most_minor": 1_000}, "maria")
    assert [x["state"] for x in d.stops.blocks.values()] == ["lifted"] and not d.stops.stopped
    enter(d, "C", 800)  # nothing stands


def test_everything_needs_two_people_however_small(tmp_path: Path) -> None:
    d = desk(tmp_path / "bills.jsonl", now=time.time_ns() // 1000)
    enter(d, "A", 7)
    status, got = Blocker(d, None, None, 40_000).do("", {"scope": {"all": True}, "why": "x", "at_most_minor": 10}, "maria")  # type: ignore[arg-type]
    assert (status, got["nothing_is_stopped_yet"]) == (202, True)
    enter(d, "B", 8)
