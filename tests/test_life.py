"""A payment is followed until it is finished (decision 0029): the rules, then real processes and a bank over HTTP."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from generated.payment_life import run
from test_bills import DAY, HUMAN, Office, desk, enter
from test_decider_service import AGENT, REGION, ROOT, _http

from anumati import life
from anumati.authority import now_us
from anumati.bills import NEVER_AFTER_US, BillRefused, Sources
from anumati.ids import derive_action_id
from anumati.life import FINAL, NOT_THERE, OPEN, life_of

PAID = {"payee": "acct-1", "direction": "credit", "currency": "USD", "amount_minor": 100}


def transfer(paid: object = 100, back: object = 0, final: object = True, **over: object) -> dict:
    return {**{k: PAID[k] for k in ("payee", "direction", "currency")}, "transfer_id": "t", "paid_minor": paid, "returned_minor": back, "final": final, **over}


@pytest.mark.parametrize("listed,state,held,named", [
    ([], NOT_THERE, 100, ""),
    ([transfer()], FINAL, 100, ""),
    ([transfer(final=False)], OPEN, 100, ""),
    ([transfer(0, final=False)], OPEN, 100, ""),
    ([transfer(0)], FINAL, 0, ""),
    ([transfer(40)], FINAL, 40, ""),
    ([transfer(100, 100)], FINAL, 0, ""),
    ([transfer(100, 30, final=False)], OPEN, 100, ""),
    ([transfer(101)], FINAL, 101, "101 was paid"),
    ([transfer(), transfer()], FINAL, 200, "2 transfers"),
    ([transfer(0), transfer(final=False)], OPEN, 100, "2 transfers"),
    ([transfer(payee="acct-9")], FINAL, 100, "payee"),
    ([transfer(payee=None)], FINAL, 100, "payee"),
    ([transfer(paid=None)], OPEN, 100, "cannot be read"),
    ([transfer(True)], OPEN, 100, "cannot be read"),
    ([transfer(10, 11)], OPEN, 100, "cannot be read"),
    ([transfer(final="yes")], OPEN, 100, "cannot be read"),
    (["x"], OPEN, 100, "cannot be read"),
])
def test_what_the_bank_says_of_a_payment(listed, state, held, named):
    got = life_of(PAID, listed)
    assert (got.state, got.held_minor) == (state, held)
    assert named in " ".join(got.problems) and bool(named) == bool(got.problems)


def test_what_may_be_paid_again():
    d, now = desk(), 10 * DAY
    g = enter(d)
    action = {**PAID, "action_id": "a" * 64, "amount_minor": 5_000}
    allowed, over, listed = [], False, []

    def ask(at: int = now, word: dict | None = None) -> int:
        def used(h: str) -> dict:
            return {"grant": h, "known": True, "over": over, "allowed": allowed if h == g.grant_hash else []}
        return d.again("acct-1", "inv 17", at + 40 * DAY, at, used, lambda a: listed, word).body["limits"]["notional_cap_minor"]

    def refused(why: str, **more: object) -> None:
        with pytest.raises(BillRefused, match=why):
            ask(**more)  # type: ignore[arg-type]
    refused("still be paid with the grant it has")
    allowed.append({"action": action, "at_us": now})
    refused("not at the bank")
    word = {"a" * 64: "the bank's letter"}
    late = now + NEVER_AFTER_US
    refused("not at the bank", at=late, word=word)  # the permission still stands: a gateway may send it
    over = True
    refused("not at the bank", at=late - 1, word=word)
    refused("not at the bank", at=late, word={"b" * 64: "x"})
    listed.append(transfer(5_000, final=False))
    refused("open", at=late, word=word)
    listed[0] = transfer(5_000)
    refused("paid in full")
    listed[0] = transfer(5_000, 5_000, payee="acct-2")
    refused("payee")
    listed[0] = transfer(5_000, 2_000)
    assert ask() == 2_000
    listed.clear()
    assert ask(at=late, word=word) == 5_000
    assert d.entries[-1]["because"][0]["never_came"] == "the bank's letter"
    with pytest.raises(BillRefused, match="no such bill"):
        d.again("acct-2", "17", now + DAY, now, lambda h: {}, lambda a: [])
    with pytest.raises(BillRefused, match="does not know"):
        d.again("acct-1", "INV-17", now + DAY, now, lambda h: {"grant": h, "known": False}, lambda a: [])


def test_the_report_names_what_is_not_in_order():
    d = desk()
    g = enter(d)
    receipt = {"decision": "allow", "action": {**PAID, "action_id": "a" * 64, "amount_minor": 5_000}, "decided_at": {"t_us": 10 * DAY}, "delegation_chain": ["x", g.grant_hash]}

    def named(*listed: dict, at: int = 10 * DAY + 1, entries: list | None = None, receipts: tuple = (receipt,)) -> str:
        return " | ".join(life.report(receipts, entries or d.entries, [{"client_order_id": "a" * 64, **t} for t in listed], at)["named"])
    assert named() == named(transfer(5_000)) == named(transfer(5_000, final=False)) == named(receipts=()) == ""
    assert "not at the bank after" in named(at=13 * DAY)
    assert "open after" in named(transfer(5_000, final=False), at=13 * DAY)
    assert "3000 is missing, and nothing more" in named(transfer(5_000, 3_000))
    assert "its time is over" in named(receipts=(), at=60 * DAY)
    assert "5000 too much" in named(transfer(5_000), transfer(5_000))
    assert "no payment was approved" in named(transfer(5_000), transfer(7, client_order_id="b" * 64))
    assert "no payment was approved" in named(transfer(5_000), transfer(7, client_order_id=None))
    said = [{**d.entries[0], "because": [{"action_id": "a" * 64, "never_came": "letter"}]}]
    assert "it came, though" in named(transfer(5_000), entries=said)


def test_an_answer_about_another_payment_is_no_answer(monkeypatch):
    s = Sources(["http://d"], "t", "http://bank", "b")
    for listed, ok in (([], True), ([transfer(client_order_id="a")], True), ([transfer(client_order_id="b")], False), ({}, False), (["x"], False)):
        monkeypatch.setattr(Sources, "_get", staticmethod(lambda url, token, listed=listed: {"transfers": listed}))
        if ok:
            assert s.transfers("a") == listed
        else:
            with pytest.raises(OSError):
                s.transfers("a")


def test_every_bill_ends_paid_in_full_at_a_small_size():
    got = run(12, "followed")
    assert got["worlds_that_break"] == {} and got["paid_in_full_in_the_end"] == got["bills"] and got["paid_again"] and got["sent_again"]
    assert run(30, "today")["worlds_that_break"]


# ---------------------------------------------------------------- real processes


class Paying(Office):
    """The office, and a bank whose books the test writes."""

    def __init__(self, d: Path) -> None:
        books: list[dict] = []
        asked: list[str] = []
        self.books, self.asked = books, asked

        class Bank(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_GET(self) -> None:
                asked.append(self.headers["Authorization"])
                cid = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["client_order_id"][0]
                body = json.dumps({"transfers": [t for t in books if t["client_order_id"] == cid]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.bank = ThreadingHTTPServer(("127.0.0.1", 0), Bank)
        threading.Thread(target=self.bank.serve_forever, daemon=True).start()
        super().__init__(d)

    def start(self, name: str, wait: bool = True) -> None:
        if name != "bills":
            return super().start(name, wait)
        deciders = ",".join(f"http://127.0.0.1:{self.ports[x]}" for x in ("decider", "a", "b"))
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_CLERK_TOKENS": "books=c-test", "ANUMATI_PERSON_TOKENS": "owner=p-test",
               "ANUMATI_DESK_TOKEN": "d-test", "ANUMATI_BANK_TOKEN": "b-test"}
        self.procs[name] = subprocess.Popen([
            sys.executable, "-m", "anumati.bills", "--root", str(self.d / "grants" / "g.json"), "--agent", AGENT, "--region", REGION, "--file", str(self.d / "bills.jsonl"),
            "--authority", f"http://127.0.0.1:{self.ports['authority']}", "--deciders", deciders, "--bank", f"http://127.0.0.1:{self.bank.server_port}",
            "--host", "127.0.0.1", "--port", str(self.ports[name])], env=env, stderr=open(self.d / "bills.err", "ab"))
        self.answers(name)

    def again(self, number: str = "INV-1", token: str = "p-test", **more: object) -> tuple[int, dict]:
        return _http(self.url("bills", "/v1/again"), {"payee": "acct-1", "number": number, "until_us": now_us() + 20 * DAY, **more}, token)

    def ask(self, grant: str, key: str, at: str = "decider", **over: object) -> dict:
        action = {"action_id": derive_action_id(AGENT, key), "by": AGENT, "grant": grant, "principal_account": HUMAN, "policy_version": "p1", "client_ts_us": now_us(),
                  "rail": "ach", "venue": "bank", "currency": "USD", "direction": "credit", "payee_class": "supplier", "payee": "acct-1", "amount_minor": 5_000, **over}
        return _http(self.url(at, "/v1/check"), {"region": REGION, "action": action}, "gw-test")[1]

    def used(self, grant: str, token: str = "d-test", at: str = "decider") -> tuple[int, dict]:
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url(at, f"/v1/used?grant={grant}"), headers={"Authorization": f"Bearer {token}"}), timeout=30) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)


@pytest.fixture
def paying(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Paying]:
    monkeypatch.setenv("ANUMATI_DESK_TOKENS", "desk=d-test")
    o = Paying(tmp_path)
    o.start("bills")
    yield o
    o.bank.shutdown()
    for p in o.procs.values():
        if p.poll() is None:
            p.kill()
            p.wait()


def test_asking_again_brings_back_the_first_yes_and_whether_it_still_holds(paying):
    paying.start("decider")
    g, other = paying.bill()[1]["grant"], paying.bill("INV-2", 6_000)[1]["grant"]
    first = paying.ask(g, "a")
    assert first["receipt"]["decision"] == "allow" and "earlier" not in first
    for restart in (False, True):
        if restart:
            paying.kill("decider")
            paying.start("decider")
            time.sleep(1)
        got = paying.ask(g, "a")
        assert got["receipt"]["reason_code"] == "replayed" and got["earlier"] == {"receipt": first["receipt"], "stands": True}
    # another payment under the same id brings nothing back
    for over in ({"amount_minor": 4_999}, {"payee": "acct-2"}, {"grant": other}, {"market": "X"}):
        assert "earlier" not in paying.ask(**{"grant": g, "key": "a", **over}), over
    # a refused one neither
    assert paying.ask(other, "no", amount_minor=6_001)["receipt"]["decision"] == "deny"
    assert "earlier" not in paying.ask(other, "no", amount_minor=6_001)
    assert _http(paying.url("bills", "/v1/withdraw"), {"payee": "acct-1", "number": "INV-1"}, "p-test")[0] == 200
    time.sleep(2.5)
    assert paying.ask(g, "a")["earlier"]["stands"] is False


def test_what_came_back_is_paid_again_and_only_that(paying):
    paying.start("decider")
    g = paying.bill()[1]["grant"]
    assert paying.used(g, "gw-test")[0] == paying.used(g, "c-test")[0] == 401
    assert "still be paid" in paying.again()[1]["error"]
    first = paying.ask(g, "a")["receipt"]["action"]
    assert paying.used(g)[1]["allowed"][0]["action"] == first
    assert "not at the bank" in paying.again()[1]["error"]
    t = transfer(5_000, client_order_id=first["action_id"], final=False)
    paying.books.append(t)
    assert "open" in paying.again()[1]["error"]
    t.update(final=True, returned_minor=3_000)
    assert paying.again(token="c-test")[0] == 403
    status, doc = paying.again()
    assert (status, doc["amount_minor"]) == (201, 3_000) and doc["grant"] != g
    assert set(paying.asked) == {"Bearer b-test"}
    assert paying.ask(doc["grant"], "more", amount_minor=3_001)["receipt"]["decision"] == "deny"
    second = paying.ask(doc["grant"], "b", amount_minor=3_000)["receipt"]
    assert second["decision"] == "allow"
    assert "not at the bank" in paying.again()[1]["error"]
    paying.kill("bills")
    paying.start("bills")
    paying.books.append(transfer(3_000, client_order_id=second["action"]["action_id"]))
    assert "paid in full" in paying.again()[1]["error"]
    paying.bank.server_close()
    paying.bank.shutdown()
    assert paying.again()[0] == 503, "without the bank nothing is paid again"


def test_one_that_was_frozen_and_replaced_does_not_say_what_was_paid(paying):
    paying.up()
    g = paying.bill()[1]["grant"]
    assert paying.used(g, at="a") == (200, {"grant": g, "known": True, "over": False, "allowed": []})
    paying.answers("b", 503)
    assert paying.used(g, at="b")[0] == 503
    paying.procs["a"].send_signal(signal.SIGSTOP)
    late: list[object] = []

    def ask() -> None:
        try:
            late.append(paying.used(g, at="a")[0])
        except OSError:
            late.append("gone")
    calls = [threading.Thread(target=ask) for _ in range(4)]
    for t in calls:
        t.start()
    paying.in_charge("b", 15)
    assert paying.ask(g, "k", at="b")["receipt"]["decision"] == "allow"
    paying.procs["a"].send_signal(signal.SIGCONT)
    for t in calls:
        t.join()
    assert 200 not in late, "it said that nothing was paid"
    assert len(paying.used(g, at="b")[1]["allowed"]) == 1
