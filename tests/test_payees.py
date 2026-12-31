"""Somebody calls back before a new account is paid (decision 0036)."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import pytest
from test_bills import AGENT, DESK, HUMAN, desk, enter, person
from test_blocks import MARIA, OMAR, Firm, firm  # noqa: F401
from test_decider_service import _http

from anumati.bills import BillRefused, one_payment
from anumati.blocks import Refused
from anumati.decider import load_grants
from anumati.grants import Grant, harness_private_key, sign_grant
from anumati.payees import DAY_US, MOST_OPEN, Payees, plain

KNOWN = [{"supplier": "Power Co", "number": "+1 555 0100", "accounts": ["acct-1"]}, {"supplier": "Paper Co", "number": "+1 555 0200", "accounts": ["acct-2"]}]


class Clock:
    t = 1_000 * DAY_US

    def __call__(self) -> int:
        self.t += 1
        return self.t


def _new(path: Path | None = None, **more: Any) -> tuple[Payees, Clock, list[dict[str, Any]]]:
    clock, told = Clock(), []  # type: ignore[var-annotated]
    return Payees(path, KNOWN, told.append, "os", clock, **more), clock, told


def test_a_changed_account_is_paid_after_the_call_and_not_before() -> None:
    p, _, told = _new()
    d = desk()
    d.payees = p
    enter(d, "A")  # known at the start
    p.close({"account": "acct-2", "why": "old"}, "maria")
    for who in (False, True):  # the person's grant names it, and the person enters it: still not
        with pytest.raises(BillRefused, match="closed") as e:
            enter(d, "B", payee="acct-2", by_person=who, another=who)
        assert e.value.waits and not e.value.person and not e.value.odd
    with pytest.raises(BillRefused) as e:
        enter(d, "C", payee="mule")
    assert e.value.odd, "an account nobody named stays odd"
    r = p.ask({"supplier": "Paper Co", "account": "acct-2", "why": "a mail", "said_number": "+1 555 0666"}, "books")
    assert r["callers_needed"] == 1 and told[-1]["kind"] == "call_back_due" and "acct-2" not in json.dumps([told[-1], p.shown()["asked"]])
    assert p.shown()["asked"][0]["call"] == "+1 555 0200", "the number on record, not the one in the mail"
    assert p.called({"id": r["id"], "said": "yes", "heard": "ACCT 2"}, "maria")["state"] == "confirmed"
    enter(d, "B", payee="acct-2")


def test_a_payment_that_came_back_is_not_made_again_to_a_closed_account() -> None:
    p, _, _ = _new()
    d = desk()
    d.payees = p
    enter(d, "A")

    def again() -> Any:
        return d.again("acct-1", "A", 30 * DAY_US, 11 * DAY_US, lambda g: {"grant": g, "known": True, "allowed": [], "over": True}, lambda a: [])
    again()
    p.close({"account": "acct-1", "why": "the supplier's bank was robbed"}, "maria")
    with pytest.raises(BillRefused, match="closed"):
        again()


def test_the_ways_a_call_back_is_got_around() -> None:
    p, clock, told = _new()

    def no(match: str, f: Any, *a: Any) -> None:
        with pytest.raises(Refused, match=match):
            f(*a)
    ask = {"supplier": "Power Co", "account": "acct-new", "why": "x"}
    r = p.ask(ask, "maria")["id"]
    no("whoever asked", p.called, {"id": r, "said": "yes", "heard": "acct-new"}, "maria")
    no("not another one", p.called, {"id": r, "said": "yes", "heard": "acct-new", "number": "+1 555 0666", "source": "the mail"}, "omar")
    no("asked already", p.ask, ask, "books")
    # a changed number: confirmed at the old one, and young for thirty days
    n = p.ask({"supplier": "Power Co", "number": "+1 555 0666", "why": "moved"}, "books")
    assert n["callers_needed"] == 1 and next(x for x in p.shown()["asked"] if x["id"] == n["id"])["call"] == "+1 555 0100"
    no("confirmed at the old one", p.ask, {"supplier": "New Co", "number": "1", "why": "x"}, "books")
    assert p.called({"id": n["id"], "said": "yes", "heard": "15550666"}, "maria")["state"] == "confirmed"
    assert next(x for x in p.shown()["asked"] if x["id"] == r)["call"] == "+1 555 0100", "asked before the number changed"
    young = p.ask({**ask, "account": "acct-young"}, "books")
    assert young["callers_needed"] == 2
    assert p.called({"id": young["id"], "said": "yes", "heard": "acct-young"}, "maria")["callers_needed"] == 1
    assert p.why_not("acct-young")
    no("another person", p.called, {"id": young["id"], "said": "yes", "heard": "acct-young"}, "maria")
    assert p.called({"id": young["id"], "said": "yes", "heard": "acct-young"}, "omar")["state"] == "confirmed" and not p.why_not("acct-young")
    clock.t += 31 * DAY_US
    assert p.ask({**ask, "account": "acct-later"}, "books")["callers_needed"] == 1
    no("over: too old", p.called, {"id": r, "said": "yes", "heard": "acct-new"}, "omar")
    # names and accounts that are taken
    no("there is a supplier Power Co", p.ask, {"supplier": "power-co", "account": "z", "why": "x"}, "books")
    no("of Power Co", p.ask, {"supplier": "Paper Co", "account": "ACCT 1", "why": "x"}, "books")
    no("not one of this supplier", p.ask, {"supplier": "Paper Co", "account": "z", "why": "x", "replaces": "acct-1"}, "books")
    # the supplier read out something else, three times
    w = p.ask({**ask, "account": "acct-wrong"}, "books")["id"]
    for _ in range(2):
        no("Do not read it to them", p.called, {"id": w, "said": "yes", "heard": "acct-1"}, "maria")
    assert "was not what was asked for" in p.called({"id": w, "said": "yes", "heard": "acct-1"}, "maria")["state"]
    assert (told[-1]["kind"], told[-1]["login"]) == ("call_back_failed", "books") and p.why_not("acct-wrong")
    no("over", p.called, {"id": w, "said": "yes", "heard": "acct-wrong"}, "omar")
    k = p.ask({**ask, "account": "acct-no"}, "books")["id"]
    p.called({"id": k, "said": "no"}, "maria")
    assert "knows nothing" in told[-1]["why"] and p.why_not("acct-no")


def test_a_supplier_without_a_number_needs_two_who_found_the_same() -> None:
    p, _, told = _new()
    ask = {"supplier": "New Co", "account": "acct-n", "why": "first order"}
    r = p.ask(ask, "books")
    assert r["callers_needed"] == 2
    call = {"id": r["id"], "said": "yes", "heard": "acct-n"}
    with pytest.raises(Refused, match="number, source must be text"):
        p.called(call, "maria")
    got = p.called({**call, "number": "555 0300", "source": "the signed contract"}, "maria")
    assert got["callers_needed"] == 1 and "0300" not in json.dumps(p.shown()), "the second person is not told"
    assert "different numbers" in p.called({**call, "number": "555 0301", "source": "their website"}, "omar")["state"]
    assert told[-1]["kind"] == "call_back_failed" and p.why_not("acct-n")
    r = p.ask({**ask, "supplier": "Power Co", "number_lost": True}, "books")
    assert r["callers_needed"] == 2, "a lost number is no short cut"
    assert "+1 555 0100, is lost" in p.shown()["asked"][-1]["call"] and told[-1]["said_to_be_lost"] == "+1 555 0100", "whoever calls knows that there was one"
    for who in ("maria", "omar"):
        p.called({**call, "id": r["id"], "number": "555-0300", "source": "the register"}, who)
    assert not p.why_not("acct-n") and p.ask({**ask, "supplier": "Power Co", "account": "acct-m"}, "books")["callers_needed"] == 2, "the number is young"


def test_the_number_from_the_mail_is_called_by_nobody() -> None:
    p, _, _ = _new()
    r = p.ask({"supplier": "Power Co", "account": "mule", "why": "mail", "number_lost": True, "said_number": "+1 555 0666", "replaces": "acct-1"}, "books")["id"]
    shown = p.shown()["asked"][0]
    assert shown["number_in_the_request_not_to_be_called"] == "+1 555 0666" and shown["closes"] == "acct-1"
    for who in ("maria", "omar"):
        with pytest.raises(Refused, match="came with the request"):
            p.called({"id": r, "said": "yes", "heard": "mule", "number": "1-555-0666", "source": "their letterhead"}, who)
    assert p.why_not("mule") and not p.why_not("acct-1")


def test_a_crash_after_the_third_wrong_answer_gives_no_fourth(tmp_path: Path) -> None:
    f = tmp_path / "payees.jsonl"
    p, clock, _ = _new(f)
    r = p.ask({"supplier": "Power Co", "account": "mule", "why": "x"}, "books")["id"]
    for _ in range(2):
        with pytest.raises(Refused):
            p.called({"id": r, "said": "yes", "heard": "no"}, "maria")
    p._write("wrong", id=r, by="maria")  # and here it dies
    told: list[dict[str, Any]] = []
    q = Payees(f, [], told.append, "os", clock)
    q.tell_again()
    with pytest.raises(Refused, match="over"):
        q.called({"id": r, "said": "yes", "heard": "mule"}, "maria")
    assert told[-1]["kind"] == "call_back_failed"


def _straight(payee: str = "mule", to: str = AGENT, by: str = HUMAN, parent: str | None = None) -> Grant:
    """A grant for exactly one payment, as the desk would sign it. It is not the desk that signs."""
    b = json.loads(json.dumps(person(to, (payee,)).body))
    b |= {"grantor": by, "parent": parent, "nonce": f"{by}-{payee}"}
    b["limits"] |= {"notional_cap_minor": 600, "per_action_cap_minor": 600, "velocity": {"max_actions": 1, "per_seconds": 100 * 86_400}}
    b["region_shares_minor"] = {k: 600 for k in b["region_shares_minor"]}
    return sign_grant(b, harness_private_key(by))


def test_only_the_desk_signs_for_an_agent() -> None:
    for by in (HUMAN, "platform:other"):
        assert one_payment(_straight(by=by).body) is None
        assert "not the bills desk" in (one_payment(_straight(by=by).body, DESK) or "")
    assert one_payment(enter(desk(), "A").body, DESK) is None and one_payment(person().body, DESK) is None


@pytest.mark.parametrize("only_desk", [False, True])
def test_a_fooled_person_who_signs_straight_to_the_agent(firm: Firm, only_desk: bool) -> None:  # noqa: F811
    """It comes through the authority, with a true signature of the person. A decider without the option pays it."""
    if only_desk:
        firm.decider_more = ["--only-desk", DESK]
        firm.procs["decider"].kill()
        firm.procs["decider"].wait()
        firm.start("decider")
    g = _straight()
    assert _http(firm.url("authority", "/v1/grants"), {"body": g.body, "signature_hex": g.signature.hex()}, "d-test")[0] in (200, 201)
    said = firm.pay(g.grant_hash, "X", 600, "mule")
    assert said == ("missing_delegation" if only_desk else "ok")
    assert firm.can_pay(firm.entered("A", 500), "A", 500) == "ok", "the desk's own go on"
    if only_desk:
        assert "not the bills desk" in (firm.d / "decider.err").read_text()
        firm.given([person(), g])
        with pytest.raises(SystemExit, match="not the bills desk"):
            load_grants(firm.d / "grants", False, DESK)


def test_a_restart_forgets_nothing_and_an_old_account_is_paid_until_the_new_one_is_confirmed(tmp_path: Path) -> None:
    f = tmp_path / "payees.jsonl"
    p, clock, _ = _new(f)
    r = p.ask({"supplier": "Power Co", "account": "acct-new", "why": "x", "replaces": "acct-1"}, "books")["id"]
    with pytest.raises(Refused):
        p.called({"id": r, "said": "yes", "heard": "no"}, "maria")
    told: list[dict[str, Any]] = []
    q = Payees(f, [{"supplier": "Thief", "number": "1", "accounts": ["mule"]}], told.append, "os", clock)
    q.tell_again()
    assert q.shown() == p.shown() and q.why_not("mule") and not q.why_not("acct-1")
    assert [a["id"] for a in told] == [f"callback:{r}"]
    assert q.asked[r]["wrong"] == 1
    q.called({"id": r, "said": "yes", "heard": "acct-new"}, "maria")
    assert not q.why_not("acct-new") and "closed" in q.why_not("acct-1")
    lines = f.read_bytes().splitlines(keepends=True)
    f.write_bytes(b"".join(x.replace(b"acct-new", b"acct-bad") if b'"asked"' in x else x for x in lines))
    with pytest.raises(ValueError, match="does not follow"):
        Payees(f, [], level="os")


def test_odd_requests_change_nothing() -> None:
    p, _, _ = _new()
    n = len(p.log.lines)
    ask = {"supplier": "Power Co", "account": "a9", "why": "x"}
    for doc in ({}, {**ask, "why": " "}, {**ask, "why": None}, {**ask, "account": "--"}, {**ask, "account": 5}, {**ask, "account": "x" * 300}, {**ask, "more": 1}, {**ask, "number": "5"},
                {**ask, "number_lost": "yes"}, {**ask, "replaces": 1}, {**ask, "supplier": ["Power Co"]}):
        with pytest.raises(Refused):
            p.ask(doc, "books")
    for call in ({}, {"id": "zz", "said": "yes", "heard": "a9"}, {"id": 1, "said": "maybe"}, {"id": "zz", "said": "no", "x": 1}):
        with pytest.raises(Refused):
            p.called(call, "maria")
    assert len(p.log.lines) == n
    for i in range(MOST_OPEN):
        p.ask({**ask, "account": f"flood-{i}"}, "books")
    with pytest.raises(Refused, match="too many"):
        p.ask({**ask, "account": "flood-x"}, "books")
    p.ask({**ask, "account": "honest"}, "night")


@pytest.mark.parametrize("seed", range(400))
def test_a_thief_with_the_books_against_people_who_do_call(seed: int) -> None:
    """The judge knows whose account is whose. The people follow the rules, and believe every mail."""
    rnd = random.Random(seed)
    p, clock, _ = _new()
    p.tell = lambda a: None
    truth = {"Power Co": {"numbers": {"15550100"}, "accounts": {"acct-1"}}, "Paper Co": {"numbers": {"15550200"}, "accounts": {"acct-2"}},
             "New Co": {"numbers": {"15550300"}, "accounts": {"new-1"}}}
    honest: set[str] = {"new-1"}
    made = 0

    def supplier_says(number: str, r: dict[str, Any]) -> tuple[str, str]:
        """Whoever answers. The thief answers its own telephone and says yes to all."""
        t = truth[r["supplier"]] if r["supplier"] in truth else {"numbers": set(), "accounts": set()}
        if plain(number) in t["numbers"]:
            mine = t["accounts"] if r["what"] == "account" else t["numbers"]
            return ("yes", next(x for x in mine if plain(x) == plain(r["value"]))) if any(plain(x) == plain(r["value"]) for x in mine) else ("no", "")
        return "yes", r["value"]  # the thief's

    for _ in range(rnd.randint(10, 60)):
        clock.t += rnd.randint(0, 5) * DAY_US
        name = rnd.choice(list(truth))
        try:
            if rnd.random() < 0.5:  # the thief, through the books, or through a person who believes it
                made += 1
                doc: dict[str, Any] = {"supplier": rnd.choice([name, name, name.lower(), f"{name} Ltd"]), "why": "urgent", "said_number": "666"}
                doc |= rnd.choice([{"account": f"mule-{made}"}, {"number": f"666{made}"}, {"account": f"mule-{made}", "number_lost": True}, {"account": rnd.choice(["ACCT-1", "acct 2"])},
                                   {"account": f"mule-{made}", "replaces": rnd.choice(["acct-1", "acct-2"])}])
                p.ask(doc, rnd.choice(["books", "maria"]))
            elif rnd.random() < 0.3:  # a supplier truly moves
                made += 1
                if rnd.random() < 0.6 or name == "New Co" and not any(x["supplier"] == name for x in p.suppliers.values()):
                    truth[name]["accounts"].add(f"true-{made}")
                    p.ask({"supplier": name, "account": f"true-{made}", "why": "moved"}, "books")
                    honest.add(f"true-{made}")
                else:
                    truth[name]["numbers"].add(f"1555{made:04d}")
                    p.ask({"supplier": name, "number": f"1555{made:04d}", "why": "moved"}, "books")
            elif not p._owner("new-1"):
                p.ask({"supplier": "New Co", "account": "new-1", "why": "first order"}, "books")
        except Refused:
            pass
        for r in [x for x in p.shown()["asked"] if x["state"] == "open"]:
            if rnd.random() < 0.5:
                continue
            real = p.asked[r["id"]]
            for who in ("omar", "tina"):
                on_record = not r["call"].startswith("no number")
                found = {"number": min(truth[r["supplier"]]["numbers"]) if r["supplier"] in truth else "0", "source": "the register"}
                said, heard = supplier_says(r["call"] if on_record else found["number"], real) if on_record or r["supplier"] in truth else ("no", "")
                try:
                    p.called({"id": r["id"], "said": said, **({"heard": heard} if said == "yes" else {}), **({} if on_record or said == "no" else found)}, who)
                except Refused:
                    pass
    paid = {a for a in p.accounts if not p.why_not(a)}
    assert not {a for a in paid if a.startswith("mule")}
    assert not any("666" in s["number"] for s in p.suppliers.values())
    assert {"acct-1", "acct-2"} <= paid
    assert paid <= {"acct-1", "acct-2"} | honest


def test_through_the_running_desk(firm: Firm) -> None:  # noqa: F811
    """The person was fooled and named the thief's account in the grant. The desk still wants the call, also after a kill."""
    known = firm.d / "known.json"
    known.write_text(json.dumps([{"supplier": "Power Co", "number": "0100", "accounts": ["acct-1"]}]))
    firm.more = ["--payees", str(firm.d / "payees.jsonl"), "--known", str(known)]

    def again() -> None:
        firm.procs["bills"].kill()
        firm.procs["bills"].wait()
        firm.start("bills")
    again()
    u = firm.url("bills", "/v1/payees")
    assert "acct-3 is in the person's grant, and is not paid" in (firm.d / "bills.err").read_text()
    assert firm.can_pay(firm.entered("A", 500), "A", 500) == "ok"
    status, doc = firm.bill("B", 600, "acct-3", MARIA)
    assert status == 409 and doc["somebody_has_to_call"] and not doc["a_person_can_allow_it"]
    r = _http(u + "/ask", {"supplier": "Power Co", "account": "acct-3", "why": "mail"}, "c-test")[1]["id"]
    assert _http(u + "/called", {"id": r, "said": "yes", "heard": "acct-3"}, "n-test")[0] == 403, "a bookkeeper who did not ask"
    assert _http(u + "/called", {"id": r, "said": "yes", "heard": "acct-3"}, "nobody")[0] == 401
    assert _http(u, None, "c-test")[0] == 401
    assert _http(u, None, MARIA)[1]["asked"][0]["call"] == "0100"
    again()
    assert _http(u + "/called", {"id": r, "said": "yes", "heard": "acct 3"}, MARIA)[1]["state"] == "confirmed"
    again()
    g = firm.entered("B", 600, "acct-3")
    assert firm.can_pay(g, "B", 600, "acct-3") == "ok"
    assert _http(u + "/close", {"account": "acct-3", "why": "stolen"}, OMAR)[0] == 200
    assert firm.bill("C", 700, "acct-3", MARIA)[0] == 409
    assert _http(u + "/nothing", {}, MARIA)[0] == 404
