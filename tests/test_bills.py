"""An agent pays only what is owed (decision 0028): the desk's own rules, then real processes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from generated.tricked_agent import run
from test_decider_service import AGENT, HUMAN, REGION, ROOT, _free_port, _http
from test_one_decider import Switched

from anumati import payment_audit
from anumati.adapters.runner import grants_doc
from anumati.authority import now_us
from anumati.bills import BillRefused, Desk, one_payment, same_number
from anumati.grants import Grant, Registry, harness_private_key, sign_grant
from anumati.ids import derive_action_id

DESK, DAY = "platform:payables", 86_400_000_000


def person(grantee: str = DESK, payees: tuple[str, ...] = ("acct-1", "acct-2"), total: int = 100_000, now: int | None = None, **limits: object) -> Grant:
    now = now_us() if now is None else now
    return sign_grant({
        "grantor": HUMAN, "grantee": grantee, "parent": None, "rails": ["ach"], "nonce": f"root-{grantee}",
        "scope": {"ach": {"venues": ["bank"], "directions": ["credit"], "counterparty_classes": ["supplier"], "currencies": ["USD"], "payee_allowlist": list(payees)}},
        "limits": {"notional_cap_minor": total, "per_action_cap_minor": 50_000, "velocity": {"max_actions": 1000, "per_seconds": 3600}, **limits},
        "region_shares_minor": {REGION: total}, "not_before_us": now - DAY, "expires_us": now + 90 * DAY}, harness_private_key(HUMAN))


def desk(path: Path | None = None, now: int = 10 * DAY) -> Desk:
    return Desk(person(now=now), harness_private_key(DESK), AGENT, REGION, path, level="os")


def enter(d: Desk, number: str = "INV-17", amount: int = 5_000, payee: str = "acct-1", start: int = 10 * DAY, days: int = 30, **more: bool) -> Grant:
    return d.enter(payee, number, amount, "USD", start, start + days * DAY, **more)


@pytest.mark.parametrize("a,b,same", [
    ("INV-0017", "inv 17", True), ("INV/17", "INV17", True), ("\uff29nv-17", "inv-17", True), ("17.", "#17", True), ("A-1 B", "a1b", True),
    ("2026-1", "20261", False), ("2026-1", "2026/01", True), ("INV-17", "INV-18", False), ("INV-170", "INV-17", False), ("INV-100", "INV-1", False)])
def test_how_a_number_is_read(a, b, same):
    assert (same_number(a) == same_number(b)) == same


def test_one_bill_has_one_grant():
    d = desk()
    g = enter(d)
    assert one_payment(g.body) is None and g.body["limits"]["notional_cap_minor"] == 5_000
    assert enter(d, "inv 0017").grant_hash == g.grant_hash
    with pytest.raises(BillRefused, match="differs") as e:
        enter(d, "INV-17", 6_000)
    assert not e.value.person
    with pytest.raises(BillRefused, match="looks like") as e:
        enter(d, "INV-18")
    assert e.value.person
    assert enter(d, "INV-18", another=True).body["nonce"] != g.body["nonce"]
    enter(d, "INV-19", start=40 * DAY)  # the next month's rent is no copy
    enter(d, "INV-17", 7_000, payee="acct-2")  # another supplier may use the same number


def test_one_bill_for_a_supplier_with_two_accounts_needs_a_person():
    d = desk()
    enter(d)
    d.withdrawn("acct-1", "INV-17")  # and it may have been paid before that
    with pytest.raises(BillRefused, match="looks like") as e:
        enter(d, "inv 17", payee="acct-2")
    assert e.value.person


def test_a_desk_does_not_move_to_another_region(tmp_path):
    d = desk(tmp_path / "bills")
    enter(d)
    os.close(d.fd)
    root = sign_grant({**d.root.body, "region_shares_minor": {"r02": 100_000}}, harness_private_key(HUMAN))
    with pytest.raises(SystemExit, match="another region"):
        Desk(root, d.key, AGENT, "r02", tmp_path / "bills", level="os")


@pytest.mark.parametrize("over", [{"payee": "acct-3"}, {"payee": "acct-1 "}, {"amount": 50_001}, {"days": 100}, {"amount": 0}, {"amount": -1}, {"days": 0}, {"number": "--"}, {"payee": ""}])
def test_what_the_person_did_not_sign_for_is_no_bill(over):
    d = desk()
    with pytest.raises(BillRefused):
        enter(d, **over)
    assert not d.entries


def test_a_corrected_bill_shares_the_nonce_of_the_first():
    d = desk()
    g = enter(d)
    d.withdrawn("acct-1", "INV-17")
    again = enter(d, amount=6_000)
    assert again.grant_hash != g.grant_hash and again.body["nonce"] == g.body["nonce"]


def test_the_desk_remembers(tmp_path):
    path = tmp_path / "bills"
    d = desk(path)
    g = enter(d)
    os.close(d.fd)
    path.write_bytes(path.read_bytes() + b'{"payee": "acct-1", "num')
    d = Desk(d.root, d.key, AGENT, REGION, path, level="os")
    assert len(d.entries) == 1 and enter(d).grant_hash == g.grant_hash
    with pytest.raises(BillRefused, match="differs"):
        enter(d, amount=6_000)


def test_a_desk_needs_named_payees_and_one_region():
    g = person()
    for change in ({"scope": {"ach": {k: v for k, v in g.body["scope"]["ach"].items() if k != "payee_allowlist"}}},
                   {"region_shares_minor": {REGION: 50_000, "r02": 50_000}}, {"rails": ["ach", "order"]}):
        with pytest.raises(SystemExit):
            Desk(Grant({**g.body, **change}, g.signature), harness_private_key(DESK), AGENT, REGION)


def test_which_grants_leave_the_choice_to_the_agent():
    assert "whom" in (one_payment(person(AGENT).body) or "")
    assert "more than once" in (one_payment(person(AGENT, ("acct-1",)).body) or "")
    assert "more than once" in (one_payment(person(AGENT, ("acct-1",), velocity={"max_actions": 1, "per_seconds": 3600}).body) or "")
    assert one_payment(person(AGENT, ("acct-1",), velocity={"max_actions": 1, "per_seconds": 100 * 86_400}).body) is None
    assert one_payment(person().body) is None


def test_the_tricked_agent_at_a_small_size():
    today, desk_ = run(40, "list"), run(40, "desk")
    assert today["worlds_broken"] > 30, "the attack no longer works, so it proves nothing"
    assert desk_["broken"] == {} and desk_["true_bills_that_could_not_be_paid"] == 0
    assert desk_["payments"] > 40


# ---------------------------------------------------------------- real processes


class Office(Switched):
    """The person, the desk, the authority and a region, each a process of its own."""

    def __init__(self, d: Path) -> None:
        super().__init__(d)
        self.ports["bills"] = _free_port()
        self.given([person()])

    def given(self, grants: list[Grant]) -> None:
        reg = Registry()
        for p in (HUMAN, AGENT, DESK):
            reg.add_key(p, harness_private_key(p).public_key())
        hashes = {str(n): reg.add(g) for n, g in enumerate(grants)}
        (self.d / "grants" / "g.json").write_text(json.dumps(grants_doc(reg, hashes)))

    def start(self, name: str, wait: bool = True) -> None:
        if name != "bills":
            return super().start(name, wait)
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_CLERK_TOKENS": "books=c-test", "ANUMATI_PERSON_TOKENS": "owner=p-test", "ANUMATI_DESK_TOKEN": "d-test"}
        self.procs[name] = subprocess.Popen([
            sys.executable, "-m", "anumati.bills", "--root", str(self.d / "grants" / "g.json"), "--agent", AGENT, "--region", REGION, "--file", str(self.d / "bills.jsonl"),
            "--authority", f"http://127.0.0.1:{self.ports['authority']}", "--host", "127.0.0.1", "--port", str(self.ports[name])], env=env, stderr=open(self.d / "bills.err", "ab"))
        self.answers(name)

    def answers(self, name: str) -> None:
        end = time.time() + 15
        while time.time() < end:
            try:
                if _http(self.url(name, "/healthz"))[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise AssertionError((self.d / f"{name}.err").read_text())

    def bill(self, number: str = "INV-1", amount: int = 5_000, payee: str = "acct-1", token: str = "c-test", **more: object) -> tuple[int, dict]:
        day = now_us() // DAY * DAY
        return _http(self.url("bills", "/v1/bills"), {"payee": payee, "number": number, "amount_minor": amount, "currency": "USD",
                                                      "from_us": day - DAY // 2, "until_us": day + 30 * DAY, **more}, token)

    def settle(self, grant: str, key: str, amount: int = 5_000, payee: str = "acct-1", at: str = "decider", **over: object) -> str:
        action = {"action_id": derive_action_id(AGENT, key), "by": AGENT, "grant": grant, "principal_account": HUMAN, "policy_version": "p1", "client_ts_us": now_us(),
                  "rail": "ach", "venue": "bank", "currency": "USD", "direction": "credit", "payee_class": "supplier", "payee": payee, "amount_minor": amount, **over}
        status, doc = _http(self.url(at, "/v1/check"), {"region": REGION, "action": action}, "gw-test")
        return str(doc["receipt"]["reason_code"]) if status == 200 else f"HTTP {status}"


@pytest.fixture
def office(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Office]:
    monkeypatch.setenv("ANUMATI_DESK_TOKENS", "desk=d-test")
    o = Office(tmp_path)
    o.start("bills")
    yield o
    for p in o.procs.values():
        if p.poll() is None:
            p.kill()
            p.wait()


def test_a_bill_is_paid_once_as_soon_as_it_is_entered_and_after_every_restart(office):
    office.start("decider")
    status, doc = office.bill()
    assert status == 201, doc
    g = doc["grant"]
    assert office.settle(g, "a", payee="acct-2") == "payee_not_allowed"
    assert office.settle(g, "b", amount=5_001) == "over_notional"
    assert office.settle(g, "c") == "ok"
    assert office.settle(g, "c") == "replayed"
    assert office.settle(g, "d") == "velocity"
    for name in ("decider", "authority", "bills"):
        office.kill(name)
    for name in ("authority", "bills", "decider"):
        office.start(name)
    assert office.bill()[1] == {"grant": g}
    time.sleep(1)
    assert office.settle(g, "e") == "velocity"


def test_the_audit_knows_the_bills_and_names_a_wrong_payee(office, capsys, monkeypatch):
    office.start("decider")
    assert office.settle(office.bill()[1]["grant"], "a") == "ok"
    transfer = {"order_id": "t1", "client_order_id": derive_action_id(AGENT, "a"), "payee": "acct-1", "direction": "credit", "cost_minor": 5_000}
    base = ["audit", "--log", str(office.d / f"{REGION}.log"), "--grants", str(office.d / "grants"), "--orders", str(office.d / "orders.json")]
    handed = ["--handed-out", str(office.d / "rev.jsonl.grants")]

    def result(order: dict, *more: str) -> dict:
        (office.d / "orders.json").write_text(json.dumps([order]))
        monkeypatch.setattr(sys, "argv", [*base, *more])
        payment_audit.main()
        return json.loads(capsys.readouterr().out)
    assert result(transfer, *handed)["pass"]
    assert "not in the files" in result(transfer)["failures"][0]
    for wrong in ({"payee": "acct-thief"}, {"payee": None}, {"cost_minor": 5_001}, {"direction": "debit"}):
        assert not result({**transfer, **wrong}, *handed)["pass"], wrong


def test_a_corrected_bill_is_paid_only_if_the_first_was_not(office):
    office.start("decider")
    paid, unpaid = office.bill("INV-1")[1]["grant"], office.bill("INV-2", 6_000)[1]["grant"]
    assert office.settle(paid, "a") == "ok"
    for number in ("INV-1", "INV-2"):
        assert office.bill(number, 7_000)[0] == 409
        assert _http(office.url("bills", "/v1/withdraw"), {"payee": "acct-1", "number": number}, "c-test")[0] == 200
    first, second = office.bill("INV-1", 7_000)[1]["grant"], office.bill("inv 2", 7_500)[1]["grant"]
    time.sleep(2.6)
    assert office.settle(unpaid, "b", 6_000) == "revoked"
    assert office.settle(first, "c", 7_000) == "replayed", "a bill that was paid is paid again after a correction"
    assert office.settle(second, "d", 7_500) == "ok"


def test_who_may_say_what(office):
    office.start("decider")
    for token in ("gw-test", "d-test", "", "op-test"):
        assert office.bill(token=token)[0] == 401
    assert office.bill(payee="acct-thief")[0] == 409
    assert office.bill(payee="acct-thief", token="p-test", another=True)[0] == 409, "a new payee needs a new grant, not a click"
    assert office.bill()[0] == 201
    status, doc = office.bill("INV-9")
    assert (status, doc["a_person_can_allow_it"]) == (409, True)
    assert office.bill("INV-9", another=True)[0] == 403
    assert office.bill("INV-9", another=True, token="p-test")[0] == 201
    main = _http(office.url("authority", "/v1/revoke"), {"grant": "a" * 64}, "d-test")
    assert main[0] == 403, "a desk may withdraw only what a desk handed out"


def test_a_stolen_desk_token_makes_no_permission(office):
    """It can hand anything to the authority. The decider goes by signatures."""
    office.start("decider")
    now = now_us()
    fake = {**person(AGENT, ("acct-thief",), velocity={"max_actions": 1, "per_seconds": 100 * 86_400}).body, "nonce": "fake"}
    wide = person(AGENT)
    handed = []
    for body, sig in ((fake, sign_grant(fake, harness_private_key(AGENT)).signature), (dict(wide.body), wide.signature)):
        status, doc = _http(office.url("authority", "/v1/grants"), {"body": body, "signature_hex": sig.hex()}, "d-test")
        assert status == 201
        handed.append(doc["grant"])
    assert _http(office.url("authority", "/v1/grants"), {"body": {"x": 1}, "signature_hex": "00"}, "d-test")[0] == 400
    assert _http(office.url("authority", "/v1/grants"), {"body": fake, "signature_hex": "00"}, "gw-test")[0] == 401
    assert office.settle(handed[0], "a", payee="acct-thief") == "missing_delegation"
    assert office.settle(handed[1], "b") == "missing_delegation", "signed by the person, but it lets the agent choose"
    assert "left out" in (office.d / "decider.err").read_text() and now
    assert office.settle(office.bill()[1]["grant"], "c") == "ok"


def test_without_the_authority_an_unknown_grant_is_not_judged(office):
    office.start("decider")
    g = office.bill()[1]["grant"]
    office.kill("authority")
    assert office.settle(g, "a") == "HTTP 503"
    office.start("authority")
    time.sleep(1.5)
    assert office.settle(g, "a") == "ok", "the payment's id was used up by a question nobody could answer"


def test_an_agent_with_an_open_grant_stops_the_start(office):
    office.given([person(), person(AGENT)])
    office.start("decider", wait=False)
    assert office.procs["decider"].wait(15) != 0
    assert "choose whom to pay" in (office.d / "decider.err").read_text()


def test_the_second_machine_knows_the_bills_and_what_was_paid(office):
    office.up()
    first, second = office.bill("INV-1")[1]["grant"], office.bill("INV-2", 6_000)[1]["grant"]
    assert office.settle(first, "a", at="a") == "ok"
    office.kill("a")
    office.in_charge("b", 20)
    assert office.settle(first, "b", at="b") == "velocity"
    assert office.settle(second, "c", 6_000, at="b") == "ok"


def test_ways_around_a_bookkeepers_limit(tmp_path):
    """Asked for by three outside reviews: more logins, both sides of midnight, split bills, a changed account, a number used before."""
    d = desk(tmp_path / "bills.jsonl")
    d.clerk_alone_minor, d.clerk_bill_minor = 10_000, 5_000
    night = 20 * DAY - 1_000_000  # a second before midnight
    with pytest.raises(BillRefused, match="more than 5000"):
        enter(d, "A", 9_000, entered_us=night)
    got = 0
    for i, amount in enumerate([4_999, 4_998, 4_997, 400, 300, 200, 100, 99, 98, 3, 2, 1]):  # split, by twelve logins, some after midnight
        try:
            enter(d, f"split-{i}", amount, entered_us=night + i * 1_000_000, by=f"login-{i}")
            got += amount
        except BillRefused as e:
            assert e.person
    assert 9_900 < got <= 10_000
    with pytest.raises(BillRefused, match="does not cover.*; .* without a person") as e:  # the day is used up, and it still shows as a bill that is never right
        enter(d, "swap", 700, payee="acct-mule", entered_us=night + 60_000_000)
    assert not e.value.person
    with pytest.raises(BillRefused, match="does not cover"):  # the same bill, another account
        enter(d, "split-0", 4_999, payee="acct-mule", entered_us=night + DAY + 60_000_000, by_person=True, another=True)
    with pytest.raises(BillRefused, match="already entered, and differs"):
        enter(d, "SPLIT 0", 3_000, entered_us=night + DAY + 60_000_000)
    enter(d, "tomorrow", 4_990, entered_us=night + DAY + 60_000_000)  # what is left open: as much again each day, to suppliers the person named
