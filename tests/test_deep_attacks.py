"""What Anumati believed without checking (decision 0031): each hole once, then many people and bad clocks at random."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from generated import deep_attacks
from generated.deep_attacks import DAY, DESK, REGION, S, World
from test_bills import desk, enter, person
from test_decider_service import AGENT, HUMAN, Service

from anumati import payment_audit
from anumati.authority import Authority
from anumati.bills import BillRefused
from anumati.grants import GrantRefused, Registry, harness_private_key, sign_grant
from anumati.limits import grant_problems
from anumati.scope import widenings


class Quiet(World):
    """A world in which only the test does something."""

    def __init__(self, tmp: Path) -> None:
        super().__init__(1, tmp)
        self.one_machine, self.n = False, 0
        self.who = self.people[0]

    def bill(self, number: str = "INV-1", amount: int = 5_000, who: str | None = None, days: float = 30) -> str:
        who = who or self.who
        g = self.desks[who].enter("acct-0", number, amount, "USD", self.t, self.t + int(days * DAY), another=True)
        self.reg.add(g)
        return g.grant_hash

    def pays(self, grant: str, amount: int = 5_000, who: str | None = None, **over: object) -> str:
        self.n += 1
        call = {**self.action(who or self.who, grant, "acct-0", amount, f"q{self.n}"), **over}
        return self.asked([call])[0]

    def asked(self, calls: list[dict]) -> list[str]:
        self.pay = lambda a, r: self.allowed.add(a["action_id"])  # type: ignore[method-assign]
        return self.decide(calls)

    def seconds(self, n: int) -> None:
        for _ in range(n):
            self.go(S)


@pytest.fixture
def w(tmp_path, monkeypatch):
    import anumati.authority as a
    monkeypatch.setattr(a, "now_us", a.now_us)
    monkeypatch.setattr(a, "steady_us", getattr(a, "steady_us", None), raising=False)
    return Quiet(tmp_path)


# ---- time

@pytest.mark.parametrize("which,jump", [("decider", -60 * S), ("decider", -400 * DAY), ("decider", -3 * S)])
def test_a_clock_set_back_does_not_bring_a_withdrawn_permission_back(w, which, jump):
    g = w.bill()
    w.authority.issue("revoke", g)
    w.seconds(4)
    assert w.pays(g) == "revoked"
    w.off[which] = jump
    w.seconds(1)
    assert w.pays(g) == "revoked"
    w.restart()
    assert w.pays(g) == "revoked"


def test_a_clock_set_back_does_not_bring_an_expired_permission_back(w):
    g = w.bill(days=10 / 86_400)
    w.seconds(12)
    assert w.pays(g) == "expired"
    w.off["decider"] = -60 * S
    w.seconds(1)
    assert w.pays(g) == "expired"


@pytest.mark.parametrize("glitch", [5, 40])
def test_a_withdrawal_works_after_the_authoritys_clock_ran_ahead(w, glitch):
    """Its dates only grow. After one hour too much, every withdrawal was dated an hour ahead and took an hour."""
    g = w.bill()
    w.off["authority"] = 3600 * S
    w.seconds(glitch)
    w.off["authority"] = 0
    w.seconds(12)
    w.authority.issue("revoke", g)
    w.seconds(4)
    assert w.pays(g) != "ok"


def test_a_short_jump_of_the_authoritys_clock_does_not_stop_payments_for_as_long(w):
    g = w.bill()
    w.off["authority"] = 10 * DAY
    w.seconds(5)
    w.off["authority"] = 0
    w.seconds(12)
    assert w.pays(g) == "ok"


def test_after_a_wrong_clock_was_believed_a_new_authority_file_ends_the_wait(w):
    """What docs/service.md says to do."""
    g, gone = w.bill(), w.bill("INV-2")
    w.authority.issue("revoke", gone)
    w.off["authority"] = 3600 * S
    w.seconds(40)
    w.off["authority"] = 0
    w.seconds(40)
    assert w.pays(g) == "clock_skew"
    w.authority = Authority(w.dir / "new-authority", level="none")
    w.authority.issue("revoke", gone)
    w.restart()
    w.seconds(5)
    assert w.pays(g) == "ok" and w.pays(gone) == "revoked"


def test_a_real_change_of_the_authoritys_clock_is_taken_over(w):
    w.off = {"authority": 3600 * S, "decider": 3600 * S}  # a laptop that slept: the steady clock stood still
    w.one_machine = True
    w.seconds(40)
    assert w.pays(w.bill()) == "ok"


def test_check_itself_ends_a_permission_by_the_later_clock(w):
    """For a gateway that calls check() without the decider."""
    from anumati.check import Policy, check
    g = w.bill(days=1)
    state, policy, call = w.decider.state, Policy.from_frozen(deep_attacks.POLICY), w.action(w.who, "", "acct-0", 5_000, "c")
    call = {**call, "grant": g, "client_ts_us": w.t}
    state.revocation_watermark_us = w.t + S
    assert check(call, w.t, state, w.reg, policy).allowed
    state.revocations[g] = w.t - S
    assert check(call, w.t, state, w.reg, policy).reason == "revoked"
    state.revocations, state.revocation_watermark_us = {}, w.t + DAY
    assert check(call, w.t, state, w.reg, policy).reason == "expired"


@pytest.mark.parametrize("wait", [2, 45])
def test_a_withdrawal_works_when_every_clock_was_set_back_together(w, wait):
    g = w.bill()
    w.one_machine, w.off = True, {"authority": -3600 * S, "decider": -3600 * S}
    w.seconds(wait)
    w.authority.issue("revoke", g)
    w.seconds(5)
    assert w.pays(g) != "ok"


def test_a_clock_set_back_while_the_authority_is_silent_does_not_hide_the_silence(w):
    g = w.bill()
    w.heard = False
    w.authority.issue("revoke", g)
    w.seconds(5)
    assert w.pays(g) == "stale_revocation_view"
    w.off["decider"] = -10 * S
    assert w.pays(g) == "stale_revocation_view"


def test_a_clock_that_ran_ahead_does_not_pay_a_bill_twice(w):
    g = w.bill()
    w.off["decider"] = 40 * DAY
    assert not w.decider._used(g)["over"]
    with pytest.raises(BillRefused, match="can still be paid"):
        w.desks[w.who].again("acct-0", "INV-1", w.t + 50 * DAY, w.t, w.decider._used, lambda a: [])


def test_a_region_does_not_start_before_it_has_read_every_withdrawal(w):
    g = w.bill()
    w.authority.issue("revoke", g)
    records = json.loads(json.dumps(w.authority.records))
    w.heard = False
    w.restart()
    w.off["decider"] = -3600 * S  # a clock that is behind makes an old record look new
    w.decider.receive(records[:-1], more=True)
    assert not w.decider.current
    w.decider.receive(records[-1:])
    assert w.decider.current


# ---- bills

@pytest.mark.parametrize("amount", [0, 1, 4_999])
def test_a_bill_is_paid_in_full_or_not_at_all(w, amount):
    g = w.bill()
    assert w.pays(g, amount) == "scope_not_granted"
    assert w.pays(g) == "ok"


def test_two_customers_of_one_supplier_can_both_pay(w):
    a, b = w.people[:2]
    assert w.pays(w.bill("2026-01"), who=a) == "ok"
    assert w.pays(w.bill("2026-01", who=b), who=b) == "ok"


def test_one_persons_bill_at_two_desks_is_paid_once(w):
    other = "platform:payables-2"
    w.reg.add_key(other, harness_private_key(other).public_key())
    root = sign_grant({**w.desks[w.who].root.body, "grantee": other, "nonce": "second"}, harness_private_key(w.who))
    w.reg.add(root)
    from anumati.bills import Desk
    g = Desk(root, harness_private_key(other), w.agent(w.who), REGION).enter("acct-0", "INV-1", 5_000, "USD", w.t, w.t + DAY)
    w.reg.add(g)
    assert w.pays(w.bill()) == "ok"
    assert w.pays(g.grant_hash) == "replayed"


def test_a_bill_paid_at_the_second_try_is_not_paid_a_third_time(w):
    """The first permission ran out unused, a person had it paid again. A clerk withdraws it and enters it anew."""
    first = w.bill(days=10 / 86_400)
    w.seconds(12)
    d = w.desks[w.who]
    second = d.again("acct-0", "INV-1", w.t + DAY, w.t, w.decider._used, lambda a: [])
    assert second.body["nonce"] == w.reg.grants[first].body["nonce"]  # nothing was paid: it is still the same payment
    w.reg.add(second)
    assert w.pays(second.grant_hash) == "ok"
    w.authority.issue("revoke", second.grant_hash)
    d.withdrawn("acct-0", "INV-1")
    assert w.pays(w.bill(amount=6_000), 6_000) == "replayed"


def test_once_a_part_came_back_only_a_person_can_go_on(w):
    g = w.bill(days=10 / 86_400)
    assert w.pays(g) == "ok"
    w.seconds(12)
    d, paid = w.desks[w.who], w.decider.log.paid_by[g][0]
    back = [{"transfer_id": "B", "client_order_id": paid, "payee": "acct-0", "direction": "credit", "currency": "USD", "paid_minor": 5_000, "returned_minor": 2_000, "final": True}]
    rest = d.again("acct-0", "INV-1", w.t + DAY, w.t, w.decider._used, lambda a: back)
    assert rest.body["limits"]["notional_cap_minor"] == 2_000
    d.withdrawn("acct-0", "INV-1")
    with pytest.raises(BillRefused, match="part of it was paid"):
        w.bill(amount=6_000)


# ---- the limit that makes a bill exact

def test_a_payment_below_the_least_amount_is_refused_and_an_agent_cannot_lower_it():
    d = desk()
    body = enter(d).body
    assert body["limits"]["per_action_floor_minor"] == body["limits"]["per_action_cap_minor"] == 5_000

    def with_floor(v: object) -> dict:
        return {**body, "limits": {**body["limits"], "per_action_floor_minor": v}}

    gone = {**body, "limits": {k: v for k, v in body["limits"].items() if k != "per_action_floor_minor"}}
    assert widenings(with_floor(4_999), body) == widenings(gone, body) == ["limits.per_action_floor_minor"]
    assert widenings(body, gone) == widenings(body, body) == []
    for bad in (-1, 1.5, "5", None, True, 5_001):  # the last one: nothing could ever be paid
        assert grant_problems(with_floor(bad))
        with pytest.raises(GrantRefused):
            sign_grant(with_floor(bad), harness_private_key(DESK))


# ---- calls that are no payment

BAD = ({"market": "\ud800"}, {"venue": "\udfff"}, {"payee": "\ud800"}, {"quantity": 2**60}, {"rail": "wire"}, {"by": "\ud800"})


def test_no_call_stops_the_region(tmp_path):
    s = Service(tmp_path)
    try:
        s.start("authority")
        s.start("decider")
        for i, over in enumerate(BAD):
            status, doc = s.check(f"bad-{i}", **over)
            assert status == 400, doc
        assert s.reason("after") == "ok" and s.procs["decider"].poll() is None
        assert len(s.logged()) == 1
    finally:
        for p in s.procs.values():
            p.kill()
            p.wait()


def test_the_audit_names_a_yes_that_names_nobody(w):
    """A decider started with --allow-open-grants says yes to it (frozen P3). The bank paid somebody: nobody approved whom."""
    body = person(AGENT, now=w.t).body
    ach = {k: v for k, v in body["scope"]["ach"].items() if k != "payee_allowlist"}
    w.reg.add_key(HUMAN, harness_private_key(HUMAN).public_key())
    g = w.reg.add(sign_grant({**body, "scope": {"ach": ach}}, harness_private_key(HUMAN)))
    call = {**w.action(w.who, g, None, 5, "n"), "by": AGENT, "principal_account": HUMAN}
    assert w.asked([call]) == ["ok"]
    order = {"order_id": "1", "client_order_id": call["action_id"], "payee": "acct-evil", "direction": "credit", "cost_minor": 5, "currency": "USD"}
    got = payment_audit.audit((w.dir / "log").read_bytes(), w.reg, [order])
    assert not got["pass"] and "payee" in str(got["orders_without_proven_allow"])


# ---- what the bank did

@pytest.mark.parametrize("currency,good", [("USD", True), ("KWD", False), (None, False), ("absent", True)])
def test_the_audit_compares_the_currency(w, currency, good):
    w.pays(w.bill())
    aid = next(iter(w.allowed))
    order = {"order_id": "1", "client_order_id": aid, "payee": "acct-0", "direction": "credit", "cost_minor": 5_000, "currency": currency}
    if currency == "absent":
        del order["currency"]
    reg = Registry()
    reg.grants, reg.keys = w.reg.grants, w.reg.keys
    got = payment_audit.audit((w.dir / "log").read_bytes(), reg, [order])
    assert got["pass"] is good, got["failures"]
    assert got["orders_without_a_currency"] == (["1"] if currency == "absent" else [])


# ---- at random

def test_many_people_bad_clocks_and_tricked_agents_small_size():
    began = time.monotonic()
    got = deep_attacks.run(60)
    assert got["broken"] == {}, got
    assert got["seen"]["honest"] > 200 and got["seen"]["payments"] > 200, got["seen"]
    assert time.monotonic() - began < 300
