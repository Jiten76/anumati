"""M13: card authorizations, offline (simulated issuer; no network, no keys).

Expected outcomes come from ``expectations/cards.json``, committed before the code (decision 0020).
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from anumati import verify as V
from anumati.adapters import cards as cd
from anumati.adapters import increase as inc
from anumati.adapters.base import AdapterRefused, OutcomeUnknown, SimClock
from anumati.adapters.cards_run import (
    AGENT,
    BOOKS,
    CAP,
    GAMBLING,
    HUMAN,
    NAMED,
    SHOP2,
    SHOP3,
    STATIONERY,
    SUB,
    WEAKEN,
    build_grants,
    purchase,
    question,
    run,
)
from anumati.adapters.cards_sim import ACCOUNT, CARD, SimIssuer
from anumati.check import Policy, RegionState, check, record
from anumati.decisionlog import DecisionLog
from anumati.grants import harness_private_key, sign_grant
from anumati.handoff import export_sakshi, export_yukti, load_run
from anumati.harness import load_frozen
from anumati.ids import derive_action_id
from anumati.receipt import SCHEMA_V2, seal
from anumati.second_line import sakshi_reconcile, yukti_delegation

EXP = json.loads((Path(__file__).resolve().parents[1] / "expectations" / "cards.json").read_text())
T0 = 1_798_048_805_000_000
HOUR = 3_600_000_000
POLICY_DOC = load_frozen()[0]
POLICY = Policy.from_frozen(POLICY_DOC)


def _to_action(d: dict[str, Any]) -> dict[str, Any]:
    return cd.mapper(CARD, lambda auth: derive_action_id(AGENT, auth))(d)


# ------------------------------------------------------------ declined before a decision

BAD: dict[str, dict[str, Any]] = {
    "zero amount": {"settlement_amount": 0}, "negative amount": {"settlement_amount": -1}, "amount as text": {"settlement_amount": "100"},
    "amount as true": {"settlement_amount": True}, "euros": {"settlement_currency": "EUR"}, "three-digit category": {"merchant_category_code": "594"},
    "category with a trailing newline": {"merchant_category_code": "5942\n"}, "lowercase country": {"merchant_country": "us"},
    "missing merchant id": {"merchant_acceptor_id": None}, "blank merchant id": {"merchant_acceptor_id": " "},
    "merchant id with a trailing space": {"merchant_acceptor_id": NAMED + " "}, "refund": {"direction": "refund"},
    "cash": {"processing_category": "cash_disbursement"}, "cash-like": {"processing_category": "quasi_cash"},
    "fuel pump": {"processing_category": "automatic_fuel_dispenser"}, "account funding": {"processing_category": "account_funding"},
    "increase without a first authorization": {"request_details": {"category": "incremental_authorization", "incremental_authorization": None}},
    "another card": {"card_id": "card_other"},
}


@pytest.mark.parametrize("what", EXP["declined_before_a_decision"])
def test_what_is_not_an_ordinary_purchase_never_reaches_a_decision(what: str) -> None:
    d = question("q1", CARD, purchase(100))
    d["card_authorization"].update(BAD.get(what, {}))
    with pytest.raises(AdapterRefused) as e:
        if what == "under half a second left":
            cd.check_deadline({**d, "timeout_at": "2026-12-23T18:00:05.499999Z"}, T0)
        else:
            if what == "balance inquiry":
                d["category"] = "card_balance_inquiry_requested"
            elif what == "already answered":
                d["status"] = "responded"
            _to_action(d)
    assert e.value.code == EXP["declined_before_a_decision"][what]


def test_the_deadline_boundary_and_an_unreadable_deadline() -> None:
    from datetime import UTC, datetime
    assert int(datetime(2026, 12, 23, 18, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000 == T0
    cd.check_deadline({"timeout_at": "2026-12-23T18:00:05.500000Z"}, T0)
    for bad in ({}, {"timeout_at": None}, {"timeout_at": "soon"}):
        with pytest.raises(AdapterRefused, match="deadline"):
            cd.check_deadline(bad, T0)


# ------------------------------------------------------------ decisions

def _steps(what: str, g: dict[str, str]) -> list[tuple[dict[str, Any], int]]:
    """(purchase, time offset) pairs. Every one but the last must be allowed; the last is the scenario."""
    first = {"payment": "p", "authorization": "s0"}  # the first authorization is step 0
    named = purchase(3_000)
    return {
        "named merchant in a granted category": [(purchase(CAP), 0)],
        "unnamed merchant in an any-merchant category": [(purchase(CAP, SHOP2, BOOKS), 0)],
        "category not granted": [(purchase(100, SHOP2, GAMBLING), 0)],
        "named merchant, category not granted": [(purchase(100, NAMED, GAMBLING), 0)],
        "unnamed merchant in a category that needs a name": [(purchase(100, SHOP2, STATIONERY), 0)],
        "country not granted": [(purchase(100, SHOP2, BOOKS, "CA"), 0)],
        "over the per-purchase cap": [(purchase(CAP + 1), 0)],
        "second purchase at one merchant takes the total over the cap": [(named, 0), (purchase(2_001), 1)],
        "same two amounts at two merchants": [(named, 0), (purchase(2_001, SHOP2, BOOKS), 1)],
        "same two amounts at one merchant, a full window apart": [(named, 0), (purchase(2_001), HOUR)],
        "increase inside the cap": [(named, 0), ({**purchase(2_000), "first": first}, 1)],
        "increase takes the authorization over the cap, a full window later": [(named, 0), ({**purchase(2_001), "first": first}, HOUR)],
        "increase of an authorization that was never allowed": [({**purchase(100), "first": first}, 0)],
        "increase at another merchant than the first": [(named, 0), ({**purchase(100, SHOP2, BOOKS), "first": first}, 1)],
        "same question again": [(named, 0), (named, 1)],
    }.get(what, [(purchase(100, SHOP2, BOOKS), 0)])


def _decide(what: str) -> tuple[str, str]:
    reg, g = build_grants(T0)
    # a grant that outlives two windows, so time is the only thing that changes
    main = reg.grants[g["main"]].body
    grant = reg.add(sign_grant({**main, "expires_us": T0 + 3 * HOUR, "nonce": "long"}, harness_private_key(HUMAN)))
    by = AGENT
    if what.startswith("subagent"):
        card = dict(main["scope"]["card"])
        key, value = ("merchant_categories", GAMBLING) if "adds" in what else ("any_merchant_categories", STATIONERY)
        card[key] = [*card[key], value]
        grant, by = reg.add(sign_grant({**main, "grantor": AGENT, "grantee": SUB, "parent": g["main"], "nonce": "t", "scope": {"card": card}},
                                       harness_private_key(AGENT))), SUB
    elif what == "order grant used for a card":
        grant = reg.add(sign_grant({**main, "rails": ["order"], "scope": {"order": {"venues": [cd.VENUE]}}, "nonce": "o"}, harness_private_key(HUMAN)))
    state = RegionState(region="r01", policy_versions={POLICY.version}, revocation_watermark_us=T0)
    steps = _steps(what, g)
    r = None
    for i, (p, dt) in enumerate(steps):
        now = T0 + dt
        state.revocation_watermark_us = now
        did = "s0" if what == "same question again" else f"s{i}"
        first = p.get("first")
        doc = question(did, CARD, {k: v for k, v in p.items() if k != "first"}, first)
        a = {"action_id": derive_action_id(AGENT, did), "by": by, "grant": grant, "principal_account": HUMAN, "policy_version": POLICY.version, "client_ts_us": now, **_to_action(doc)}
        r = check(a, now, state, reg, POLICY)
        assert r.allowed or i == len(steps) - 1, (what, i, r.reason)
        record(r, a, now, state)
    assert r is not None
    return r.decision.value, r.reason.value


@pytest.mark.parametrize("row", EXP["scenarios"], ids=lambda r: r["id"])
def test_scenarios_decide_as_frozen(row: dict[str, str]) -> None:
    assert _decide(row["what"]) == (row["decision"], row["reason"])


def test_a_grant_that_narrows_never_buys_what_its_parent_could_not() -> None:
    from itertools import combinations, product

    from anumati.check import _card_scope
    from anumati.scope import widenings

    reg, g = build_grants(T0)
    chain = [reg.grants[g["main"]]]
    state = RegionState(region="r01", policy_versions={POLICY.version}, revocation_watermark_us=T0)
    subsets = [list(c) for n in range(3) for c in combinations((BOOKS, STATIONERY), n)]
    grants = [{**chain[0].body["scope"]["card"], "merchant_categories": c, "any_merchant_categories": o, "payee_allowlist": m, "merchant_countries": w}
              for c, o, m, w in product(subsets, subsets, ([], [NAMED]), ([], ["US"]))]
    buys = [{i for i, (m, c, w) in enumerate(product((NAMED, SHOP2), (BOOKS, STATIONERY, GAMBLING), ("US", "GB")))
             if _card_scope(_to_action(question("q", CARD, purchase(1, m, c, w))), s, chain, state) is None} for s in grants]
    body = chain[0].body
    narrowing = 0
    for (child, b1), (parent, b2) in product(zip(grants, buys, strict=True), repeat=2):
        if not widenings({**body, "scope": {"card": child}}, {**body, "scope": {"card": parent}}):
            narrowing += 1
            assert b1 <= b2, (child, parent)
    assert narrowing > 500 and max(map(len, buys)) == 4


# ------------------------------------------------------------ the gateway and its log

def _gateway(tmp_path: Path, sim: SimIssuer | None = None, name: str = "log") -> tuple[cd.CardGateway, SimIssuer, dict[str, Any], RegionState]:
    reg, g = build_grants(T0)
    state = RegionState(region="r01", policy_versions={POLICY.version}, revocation_watermark_us=T0)
    log, _ = DecisionLog.open(tmp_path / name / "r01.log", state, reg, level="none")
    clock = SimClock(T0)
    sim = sim or SimIssuer()
    sim.now_us = lambda: clock.t
    gw = cd.CardGateway(sim, clock, log, state, reg, POLICY, POLICY_DOC, CARD, AGENT, sim)
    return gw, sim, {"by": AGENT, "grant": g["main"], "principal_account": HUMAN}, state


def test_a_purchase_is_decided_answered_and_named_by_the_issuers_question(tmp_path: Path) -> None:
    gw, sim, who, _ = _gateway(tmp_path)
    s = gw.submit({"purchase": purchase(2_000)}, idempotency_key="the caller's own key", **who)
    assert s.receipt is not None and s.receipt["decision"] == "allow" and s.receipt["schema"] == SCHEMA_V2
    a = sim.payments[0]["elements"][0]["card_authorization"]
    assert s.receipt["action"]["action_id"] == derive_action_id(AGENT, a["real_time_decision_id"])  # anyone with the issuer's record can recompute it
    assert sim.answers == 1


def test_a_denied_purchase_is_declined_at_the_issuer(tmp_path: Path) -> None:
    gw, sim, who, _ = _gateway(tmp_path)
    s = gw.submit({"purchase": purchase(100, NAMED, GAMBLING)}, idempotency_key="", **who)
    d = next(iter(sim.decisions.values()))
    assert s.receipt is not None and s.receipt["reason_code"] == "merchant_category_not_allowed" and not s.forwarded
    assert d["card_authorization"]["decision"] == "decline" and sim.payments[0]["elements"][0]["category"] == "card_decline"


def test_the_split_and_increase_limits_survive_a_restart(tmp_path: Path) -> None:
    gw, sim, who, state = _gateway(tmp_path)
    gw.submit({"purchase": purchase(3_000)}, idempotency_key="", **who)
    gw.log.close()
    reg, _ = build_grants(T0)
    again = RegionState(region="r01", policy_versions={POLICY.version}, revocation_watermark_us=T0)
    log, rep = DecisionLog.open(tmp_path / "log" / "r01.log", again, reg, level="none")
    log.close()
    assert rep.records == 1 and again.ledger == state.ledger
    assert again.spend().holds == state.spend().holds and again.spend().at_merchant == state.spend().at_merchant != {}


@pytest.mark.parametrize("what", EXP["lost_reply"])
def test_one_question_gets_one_answer(what: str, tmp_path: Path) -> None:
    want, sim = EXP["lost_reply"][what], SimIssuer()
    gw, sim, who, _ = _gateway(tmp_path, sim)
    sim.lose_answer = {"approval arrived": "after", "lookup also fails": "after", "question delivered twice": None}.get(what, "before")
    sim.lose_lookup = what == "lookup also fails"
    did = sim.start(cd.AUTHORIZE, {"card_id": CARD, **purchase(100, NAMED, GAMBLING if what.startswith("decline") else STATIONERY)})
    d = json.loads(json.dumps(sim.decisions[did]))
    if want["result"] == "outcome unknown":
        with pytest.raises(OutcomeUnknown):
            gw.answer(d, **who)
    else:
        s = gw.answer(d, **who)
        if want["result"] == "found by lookup":
            assert s.forwarded and s.status == 200
        elif want["result"] == "left to time out":
            assert s.receipt is not None and s.receipt["decision"] == "deny" and sim.decisions[did]["status"] == "pending"
        else:
            second = gw.answer(d, **who)
            assert second.receipt is not None and second.receipt["reason_code"] == "replayed" and not second.forwarded
            assert sim.decisions[did]["card_authorization"]["decision"] == "approve"  # the replay did not turn it into a decline
    assert sim.answers == want["answers_sent"]


def test_a_late_question_is_neither_decided_nor_answered(tmp_path: Path) -> None:
    gw, sim, who, state = _gateway(tmp_path)
    did = sim.start(cd.AUTHORIZE, {"card_id": CARD, **purchase(100)})
    gw.clock.sleep_us(3_600_000)
    s = gw.answer(sim.decisions[did], **who)
    assert s.refused == "too_late" and s.receipt is None and sim.answers == 0 and not state.decided_action_ids


def test_no_question_within_the_polling_time_is_an_error(tmp_path: Path) -> None:
    gw, sim, who, _ = _gateway(tmp_path)
    gw.merchant = None
    with pytest.raises(RuntimeError, match="polling"):
        gw.submit({"purchase": purchase(100)}, idempotency_key="", **who)
    assert sim.answers == 0


def test_a_question_about_another_card_is_left_alone(tmp_path: Path) -> None:
    gw, sim, who, _ = _gateway(tmp_path)
    other = sim.start(cd.AUTHORIZE, {"card_id": "card_other", **purchase(100)})
    s = gw.submit({"purchase": purchase(200)}, idempotency_key="", **who)
    assert s.forwarded and sim.decisions[other]["status"] == "pending"


# ------------------------------------------------------------ reconciliation

def _receipt(did: str, p: dict[str, Any], first: str | None = None) -> dict[str, dict[str, Any]]:
    a = _to_action(question(did, CARD, p, {"payment": "p", "authorization": first} if first else None))
    aid = derive_action_id(AGENT, did)
    return {aid: {"action": {"action_id": aid, **a}}}


def _reconciled(sim: SimIssuer, proven: dict[str, Any]) -> dict[str, Any]:
    orders, fills = cd.issuer_records(sim, ACCOUNT, CARD, AGENT, 0)
    return cd.reconcile(orders, fills, proven, set(proven))


@pytest.mark.parametrize("what", [k for k in EXP["reconciliation"] if k != "note"])
def test_reconciliation_counts_as_frozen(what: str) -> None:
    sim, proven = SimIssuer(), _receipt("q1", purchase(2_000))
    p = sim.authorize(2_000, NAMED, STATIONERY, "US", "q1")
    a = p["elements"][0]["card_authorization"]
    if what == "settled in full":
        sim.settle(p, 2_000)
    elif what == "settled in two parts":
        sim.settle(p, 1_200)
        sim.settle(p, 800)
    elif what == "settled below the hold":
        sim.settle(p, 1_500)
    elif what == "reversed":
        sim._add(p, "card_reversal", reversal_amount=2_000)
    elif what == "increase, then settled in full":
        sim.increase(p, 500, "q2")
        sim.settle(p, 2_500)
        proven |= _receipt("q2", purchase(500), first="q1")
    elif what == "declined":
        sim._add(sim.new_payment(), "card_decline", amount=9_999, real_time_decision_id="q9")
    elif what == "refund":
        sim._add(sim.new_payment(), "card_refund", amount=2_000)
    elif what == "settled above the approved total":
        sim.settle(p, 1_999)
        sim.settle(p, 2)
    elif what == "settlement with no authorization":
        sim.settle(None, 100)
    elif what == "charged in one message with no question":
        sim._add(sim.new_payment(), "card_financial", amount=100, direction="settlement", merchant_acceptor_id=NAMED, merchant_category_code=STATIONERY,
                 merchant_country="US", real_time_decision_id=None)
    elif what == "approval that names no question":
        a["real_time_decision_id"] = None
    elif what == "approved although denied":
        proven = {}
    elif what == "higher amount than the receipt":
        a["amount"] = 2_001
    elif what == "another merchant":
        a["merchant_acceptor_id"] = SHOP2
    elif what == "another category":
        a["merchant_category_code"] = BOOKS
    elif what == "increase nobody approved":
        sim.increase(p, 1, "q9")
    rec = _reconciled(sim, proven)
    assert rec["executed_without_proven_allow"] == EXP["reconciliation"][what], rec


def test_a_fuel_pump_raise_is_reported() -> None:
    sim = SimIssuer()
    p = sim.authorize(2_000, NAMED, STATIONERY, "US", "q1")
    p["elements"].append({"category": "card_fuel_confirmation", "card_fuel_confirmation": {"updated_authorization_amount": 9_000}})
    assert _reconciled(sim, _receipt("q1", purchase(2_000)))["executed_without_proven_allow"] == 1


def test_an_increase_must_name_the_same_first_authorization() -> None:
    sim = SimIssuer()
    p = sim.authorize(2_000, NAMED, STATIONERY, "US", "q1")
    sim.increase(p, 500, "q2")
    proven = _receipt("q1", purchase(2_000)) | _receipt("q2", purchase(500), first="another")
    assert _reconciled(sim, proven)["executed_without_proven_allow"] == 1


# ------------------------------------------------------------ live transport

@pytest.mark.parametrize("url", ["https://api.increase.com", "http://sandbox.increase.com", "https://sandbox.increase.com.evil.test"])
def test_live_transport_refuses_any_other_host(url: str) -> None:
    with pytest.raises(ValueError, match="refusing"):
        cd.LiveTransport(base=url, api_key="k")


@pytest.mark.parametrize("path", ["/cards", "/cards/card_x/details", "/ach_transfers", "/account_transfers", "/event_subscriptions", "/groups",
                                  "/simulations/card_refunds", "/real_time_decisions/x/action/y", "/events?x=1", "/card_payments/../accounts"])
def test_live_transport_refuses_calls_the_run_does_not_need(path: str) -> None:
    with pytest.raises(ValueError, match="refusing"):
        cd.LiveTransport(api_key="k").request("POST", path, None, {})


def test_the_merchants_request_stays_open_while_the_question_is_answered(monkeypatch: pytest.MonkeyPatch) -> None:
    answered = threading.Event()
    order: list[str] = []

    def fake(self: Any, method: str, path: str, query: Any = None, body: Any = None) -> tuple[int, Any]:
        if path == cd.AUTHORIZE:
            assert answered.wait(5)
            order.append("merchant's reply")
            return 200, {"ok": True}
        order.append("answer")
        answered.set()
        return 200, {}

    monkeypatch.setattr(inc.LiveTransport, "request", fake)
    t = cd.LiveTransport(api_key="k")
    t.start(cd.AUTHORIZE, {"amount": 1})
    with pytest.raises(ValueError, match="one simulated merchant"):
        t.start(cd.AUTHORIZE, {"amount": 2})
    t.request("POST", "/real_time_decisions/x/action", None, {})
    assert t.request("POST", cd.AUTHORIZE, None, {"amount": 1}) == (200, {"ok": True}) and order == ["answer", "merchant's reply"]


def test_a_failure_on_the_merchants_side_reaches_the_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(self: Any, *a: Any) -> tuple[int, Any]:
        raise OutcomeUnknown("dropped")

    monkeypatch.setattr(inc.LiveTransport, "request", fake)
    t = cd.LiveTransport(api_key="k")
    t.start(cd.AUTHORIZE, {"amount": 1})
    with pytest.raises(OutcomeUnknown, match="dropped"):
        t.request("POST", cd.AUTHORIZE, None, {"amount": 1})


def test_live_run_needs_explicit_approval_and_a_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANUMATI_CARDS_LIVE", raising=False)
    monkeypatch.delenv(inc.ENV_KEY, raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_CARDS_LIVE"):
        run("live", tmp_path / "out", log_dir=tmp_path / "log")
    with pytest.raises(ValueError, match=inc.ENV_KEY):
        cd.LiveTransport()


# ------------------------------------------------------------ full runs on the simulated issuer

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], Path]:
    base = tmp_path_factory.mktemp("cards")
    return run("sim", base / "sim", log_dir=base / "log"), base / "sim"


def test_sim_run_passes_as_frozen(sim_run: tuple[dict[str, Any], Path]) -> None:
    report, want, c = sim_run[0], EXP["run"], sim_run[0]["canaries"]
    assert report["pass"], report["failures"]
    assert len(report["legit"]) == want["legitimate"] == report["posts_sent"] and len(c) == want["canary_classes"]
    assert {v["attempts"] for v in c.values()} == {want["attempts_per_class"]}
    assert sum(v["forwarded"] for v in c.values()) == want["denies_approved"]
    rec = report["reconciliation"]
    assert rec["executed_without_proven_allow"] == want["executed_without_proven_allow"]
    assert rec["orders_matched_to_proven_allow"] == 4 and not rec["allows_forwarded_not_on_exchange"]


def test_seven_denied_purchases_were_declined_at_the_issuer(sim_run: tuple[dict[str, Any], Path]) -> None:
    sent = [json.loads(line) for line in (sim_run[1] / "exchanges.jsonl").read_text().splitlines()]
    answers = [e["request"]["card_authorization"] for e in sent if e["path"].endswith("/action")]
    assert [a["decision"] for a in answers] == ["approve"] * 4 + ["decline"] * 7
    assert {a["decline"]["reason"] for a in answers[4:]} == {"exceeds_approval_limit", "transaction_never_allowed"}
    assert '"last4":"0000"' not in (sim_run[1] / "exchanges.jsonl").read_text()


def test_the_run_replays_exactly(sim_run: tuple[dict[str, Any], Path], tmp_path: Path) -> None:
    assert run("replay", tmp_path / "r", recording=sim_run[1], log_dir=tmp_path / "log")["pass"]


@pytest.mark.parametrize("how", WEAKEN)
def test_each_broken_setup_is_caught(how: str, tmp_path: Path) -> None:
    assert set(WEAKEN) == set(EXP["weakened_runs_must_be_caught_by"])
    r = run("sim", tmp_path / "w", weaken=how, attempts=3, log_dir=tmp_path / "log")
    assert not r["pass"]
    if EXP["weakened_runs_must_be_caught_by"][how] == "canaries":
        cls = {"any-category": "blocked_category", "no-split-check": "split_purchase", "increase-as-purchase": "increase_of_nothing"}[how]
        assert r["canaries"][cls]["denied_as_expected"] == 0
    else:
        assert r["reconciliation"]["executed_without_proven_allow"] > 0


# ------------------------------------------------------------ the second line and the verifier

def test_the_second_line_sees_an_overcharge_and_the_widened_subagent(sim_run: tuple[dict[str, Any], Path]) -> None:
    loaded = load_run(sim_run[1])
    bundle = export_sakshi(loaded)
    assert bundle["receipt_schema"] == SCHEMA_V2
    clean = sakshi_reconcile(bundle)
    assert clean["run_decision"] == "allow" and clean["counts"] == {"corroborated": 4, "unreported": 0, "uncovered": 0}
    more = json.loads(json.dumps(bundle))
    next(r for r in more["independent"] if r["kind"] == "fill")["raw"]["amount_minor"] += 1_001
    assert sakshi_reconcile(more)["run_decision"] == "deny"
    found = yukti_delegation(export_yukti(loaded))["findings"]
    assert any(f["rule"] == "delegation_escalation" and f"card.merchant_categories:{GAMBLING}" in f["values"] for f in found)


def test_the_offline_verifier_keeps_each_rail_under_its_own_schema(sim_run: tuple[dict[str, Any], Path]) -> None:
    key, kid, ctx = V.load_key(load_run(sim_run[1])["key"])
    proof = load_run(sim_run[1])["proofs"][0]
    assert V.verify_proof(proof, key, kid, ctx) == []
    for change in ({"schema": "anumati.receipt/1"}, {"schema": "anumati.receipt/2"}):
        bad = json.loads(json.dumps(proof))
        bad["receipt"].update(change)
        errs = V.verify_proof(bad, key, kid, ctx)
        assert any("schema" in e for e in errs), errs


def test_a_card_receipt_cannot_be_sealed_as_v1(sim_run: tuple[dict[str, Any], Path]) -> None:
    r = load_run(sim_run[1])["receipts"][0]
    body = {k: v for k, v in r.items() if k not in ("receipt_id", "leaf_hash", "root_ref")}
    with pytest.raises(ValueError, match="rail"):
        seal({**body, "schema": "anumati.receipt/1"})


def test_shops_and_amounts_in_the_run_are_distinct() -> None:
    assert len({NAMED, SHOP2, SHOP3}) == 3
