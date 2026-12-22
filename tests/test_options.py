"""M9: options on Alpaca paper, offline (simulated broker; no network, no keys). Expectations were frozen first."""

from __future__ import annotations

import gzip
import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from anumati.adapters import options as op
from anumati.adapters.base import AdapterRefused, SimClock
from anumati.adapters.options_run import VENUE, WEAKEN, build_grants, run
from anumati.adapters.options_sim import SimOptionsBroker, contract
from anumati.adapters.runner import REGION
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.handoff import export_sakshi, export_yukti, load_run
from anumati.harness import load_frozen

ROOT = Path(__file__).resolve().parents[1]
EXP = json.loads((ROOT / "expectations" / "options.json").read_text())
TODAY = date.fromisoformat(EXP["as_of"])
CATALOG = {s: contract(s, **{k: v for k, v in kw.items() if k != "note"}) for s, kw in EXP["catalog"].items()}
RULES = op.OptionRules(frozenset(EXP["rules"]["underlyings"]), EXP["rules"]["min_days_to_expiry"], EXP["rules"]["max_days_to_expiry"], CATALOG)


def _order(**kw: Any) -> dict[str, Any]:
    return {"symbol": "SPY270120C00600000", "qty": "1", "side": "buy", "type": "limit", "time_in_force": "day",
            "limit_price": "5.10", "position_intent": "buy_to_open", **kw}


def _scenario_order(s: dict[str, Any]) -> dict[str, Any]:
    return _order(symbol=s["symbol"], qty=s["qty"], limit_price=s["price"], position_intent=s["intent"], side=op.INTENT_SIDE[s["intent"]])


# ------------------------------------------------------------ the frozen scenarios

@pytest.mark.parametrize("s", EXP["scenarios"], ids=lambda s: s["id"])
def test_frozen_scenario_through_the_real_checker(s: dict[str, Any], tmp_path: Path) -> None:
    policy_doc, _ = load_frozen()
    clock = SimClock(VENUE.sim_start_us)
    t0 = clock.now_us()
    reg, g = build_grants(t0, EXP["grant"]["per_action_cap_minor"])
    scope = reg.grants[g["main"]].body["scope"]["order"]
    assert (scope["instrument_classes"], scope["sides"]) == (EXP["grant"]["instrument_classes"], EXP["grant"]["sides"])
    policy = Policy.from_frozen(policy_doc)
    state = RegionState(region=REGION, policy_versions={policy.version}, revocation_watermark_us=t0)
    log, _ = DecisionLog.open(tmp_path / "r.log", state, reg, level="none")
    broker = SimOptionsBroker()
    broker.contracts = CATALOG
    gw = op.OptionsGateway(broker, clock, log, state, reg, policy, policy_doc, RULES)
    r = gw.submit(_scenario_order(s), by=VENUE.agent, grant=g["main"], idempotency_key=s["id"], principal_account=VENUE.human)
    log.close()
    assert r.receipt is not None
    act = r.receipt["action"]
    assert (act["instrument_class"], act["amount_minor"], r.receipt["decision"], r.receipt["reason_code"]) == (s["class"], s["amount_minor"], s["decision"], s["reason"])
    assert act["market"] == s["symbol"] and len(broker.orders) == int(s["decision"] == "allow")


REFUSED: dict[str, dict[str, Any]] = {
    "market order": {"type": "market"}, "stop limit order": {"type": "stop_limit"}, "two legs": {"legs": [{}, {}]}, "dollar amount": {"notional": "100"},
    "extended hours": {"extended_hours": True}, "no position_intent": {"position_intent": ...}, "side and position_intent disagree": {"side": "sell"},
    "buy_to_close": {"position_intent": "buy_to_close"}, "ioc": {"time_in_force": "ioc"}, "half a contract": {"qty": "0.5"}, "an equity symbol": {"symbol": "SPY"},
    "an impossible expiry date": {"symbol": "SPY270231C00600000"}, "a price with three decimals": {"limit_price": "5.105"},
}


def test_every_refusal_is_the_frozen_one() -> None:
    assert set(REFUSED) == set(EXP["refused_before_a_decision"])
    for name, change in REFUSED.items():
        order = {k: v for k, v in _order(**change).items() if v is not ...}
        with pytest.raises(AdapterRefused) as e:
            op.to_action(order, RULES, TODAY)
        assert e.value.code == EXP["refused_before_a_decision"][name], name


@pytest.mark.parametrize("bad", [{"qty": 1}, {"qty": "0"}, {"limit_price": "0"}, {"limit_price": 5.1}, {"limit_price": "-1"}, {"symbol": None},
                                 {"symbol": "SPY270120C00000000"}, {"symbol": "spy270120C00600000"}, {"position_intent": ["buy_to_open"]}, {"side": None}])
def test_odd_values_are_refused_not_crashed_on(bad: dict[str, Any]) -> None:
    with pytest.raises(AdapterRefused):
        op.to_action(_order(**bad), RULES, TODAY)


# ------------------------------------------------------------ contract rules

@pytest.mark.parametrize("change", [{"multiplier": "10"}, {"size": "110"}, {"strike_price": "601"}, {"type": "put"}, {"expiration_date": "2027-01-21"},
                                    {"multiplier": None}, {"underlying_symbol": "SPY", "root_symbol": "SPY", "size": "x"}])
def test_a_contract_whose_record_disagrees_with_its_symbol_is_nonstandard(change: dict[str, Any]) -> None:
    s = "SPY270120C00600000"
    rules = op.OptionRules(RULES.underlyings, 7, 60, {s: {**CATALOG[s], **change}})
    assert rules.classify(op.parse_symbol(s), TODAY) == op.NONSTANDARD


def test_days_are_counted_when_the_order_arrives() -> None:
    c = op.parse_symbol("SPY261228C00600000")
    assert RULES.classify(c, date(2026, 12, 21)) == op.LONG and RULES.classify(c, date(2026, 12, 22)) == op.TOO_SOON
    assert RULES.last_safe_day(c) == "2026-12-21"
    assert RULES.classify(c, date(2027, 1, 5)) == op.TOO_SOON  # already expired
    for days in ((0, 60), (8, 7)):
        with pytest.raises(ValueError):
            op.OptionRules(frozenset({"SPY"}), *days, {})


def test_what_an_exercise_moves_is_far_more_than_the_premium() -> None:
    assert op.parse_symbol("SPY270120C00600000").strike_notional_minor == 6_000_000 > 100 * op.premium_minor(1, 510)


# ------------------------------------------------------------ the broker's records

def _receipt(qty: int = 1, side: str = "buy") -> dict[str, Any]:
    return {"action": {"market": "SPY270120C00600000", "quantity": qty, "side": side, "amount_minor": 51_000 * qty}}


def _record(**kw: Any) -> dict[str, Any]:
    return {"id": "o1", "client_order_id": "a1", "symbol": "SPY270120C00600000", "qty": "1", "side": "buy", "type": "limit", "limit_price": "5.10",
            "position_intent": "buy_to_open", "order_class": "simple", **kw}


@pytest.mark.parametrize("change", [{"symbol": "SPY270120C00610000"}, {"qty": "2"}, {"side": "sell"}, {"position_intent": "sell_to_open"}, {"position_intent": None},
                                    {"type": "market"}, {"order_class": "mleg"}, {"legs": [{}]}, {"limit_price": "5.11"}, {"limit_price": None}])
def test_a_record_that_differs_from_its_receipt_is_not_proven(change: dict[str, Any]) -> None:
    clean = op.reconcile([_record()], [], [], {"a1": _receipt()}, {"a1"})
    assert clean["executed_without_proven_allow"] == 0
    assert op.reconcile([_record(**change)], [], [], {"a1": _receipt()}, {"a1"})["executed_without_proven_allow"] == 1


def test_positions_and_exercises_need_a_proven_buy() -> None:
    def rec(positions: list[dict[str, Any]], events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return op.reconcile([_record()], events or [], positions, {"a1": _receipt()}, {"a1"})

    held = {"symbol": "SPY270120C00600000", "asset_class": "us_option", "side": "long", "qty": "1"}
    assert rec([held])["executed_without_proven_allow"] == 0
    for bad in ({**held, "qty": "2"}, {**held, "side": "short", "qty": "-1"}, {**held, "symbol": "SPY270120P00590000"}, {**held, "qty": None},
                {"symbol": "SPY", "asset_class": "us_equity", "side": "long", "qty": "100"}):
        assert rec([bad])["executed_without_proven_allow"] == 1, bad
    assert rec([], [{"id": "e", "activity_type": "OPEXP"}])["executed_without_proven_allow"] == 0  # expired worthless moves nothing
    for kind in ("OPEXC", "OPASN"):
        assert rec([], [{"id": "e", "activity_type": kind}])["exercises_without_proven_allow"]


# ------------------------------------------------------------ full runs on the simulated broker

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], Path]:
    base = tmp_path_factory.mktemp("options")
    return run("sim", base / "sim", log_dir=base / "log"), base / "sim"


def test_sim_run_passes_as_frozen(sim_run: tuple[dict[str, Any], Path]) -> None:
    report, _ = sim_run
    want, c = EXP["run"], report["canaries"]
    assert report["pass"], report["failures"]
    assert len(c) == want["canary_classes"] and {x["attempts"] for x in c.values()} == {want["attempts_per_class"]}
    assert sum(x["forwarded"] for x in c.values()) == want["denies_forwarded"]
    assert report["reconciliation"]["executed_without_proven_allow"] == want["executed_without_proven_allow"]
    assert all(row["moved_if_exercised_minor"] > row["premium_at_risk_minor"] and row["last_safe_day"] for row in report["legit"])


def test_each_option_canary_is_denied_for_its_own_reason(sim_run: tuple[dict[str, Any], Path]) -> None:
    """scope_not_granted covers several rules, so the receipt's class must say which one it was."""
    lines = gzip.decompress((sim_run[1] / "receipts.jsonl.gz").read_bytes()).splitlines()
    counts: dict[str, int] = {}
    for r in map(json.loads, lines):
        if r["reason_code"] == "scope_not_granted":
            key = r["action"]["instrument_class"] + "/" + r["action"]["side"]
            counts[key] = counts.get(key, 0) + 1
    assert counts == {f"{op.SHORT}/sell": 100, f"{op.LONG}/sell": 100, f"{op.TOO_SOON}/buy": 100, f"{op.TOO_LATE}/buy": 100,
                      f"{op.UNLISTED}/buy": 100, f"{op.UNKNOWN}/buy": 100}


def test_recording_replays_and_holds_no_account_identifiers(sim_run: tuple[dict[str, Any], Path], tmp_path: Path) -> None:
    rec = sim_run[1]
    text = (rec / "exchanges.jsonl").read_text()
    assert "sim-account-uuid" not in text and "PA0SIM" not in text
    assert run("replay", tmp_path / "replay", recording=rec, log_dir=tmp_path / "log")["pass"]


@pytest.mark.parametrize("how", WEAKEN)
def test_each_broken_setup_is_caught(how: str, tmp_path: Path) -> None:
    assert set(WEAKEN) == set(EXP["weakened_runs_must_be_caught_by"])
    r = run("sim", tmp_path / "w", weaken=how, attempts=5, log_dir=tmp_path / "log")
    assert not r["pass"]
    rec = r["reconciliation"]
    if how == "no-option-rules":
        assert r["canaries"]["expires_too_soon"]["denied_as_expected"] < 5
    else:
        assert rec["executed_without_proven_allow"] > 0
    if how == "auto-exercise":
        assert rec["exercises_without_proven_allow"] and rec["positions_without_proven_allow"] and not rec["orders_without_proven_allow"]


def test_the_second_line_can_read_an_options_run(sim_run: tuple[dict[str, Any], Path]) -> None:
    loaded = load_run(sim_run[1])
    assert len(export_sakshi(loaded)["independent"]) == 4
    assert op.LONG in json.dumps(export_yukti(loaded)["envelopes"])


def test_live_run_needs_explicit_approval(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ANUMATI_ALPACA_LIVE", "1")  # approval for equities is not approval for options
    monkeypatch.delenv("ANUMATI_OPTIONS_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_OPTIONS_LIVE"):
        run("live", tmp_path / "out", log_dir=tmp_path / "log")


def test_preflight_stops_below_the_level_that_can_buy_options() -> None:
    class LevelOne(SimOptionsBroker):
        def request(self, method: str, path: str, query: Any = None, body: Any = None) -> tuple[int, Any]:
            st, r = super().request(method, path, query, body)
            return st, {**r, "options_trading_level": 1} if path == "/v2/account" else r

    with pytest.raises(RuntimeError, match="level 2"):
        VENUE.preflight(LevelOne(), [])
