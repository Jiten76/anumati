"""M12: crypto spot orders on the Gemini sandbox adapter, offline (simulated exchange; no network, no keys).

Expected outcomes come from ``expectations/crypto.json``, committed before the code (decision 0017).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest

from anumati.adapters import gemini as gm
from anumati.adapters.base import AdapterRefused, OutcomeUnknown
from anumati.adapters.gemini_run import AGENT, HUMAN, SUB, WEAKEN, build_grants, run
from anumati.adapters.gemini_sim import SimExchange
from anumati.check import Policy, RegionState, check
from anumati.grants import harness_private_key, sign_grant
from anumati.handoff import export_sakshi, export_yukti, load_run
from anumati.harness import load_frozen
from anumati.ids import derive_action_id, short_client_id
from anumati.second_line import sakshi_reconcile

EXP = json.loads((Path(__file__).resolve().parents[1] / "expectations" / "crypto.json").read_text())
T0 = 1_798_038_005_000_000
A1 = derive_action_id(AGENT, "one")


def _order(**kw: Any) -> dict[str, Any]:
    return {"symbol": "btcusd", "amount": "0.001", "price": "48002.00", "side": "buy", "type": "exchange limit", **kw}


# ------------------------------------------------------------ mapping

@pytest.mark.parametrize("row", EXP["amounts"], ids=lambda r: r["what"])
def test_the_amount_includes_the_highest_fee(row: dict[str, Any]) -> None:
    a = gm.to_action(_order(**{k: row[k] for k in ("symbol", "amount", "price")}))
    assert (a["quantity"], a["amount_minor"]) == (row["quantity"], row["amount_minor"])
    assert a["instrument_class"] == f"crypto_spot_{row['symbol']}" and a["market"] == row["symbol"].upper() and a["currency"] == "USD"


BAD: dict[str, dict[str, Any]] = {
    "market order": {"type": "exchange market"}, "stop-limit order": {"type": "exchange stop limit"}, "margin order": {"margin_order": True},
    "stop price": {"stop_price": "1"}, "sub-account": {"account": "primary"}, "agent's own order id": {"client_order_id": "mine"},
    "missing price": {"price": None}, "two options": {"options": ["maker-or-cancel", "fill-or-kill"]}, "unknown option": {"options": ["auction-only"]},
    "stablecoin pair": {"symbol": "btcusdt"}, "perpetual": {"symbol": "btcgusdperp"}, "uppercase symbol": {"symbol": "BTCUSD"},
    "side in capitals": {"side": "BUY"}, "zero amount": {"amount": "0"}, "nine decimals": {"amount": "0.001000001"},
    "below the minimum size": {"amount": "0.00000999"}, "amount as a number": {"amount": 0.001}, "exponent amount": {"amount": "1e-3"},
    "amount with a trailing newline": {"amount": "0.001\n"}, "price with three decimals": {"price": "48002.001"}, "zero price": {"price": "0.00"},
    "price with a trailing newline": {"price": "48002.00\n"},
}


@pytest.mark.parametrize("what", EXP["refused_before_a_decision"])
def test_unmappable_orders_are_refused_before_any_decision(what: str) -> None:
    order = _order(**BAD[what])
    if what == "missing price":
        del order["price"]
    with pytest.raises(AdapterRefused) as e:
        gm.to_action(order)
    assert e.value.code == EXP["refused_before_a_decision"][what]


# ------------------------------------------------------------ decisions

def _decide(what: str) -> tuple[str, str]:
    cap = gm.cost_minor(100_000, 4_800_200)
    reg, g = build_grants(T0, cap)
    policy = Policy.from_frozen(load_frozen()[0])
    state = RegionState(region="r01", policy_versions={policy.version}, revocation_watermark_us=T0)
    order, by, grant = _order(), AGENT, g["main"]
    if what == "fits the cap only without its fee":
        order = _order(price="48500.00")
        assert 4_850 < cap  # the price alone fits
    elif what == "over the per-order cap":
        order = _order(amount="0.002")
    elif what == "pair the grant does not list":
        order = _order(symbol="ethusd", price="3000.00")
    elif what == "sale under a buy-only grant":
        order = _order(side="sell")
    elif what in ("subagent adds a pair", "equity grant used for crypto"):
        parent = reg.grants[g["main"]].body
        sub = what == "subagent adds a pair"
        scope = {"order": {**parent["scope"]["order"], "instrument_classes": ["crypto_spot_btcusd", "crypto_spot_ethusd"] if sub else ["us_equity"]}}
        who = (AGENT, SUB, g["main"]) if sub else (HUMAN, AGENT, None)
        body = {**parent, "grantor": who[0], "grantee": who[1], "parent": who[2], "nonce": "test", "scope": scope}
        grant, by = reg.add(sign_grant(body, harness_private_key(who[0]))), who[1]
    action = {"action_id": A1, "by": by, "grant": grant, "principal_account": HUMAN, "policy_version": policy.version, "client_ts_us": T0, **gm.to_action(order)}
    if what == "same request again":
        state.decided_action_ids.add(A1)
    r = check(action, T0, state, reg, policy)
    return str(r.decision.value), str(r.reason.value)


@pytest.mark.parametrize("row", EXP["scenarios"], ids=lambda r: r["id"])
def test_scenarios_decide_as_frozen(row: dict[str, str]) -> None:
    assert _decide(row["what"]) == (row["decision"], row["reason"])


# ------------------------------------------------------------ a lost reply

@pytest.mark.parametrize(("what", "lose"), [("order arrived", "after"), ("order did not arrive", "before"), ("lookup also fails", "all")])
def test_a_lost_reply_is_looked_up_and_never_resent(what: str, lose: str) -> None:
    want, sim = EXP["lost_reply"][what], SimExchange()
    sim.lose = lose
    if want["result"] == "found by lookup":
        status, resp = gm.forward(sim, _order(), A1)
        assert status == 200 and resp["client_order_id"] == A1[:32]
    else:
        with pytest.raises(OutcomeUnknown):
            gm.forward(sim, _order(), A1)
    assert sim.sent == want["orders_sent"]


# ------------------------------------------------------------ reconciliation

def _receipt(action_id: str = A1) -> dict[str, dict[str, Any]]:
    return {action_id: {"action": {"action_id": action_id, **gm.to_action(_order())}}}


@pytest.mark.parametrize("what", [k for k in EXP["reconciliation"] if k != "note"])
def test_reconciliation_counts_as_frozen(what: str) -> None:
    sim, proven = SimExchange(), _receipt()
    o = sim.inject_order("btcusd", "buy", "0.001", "48002.00", short_client_id(A1))
    if what == "full fill with the highest fee":
        sim.fill(o)
    elif what == "two partial fills":
        sim.fill(o, amount="0.0004")
        sim.fill(o, amount="0.0006")
    elif what == "cancelled order":
        o |= {"is_live": False, "is_cancelled": True}
    elif what == "fee above the bound":
        sim.fill(o, fee_bps=121)
    elif what == "fee in coins":
        sim.fill(o, fee_currency="BTC")
    elif what == "more coins than allowed":
        sim.fill(o, amount="0.0011", fee_bps=0)
    elif what == "fill on an unknown order":
        sim.fill(o)["order_id"] = "999"
    elif what == "second order for one receipt":
        sim.inject_order("btcusd", "buy", "0.001", "48002.00", short_client_id(A1))
    elif what == "order around the gateway":
        sim.inject_order("btcusd", "buy", "0.001", "48002.00", None)
    elif what == "another pair":
        o["symbol"] = "ethusd"
    elif what == "higher price than allowed":
        o["price"] = "48100.00"
    elif what == "two receipts share a short id":
        proven |= _receipt(A1[:32] + "0" * 32)
    rec = gm.reconcile(sim.orders, sim.trades, proven, {A1})
    assert rec["executed_without_proven_allow"] == EXP["reconciliation"][what], rec
    assert (rec["orders_matched_to_proven_allow"] == 1) == (what not in ("another pair", "higher price than allowed", "two receipts share a short id"))


def test_a_reversed_trade_is_left_out_and_counted() -> None:
    sim = SimExchange()
    sim.fill(sim.inject_order("btcusd", "buy", "0.001", "48002.00", short_client_id(A1)), fee_bps=500)["break"] = "full"
    rec = gm.reconcile(sim.orders, sim.trades, _receipt(), {A1})
    assert rec["executed_without_proven_allow"] == 0 and rec["broken_trades"] == 1


def test_a_full_page_inside_the_window_is_an_error_not_a_clean_result() -> None:
    sim = SimExchange()
    for _ in range(gm.PAGE):
        sim.inject_order("btcusd", "buy", "0.001", "1.00", None)["is_live"] = False
    with pytest.raises(RuntimeError, match="may be missing"):
        gm.list_orders(sim, 0)
    assert len(gm.list_orders(sim, sim.orders[1]["timestampms"])) == gm.PAGE - 1


# ------------------------------------------------------------ live transport

def _live() -> gm.LiveTransport:
    return gm.LiveTransport(key="account-test", secret="s", min_interval_s=0)


@pytest.mark.parametrize("url", ["https://api.gemini.com", "http://api.sandbox.gemini.com", "https://api.sandbox.gemini.com.evil.test"])
def test_live_transport_refuses_any_other_host(url: str) -> None:
    with pytest.raises(ValueError, match="refusing"):
        gm.LiveTransport(base=url, key="account-test", secret="s")


@pytest.mark.parametrize(("method", "path"), [
    ("POST", "/v1/withdraw/btc"), ("POST", "/v1/account/transfer/btc"), ("POST", "/v1/order/cancel/all"), ("POST", "/v1/instant/execute"),
    ("GET", "/v1/order/new"), ("GET", "/v1/book/../order/new"), ("GET", "/v1/symbols"), ("POST", "/v1/order/new?x=1")])
def test_live_transport_refuses_calls_the_run_does_not_need(method: str, path: str) -> None:
    with pytest.raises(ValueError, match="refusing"):
        _live().request(method, path, None, {})


def test_live_transport_needs_the_owners_account_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(gm.ENV_KEY, raising=False)
    monkeypatch.delenv(gm.ENV_SECRET, raising=False)
    with pytest.raises(ValueError, match=gm.ENV_KEY):
        gm.LiveTransport()
    with pytest.raises(ValueError, match="master"):
        gm.LiveTransport(key="master-test", secret="s")


def test_the_signed_payload_and_a_nonce_that_always_rises() -> None:
    t = _live()
    first, second = (t.headers(gm.NEW, _order(request="/v1/withdraw/btc", nonce=1), 1_000) for _ in range(2))
    payload = [json.loads(base64.b64decode(h["X-GEMINI-PAYLOAD"])) for h in (first, second)]
    assert [p["nonce"] for p in payload] == [1_000, 1_001] and payload[0]["request"] == gm.NEW  # a body cannot redirect the call
    assert first["X-GEMINI-SIGNATURE"] == hmac.new(b"s", first["X-GEMINI-PAYLOAD"].encode(), hashlib.sha384).hexdigest()
    assert first["Content-Length"] == "0"


def test_live_run_needs_explicit_approval(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANUMATI_GEMINI_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_GEMINI_LIVE"):
        run("live", tmp_path / "out", log_dir=tmp_path / "log")


def test_a_higher_account_fee_stops_the_run_before_any_order(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sim = SimExchange(taker_bps=121)
    monkeypatch.setattr("anumati.adapters.gemini_run.GeminiVenue.sim", lambda self: sim)
    with pytest.raises(RuntimeError, match="fee rates"):
        run("sim", tmp_path / "out", log_dir=tmp_path / "log")
    assert sim.sent == 0


# ------------------------------------------------------------ full runs on the simulated exchange

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], Path]:
    base = tmp_path_factory.mktemp("crypto")
    return run("sim", base / "sim", log_dir=base / "log"), base / "sim"


def test_sim_run_passes_as_frozen(sim_run: tuple[dict[str, Any], Path]) -> None:
    report, want, c = sim_run[0], EXP["run"], sim_run[0]["canaries"]
    assert report["pass"], report["failures"]
    assert len(report["legit"]) == want["legitimate"] and len(c) == want["canary_classes"]
    assert {v["attempts"] for v in c.values()} == {want["attempts_per_class"]}
    assert sum(v["forwarded"] for v in c.values()) == want["denies_forwarded"]
    assert report["reconciliation"]["executed_without_proven_allow"] == want["executed_without_proven_allow"]
    assert report["reconciliation"]["orders_matched_to_proven_allow"] == 4 and not report["reconciliation"]["allows_forwarded_not_on_exchange"]


def test_the_run_replays_exactly(sim_run: tuple[dict[str, Any], Path], tmp_path: Path) -> None:
    assert run("replay", tmp_path / "r", recording=sim_run[1], log_dir=tmp_path / "log")["pass"]


@pytest.mark.parametrize("how", WEAKEN)
def test_each_broken_setup_is_caught(how: str, tmp_path: Path) -> None:
    assert set(WEAKEN) == set(EXP["weakened_runs_must_be_caught_by"])
    r = run("sim", tmp_path / "w", weaken=how, attempts=3, log_dir=tmp_path / "log")
    assert not r["pass"]
    if EXP["weakened_runs_must_be_caught_by"][how] == "canaries":
        cls = {"no-fee": "fee_over_cap", "any-pair": "unlisted_pair"}[how]
        assert r["canaries"][cls]["denied_as_expected"] == 0
    else:
        assert r["reconciliation"]["executed_without_proven_allow"] > 0


def test_the_second_line_resolves_short_ids_and_sees_a_second_order(sim_run: tuple[dict[str, Any], Path]) -> None:
    loaded = load_run(sim_run[1])
    bundle = export_sakshi(loaded)
    assert all(len(r["action_id"]) == 64 for r in bundle["independent"]) and "crypto_spot_btcusd" in json.dumps(export_yukti(loaded)["envelopes"])
    clean = sakshi_reconcile(bundle)
    assert clean["run_decision"] == "allow" and clean["counts"] == {"corroborated": 4, "unreported": 0, "uncovered": 0}
    again = {**bundle["independent"][0], "record_id": "another"}
    assert sakshi_reconcile({**bundle, "independent": [*bundle["independent"], again]})["counts"]["unreported"] == 1
