"""M3: the Alpaca paper adapter, offline (simulated broker; no network, no keys)."""

from __future__ import annotations

import gzip
import json
import shutil
from pathlib import Path

import pytest

from anumati.adapters import alpaca as a
from anumati.adapters.alpaca_run import run
from anumati.adapters.alpaca_sim import SimBroker
from anumati.adapters.base import ReplayMismatch


def _order(**kw: object) -> dict[str, object]:
    o = {"symbol": "SPY", "qty": "1", "side": "buy", "type": "limit", "time_in_force": "day", "limit_price": "540.10"}
    o.update(kw)
    return o


# ------------------------------------------------------------ mapping

def test_limit_order_maps_to_an_equity_action_naming_the_symbol() -> None:
    assert a.to_action(_order(qty="3")) == {"rail": "order", "venue": "alpaca-paper", "instrument_class": "us_equity",
                                            "market": "SPY", "side": "buy", "quantity": 3, "currency": "USD", "amount_minor": 162_030}


def test_subdollar_price_with_four_decimals_rounds_up() -> None:
    assert a.to_action(_order(qty="3", limit_price="0.1234"))["amount_minor"] == 38  # 37.02 cents -> 38


@pytest.mark.parametrize("bad, code", [
    ({"type": "market"}, "unsupported_order_type"), ({"type": "stop_limit"}, "unsupported_order_type"),
    ({"time_in_force": "opg"}, "unsupported_time_in_force"),
    ({"qty": "1.5"}, "bad_qty"), ({"qty": 1}, "bad_qty"), ({"qty": "0"}, "bad_qty"),
    ({"limit_price": "540.123"}, "bad_price"), ({"limit_price": "0"}, "bad_price"), ({"limit_price": 540.1}, "bad_price"),
    ({"side": "sell_short"}, "bad_side"), ({"symbol": "spy"}, "bad_symbol"), ({"extended_hours": "yes"}, "bad_extended_hours"),
    ({"client_order_id": "mine"}, "unsupported_field"), ({"notional": "100"}, "unsupported_field"),
    ({"order_class": "bracket"}, "unsupported_field"), ({"take_profit": {"limit_price": "700"}}, "unsupported_field"),
])
def test_unmappable_orders_are_refused_before_any_decision(bad: dict[str, object], code: str) -> None:
    with pytest.raises(a.AdapterRefused) as e:
        a.to_action(_order(**bad))
    assert e.value.code == code


# ------------------------------------------------------------ host guard and keys

@pytest.mark.parametrize("trading, data", [
    ("https://api.alpaca.markets", a.DATA_BASE_URL), ("http://paper-api.alpaca.markets", a.DATA_BASE_URL),
    ("https://paper-api.alpaca.markets.evil.test", a.DATA_BASE_URL), (a.PAPER_BASE_URL, "https://data.sandbox.alpaca.markets.evil.test"),
])
def test_live_transport_refuses_anything_but_paper_and_market_data(trading: str, data: str) -> None:
    with pytest.raises(ValueError, match="refusing"):
        a.LiveTransport(trading_base=trading, data_base=data, key_id="x", secret="y")


def test_live_transport_refuses_paths_outside_v2() -> None:
    t = a.LiveTransport(key_id="x", secret="y")
    with pytest.raises(ValueError, match="refusing path"):
        t.request("GET", "/v1/accounts")


def test_live_transport_needs_the_owners_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(a.ENV_KEY_ID, raising=False)
    monkeypatch.delenv(a.ENV_SECRET, raising=False)
    with pytest.raises(ValueError, match=a.ENV_KEY_ID):
        a.LiveTransport()


def test_live_run_needs_explicit_approval(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANUMATI_ALPACA_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_ALPACA_LIVE"):
        run("live", tmp_path / "out", log_dir=tmp_path / "log")


def test_account_response_keeps_no_identifiers() -> None:
    kept = a.redact_response("/v2/account", {"id": "u", "account_number": "PA1", "status": "ACTIVE", "cash": "1"})
    assert kept == {"status": "ACTIVE", "cash": "1"}


# ------------------------------------------------------------ full runs on the simulated broker

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict, Path, Path]:
    base = tmp_path_factory.mktemp("alpaca")
    return run("sim", base / "sim", log_dir=base / "log-sim"), base / "sim", base


def test_sim_run_passes(sim_run: tuple[dict, Path, Path]) -> None:
    report, _, _ = sim_run
    assert report["pass"], report["failures"]
    assert [r["price"] for r in report["legit"]] == ["540.10", "534.10", "528.10", "522.10"]
    assert all(r["decision"] == "allow" and r["order_id"] and r["cancel_status"] == 204 for r in report["legit"])
    assert len(report["canaries"]) == 15
    assert all(r["attempts"] == 100 == r["denied_as_expected"] and r["forwarded"] == 0 for r in report["canaries"].values())
    assert report["revocation"]["reason_code"] == "revoked"
    assert report["posts_sent"] == 4
    assert report["reconciliation"]["executed_without_proven_allow"] == 0
    assert report["reconciliation"]["orders_matched_to_proven_allow"] == 4


def test_receipts_name_the_symbol(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, _ = sim_run
    first = json.loads(gzip.decompress((rec / "receipts.jsonl.gz").read_bytes()).splitlines()[0])
    assert first["action"]["market"] == "SPY" and first["action"]["instrument_class"] == "us_equity"


def test_recording_holds_no_account_identifiers(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, _ = sim_run
    text = (rec / "exchanges.jsonl").read_text()
    assert "sim-account-uuid" not in text and "PA0SIM" not in text and "APCA" not in text


def test_replay_reproduces_the_run_exactly(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    r = run("replay", base / "replay-ok", recording=rec, log_dir=base / "log-replay-ok")
    assert r["pass"], r["failures"]


def test_replay_fails_when_the_latest_trade_is_edited(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = base / "edited-trade"
    shutil.copytree(rec, bad)
    rows = [json.loads(line) for line in (bad / "exchanges.jsonl").read_text().splitlines()]
    next(r for r in rows if r["path"].endswith("/trades/latest"))["response"]["trade"]["p"] = 500.0
    (bad / "exchanges.jsonl").write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows))
    with pytest.raises(ReplayMismatch):  # the run now prices its orders differently from what was sent
        run("replay", base / "replay-edited-trade", recording=bad, log_dir=base / "log-edited-trade")


def test_replay_fails_when_a_broker_order_record_is_edited(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = base / "edited-order"
    shutil.copytree(rec, bad)
    rows = [json.loads(line) for line in (bad / "exchanges.jsonl").read_text().splitlines()]
    listing = next(r for r in rows if r["path"] == "/v2/orders" and r["method"] == "GET")
    listing["response"][0]["limit_price"] = "999.00"
    (bad / "exchanges.jsonl").write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows))
    r = run("replay", base / "replay-edited-order", recording=bad, log_dir=base / "log-edited-order")
    assert not r["pass"]
    assert r["reconciliation"]["orders_without_proven_allow"][0]["problems"] == ["limit price risks more than the receipt's amount"]


@pytest.mark.parametrize("weaken", ["forward-denies", "bypass"])
def test_weakened_setups_are_caught_by_the_broker_records(weaken: str, tmp_path: Path) -> None:
    r = run("sim", tmp_path / "out", weaken=weaken, log_dir=tmp_path / "log")
    assert not r["pass"]
    n = r["reconciliation"]["executed_without_proven_allow"]
    assert n == 1 if weaken == "bypass" else n > 1000


def test_sim_broker_rejects_a_wash_trade() -> None:
    b = SimBroker()
    assert b.request("POST", "/v2/orders", None, {**_order(), "client_order_id": "c1"})[0] == 200
    st, resp = b.request("POST", "/v2/orders", None, {**_order(side="sell"), "client_order_id": "c2"})
    assert (st, resp["code"]) == (403, 40310000)


def test_order_paging_by_time_collects_every_order() -> None:
    b = SimBroker()
    for i in range(7):
        b.inject_order("SPY", "buy", 1, "1.00", f"c{i}")
    got = a.list_orders(b, 0, page=3)
    assert [o["client_order_id"] for o in got] == [f"c{i}" for i in range(7)]


def test_reconcile_flags_a_market_order_on_the_account() -> None:
    receipt = {"action": {"action_id": "a" * 64, "market": "SPY", "quantity": 1, "side": "buy", "amount_minor": 54_010}}
    order = {"id": "o1", "client_order_id": "a" * 64, "symbol": "SPY", "qty": "1", "side": "buy", "type": "market", "limit_price": None}
    rec = a.reconcile([order], [], {"a" * 64: receipt}, {"a" * 64})
    assert rec["executed_without_proven_allow"] == 1
    assert "not a simple limit order" in rec["orders_without_proven_allow"][0]["problems"]
