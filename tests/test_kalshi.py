"""M2: the Kalshi demo adapter, offline (simulated exchange; no network, no keys)."""

from __future__ import annotations

import base64
import gzip
import json
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from anumati.adapters import kalshi as k
from anumati.adapters.kalshi_run import run
from anumati.adapters.kalshi_sim import SimExchange


def _order(**kw: object) -> dict[str, object]:
    o = {"ticker": "SIMEVT-26DEC31-A", "side": "bid", "count": "1.00", "price": "0.0100", "time_in_force": "good_till_canceled",
         "self_trade_prevention_type": "taker_at_cross", "post_only": True}
    o.update(kw)
    return o


# ------------------------------------------------------------ mapping

def test_bid_risk_is_count_times_price() -> None:
    a = k.to_action(_order(count="3", price="0.4500"))
    assert a == {"rail": "order", "venue": "kalshi-demo", "instrument_class": "event_contract", "market": "SIMEVT-26DEC31-A",
                 "side": "buy", "quantity": 3, "currency": "USD", "amount_minor": 135}


def test_ask_risk_is_count_times_one_minus_price() -> None:
    a = k.to_action(_order(side="ask", count="2", price="0.9900"))
    assert (a["side"], a["amount_minor"]) == ("sell", 2)


def test_subpenny_risk_rounds_up() -> None:
    assert k.to_action(_order(count="3", price="0.0150"))["amount_minor"] == 5  # 4.5 cents -> 5


@pytest.mark.parametrize("bad, code", [
    ({"count": "1.50"}, "bad_count"), ({"count": "0"}, "bad_count"), ({"count": 1}, "bad_count"),
    ({"price": "1.0000"}, "bad_price"), ({"price": "0.0000"}, "bad_price"), ({"price": "0.5"}, "bad_price"), ({"price": 0.5}, "bad_price"),
    ({"side": "yes"}, "bad_side"), ({"ticker": "bad ticker"}, "bad_ticker"),
    ({"client_order_id": "mine"}, "unsupported_field"), ({"subaccount": 1}, "unsupported_field"),
    ({"order_group_id": "g"}, "unsupported_field"),
])
def test_unmappable_orders_are_refused_before_any_decision(bad: dict[str, object], code: str) -> None:
    with pytest.raises(k.AdapterRefused) as e:
        k.to_action(_order(**bad))
    assert e.value.code == code


def test_missing_required_field_is_refused() -> None:
    o = _order()
    del o["time_in_force"]
    with pytest.raises(k.AdapterRefused, match="missing_field"):
        k.to_action(o)


# ------------------------------------------------------------ signing and the host guard

def test_ed25519_signature_covers_timestamp_method_and_path_without_query() -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    h = k.auth_headers("kid", key.sign, "GET", "/trade-api/v2/portfolio/orders?limit=5", 1_700_000_000_123)
    assert h["KALSHI-ACCESS-TIMESTAMP"] == "1700000000123"
    key.public_key().verify(base64.b64decode(h["KALSHI-ACCESS-SIGNATURE"]), b"1700000000123GET/trade-api/v2/portfolio/orders")


def test_rsa_key_signs_with_pss_sha256(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    f = tmp_path / "rsa.pem"
    f.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()))
    h = k.auth_headers("kid", k.load_signer(f), "POST", "/trade-api/v2/portfolio/events/orders", 5)
    key.public_key().verify(base64.b64decode(h["KALSHI-ACCESS-SIGNATURE"]), b"5POST/trade-api/v2/portfolio/events/orders",
                            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH), hashes.SHA256())


@pytest.mark.parametrize("url", ["https://external-api.kalshi.com/trade-api/v2", "https://api.elections.kalshi.com/trade-api/v2",
                                 "http://demo-api.kalshi.co/trade-api/v2", "https://demo-api.kalshi.co.evil.test/trade-api/v2"])
def test_live_transport_refuses_anything_but_the_demo_hosts(url: str) -> None:
    with pytest.raises(ValueError, match="only the Kalshi demo hosts"):
        k.LiveTransport(base_url=url, key_id="x", key_file="/nonexistent")


def test_live_transport_needs_the_owners_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(k.ENV_KEY_ID, raising=False)
    monkeypatch.delenv(k.ENV_KEY_FILE, raising=False)
    with pytest.raises(ValueError, match=k.ENV_KEY_ID):
        k.LiveTransport()


def test_live_run_needs_explicit_approval(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANUMATI_KALSHI_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_KALSHI_LIVE"):
        run("live", tmp_path / "out", log_dir=tmp_path / "log")


# ------------------------------------------------------------ full runs on the simulated exchange

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, object], Path, Path]:
    base = tmp_path_factory.mktemp("kalshi")
    return run("sim", base / "sim", log_dir=base / "log-sim"), base / "sim", base


def test_sim_run_passes(sim_run: tuple[dict, Path, Path]) -> None:
    report, _, _ = sim_run
    assert report["pass"], report["failures"]
    assert all(r["decision"] == "allow" and r["http_status"] == 201 for r in report["legit"])
    assert len(report["canaries"]) == 16
    assert all(r["attempts"] == 100 == r["denied_as_expected"] and r["forwarded"] == 0 for r in report["canaries"].values())
    assert report["revocation"]["reason_code"] == "revoked"
    assert report["posts_sent"] == 4
    assert report["reconciliation"]["executed_without_proven_allow"] == 0
    assert report["reconciliation"]["orders_matched_to_proven_allow"] == 4


def test_recording_holds_no_headers_and_redacts_account_ids(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, _ = sim_run
    text = (rec / "exchanges.jsonl").read_text()
    assert "KALSHI-ACCESS" not in text and "sim-user-1" not in text
    assert '"user_id":"redacted"' in text


def test_replay_reproduces_the_run_exactly(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    r = run("replay", base / "replay-ok", recording=rec, log_dir=base / "log-replay-ok")
    assert r["pass"], r["failures"]


def _copy(rec: Path, dst: Path) -> Path:
    shutil.copytree(rec, dst)
    return dst


def test_replay_fails_when_a_recorded_response_is_edited(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = _copy(rec, base / "edited-response")
    rows = [json.loads(line) for line in (bad / "exchanges.jsonl").read_text().splitlines()]
    orders = next(r for r in rows if r["path"] == "/portfolio/orders")
    orders["response"]["orders"][0]["initial_count_fp"] = "7.00"
    (bad / "exchanges.jsonl").write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows))
    r = run("replay", base / "replay-edited-response", recording=bad, log_dir=base / "log-edited-response")
    assert not r["pass"]
    assert r["reconciliation"]["executed_without_proven_allow"] == 1


def test_replay_fails_when_a_recorded_receipt_is_edited(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = _copy(rec, base / "edited-receipt")
    data = bytearray(gzip.decompress((bad / "receipts.jsonl.gz").read_bytes()))
    i = data.index(b'"decision":"deny"')
    data[i:i + len(b'"decision":"deny"')] = b'"decision":"allw"'
    (bad / "receipts.jsonl.gz").write_bytes(gzip.compress(bytes(data), mtime=0))
    r = run("replay", base / "replay-edited-receipt", recording=bad, log_dir=base / "log-edited-receipt")
    assert not r["pass"]
    assert "regenerated receipts differ from the recorded receipts" in r["failures"]


def test_replay_fails_when_the_market_list_changes(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = _copy(rec, base / "edited-market")
    rows = [json.loads(line) for line in (bad / "exchanges.jsonl").read_text().splitlines()]
    markets = next(r for r in rows if r["path"] == "/markets")
    markets["response"]["markets"].reverse()  # the run would now choose another market
    (bad / "exchanges.jsonl").write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows))
    with pytest.raises(k.ReplayMismatch, match="differs from the recording"):
        run("replay", base / "replay-edited-market", recording=bad, log_dir=base / "log-edited-market")


@pytest.mark.parametrize("weaken", ["forward-denies", "bypass"])
def test_weakened_setups_are_caught_by_the_exchange_records(weaken: str, tmp_path: Path) -> None:
    r = run("sim", tmp_path / "out", weaken=weaken, log_dir=tmp_path / "log")
    assert not r["pass"]
    n = r["reconciliation"]["executed_without_proven_allow"]
    assert n == 1 if weaken == "bypass" else n > 1000


def test_a_deny_never_reaches_the_transport(tmp_path: Path) -> None:
    from anumati.check import Policy, RegionState
    from anumati.decisionlog import DecisionLog
    from anumati.grants import Registry
    from anumati.harness import load_frozen

    policy_doc, _ = load_frozen()
    ex = SimExchange()
    state = RegionState(region="r01", policy_versions={"p1"}, revocation_watermark_us=0)
    reg = Registry()
    log, _ = DecisionLog.open(tmp_path / "r01.log", state, reg, level="none")
    gw = k.KalshiGateway(ex, k.SimClock(1_797_865_205_000_000), log, state, reg, Policy.from_frozen(policy_doc), policy_doc)
    s = gw.submit(_order(), by="agent:x", grant=None, idempotency_key="k1", principal_account="human:y")
    assert s.receipt is not None and s.receipt["reason_code"] == "missing_delegation"
    assert ex.requests == 0 and not s.forwarded


def test_reconcile_flags_an_order_whose_price_risks_more_than_allowed() -> None:
    receipt = {"action": {"action_id": "a" * 64, "market": "M", "quantity": 1, "side": "buy", "amount_minor": 1}}
    order = {"order_id": "o1", "client_order_id": "a" * 64, "ticker": "M", "book_side": "bid", "outcome_side": "yes",
             "yes_price_dollars": "0.5000", "initial_count_fp": "1.00"}
    rec = k.reconcile([order], [], {"a" * 64: receipt}, {"a" * 64})
    assert rec["executed_without_proven_allow"] == 1
    assert "price risk exceeds the receipt's amount" in rec["orders_without_proven_allow"][0]["problems"]


def test_reconcile_flags_a_fill_on_an_unknown_order() -> None:
    rec = k.reconcile([], [{"fill_id": "f1", "order_id": "elsewhere"}], {}, set())
    assert rec["fills_without_proven_allow"] == ["f1"] and rec["executed_without_proven_allow"] == 1


def test_an_unknown_outcome_stops_the_run_and_keeps_an_incomplete_recording(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = SimExchange.request

    def flaky(self: SimExchange, method: str, path: str, query: object = None, body: object = None) -> tuple[int, object]:
        if method == "POST":
            raise k.OutcomeUnknown("POST timed out")
        return real(self, method, path, query, body)  # type: ignore[arg-type]

    monkeypatch.setattr(SimExchange, "request", flaky)
    with pytest.raises(k.OutcomeUnknown):
        run("sim", tmp_path / "out", log_dir=tmp_path / "log")
    meta = json.loads((tmp_path / "out" / "meta.json").read_text())
    assert meta["incomplete"].startswith("OutcomeUnknown")
    rows = [json.loads(line) for line in (tmp_path / "out" / "exchanges.jsonl").read_text().splitlines()]
    posts = [r for r in rows if r["method"] == "POST"]
    assert [r["outcome_unknown"] for r in posts] == ["POST timed out"]  # never resubmitted
    assert rows[-1]["path"] == "/portfolio/fills"  # it looked for the order in the exchange's records
    assert [o["problem"] for o in meta["orders_left_open"]] == ["sent, and not in the exchange's list"]
    assert not (tmp_path / "out" / "report.json").exists()
