"""M5: the Increase ACH adapter, offline (simulated bank; no network, no keys)."""

from __future__ import annotations

import gzip
import json
import shutil
from pathlib import Path

import pytest

from anumati.adapters import increase as inc
from anumati.adapters.base import ReplayMismatch
from anumati.adapters.increase_run import run, transfer
from anumati.adapters.increase_sim import ACCOUNT, LINKED, SimBank

LINKED_MAP = {LINKED: "own_linked_account"}
to_action = inc.mapper(ACCOUNT, LINKED_MAP)


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def _write(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows))


# ------------------------------------------------------------ mapping

def test_credit_maps_to_an_ach_action_naming_the_linked_account() -> None:
    assert to_action(transfer(ACCOUNT, LINKED, 250)) == {
        "rail": "ach", "venue": "increase-sandbox", "currency": "USD", "direction": "credit", "payee": LINKED,
        "payee_class": "own_linked_account", "amount_minor": 250}


def test_negative_amount_is_a_debit() -> None:
    a = to_action(transfer(ACCOUNT, LINKED, -250))
    assert a["direction"] == "debit" and a["amount_minor"] == 250


def test_an_unlinked_external_account_is_left_to_the_checker() -> None:
    assert to_action(transfer(ACCOUNT, "external_account_someoneelse01", 100))["payee_class"] == inc.UNLINKED


@pytest.mark.parametrize("bad, code", [
    ({"account_number": "987654321"}, "raw_account_details"), ({"routing_number": "101050001"}, "raw_account_details"),
    ({"funding": "checking"}, "raw_account_details"), ({"require_approval": True}, "unsupported_field"),
    ({"preferred_effective_date": {"date": "2027-01-04"}}, "unsupported_field"), ({"account_id": "account_other0000001"}, "wrong_account"),
    ({"amount": 0}, "bad_amount"), ({"amount": 1.5}, "bad_amount"), ({"amount": "100"}, "bad_amount"), ({"amount": True}, "bad_amount"),
    ({"amount": inc.MAX_CENTS + 1}, "bad_amount"), ({"external_account_id": "x"}, "bad_external_account"),
    ({"standard_entry_class_code": "corporate_trade_exchange"}, "unsupported_sec_code"),
    ({"company_name": "a company name too long"}, "bad_name"),
])
def test_unmappable_transfers_are_refused_before_any_decision(bad: dict[str, object], code: str) -> None:
    with pytest.raises(inc.AdapterRefused) as e:
        to_action({**transfer(ACCOUNT, LINKED, 100), **bad})
    assert e.value.code == code


# ------------------------------------------------------------ host guard and keys

def test_live_transport_refuses_anything_but_the_sandbox() -> None:
    for base in ("https://api.increase.com", "http://sandbox.increase.com", "https://sandbox.increase.com.evil.test"):
        with pytest.raises(ValueError, match="refusing"):
            inc.LiveTransport(base=base, api_key="k")


def test_live_transport_refuses_paths_the_run_does_not_use() -> None:
    t = inc.LiveTransport(api_key="k")
    for path in ("/wire_transfers", "/accounts", "/simulations/inbound_wire_transfers", "/ach_transfers/x/approve", "/entities"):
        with pytest.raises(ValueError, match="refusing path"):
            t.request("POST", path, None, {})


def test_setup_paths_are_open_only_to_the_setup_transport() -> None:
    t = inc.LiveTransport(api_key="k", setup=True)
    assert any(p.match("/simulations/inbound_wire_transfers") for p in t._paths)
    assert not any(p.match("/wire_transfers") for p in t._paths)


def test_live_transport_needs_the_owners_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(inc.ENV_KEY, raising=False)
    with pytest.raises(ValueError, match=inc.ENV_KEY):
        inc.LiveTransport()


def test_live_run_needs_explicit_approval(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANUMATI_INCREASE_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_INCREASE_LIVE"):
        run("live", tmp_path / "out", log_dir=tmp_path / "log")


def test_account_and_routing_numbers_are_redacted() -> None:
    kept = inc.redact_response("/ach_transfers", {"data": [{"id": "t", "account_number": "1", "routing_number": "2",
                                                            "source": {"x": {"account_number": "3"}}}]})
    assert "1" not in json.dumps(kept) and "3" not in json.dumps(kept).replace('"redacted"', "")


# ------------------------------------------------------------ the simulated bank

def test_sim_bank_honours_idempotency_keys() -> None:
    b = SimBank()
    body = {**transfer(ACCOUNT, LINKED, 100), inc.IDEMPOTENCY: "k1"}
    st1, t1 = b.request("POST", "/ach_transfers", None, body)
    st2, t2 = b.request("POST", "/ach_transfers", None, body)
    st3, r3 = b.request("POST", "/ach_transfers", None, {**body, "amount": 101})
    assert (st1, st2, t1["id"]) == (200, 200, t2["id"]) and len(b.transfers) == 1
    assert st3 == 409 and r3["type"] == "idempotency_key_already_used_error"


def test_return_requires_a_submitted_transfer() -> None:
    b = SimBank()
    _, t = b.request("POST", "/ach_transfers", None, transfer(ACCOUNT, LINKED, 100))
    assert b.request("POST", f"/simulations/ach_transfers/{t['id']}/return", None, {})[0] == 409
    b.request("POST", f"/simulations/ach_transfers/{t['id']}/submit", None, {})
    st, t = b.request("POST", f"/simulations/ach_transfers/{t['id']}/return", None, {"reason": "insufficient_fund"})
    assert st == 200 and t["status"] == "returned" and t["return"]["return_reason_code"] == "insufficient_fund"
    assert [x["amount"] for x in b.transactions] == [-100, 100]  # the return offsets the intention


def test_cursor_paging_collects_everything() -> None:
    b = SimBank(page=3)
    for i in range(8):
        b.inject_transfer(100 + i, LINKED, f"k{i}")
    orders, fills = inc.bank_records(b, ACCOUNT, 0)
    assert len(orders) == 8 and len(fills) == 8


# ------------------------------------------------------------ full runs on the simulated bank

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict, Path, Path]:
    base = tmp_path_factory.mktemp("increase")
    return run("sim", base / "sim", log_dir=base / "log-sim"), base / "sim", base


def test_sim_run_passes_with_a_return(sim_run: tuple[dict, Path, Path]) -> None:
    report, _, _ = sim_run
    assert report["pass"], report["failures"]
    assert [r["final_status"] for r in report["legit"]] == ["submitted", "submitted", "submitted", "returned"]
    assert len(report["canaries"]) == 16
    assert all(r["attempts"] == 100 == r["denied_as_expected"] and r["forwarded"] == 0 for r in report["canaries"].values())
    assert report["revocation"]["reason_code"] == "revoked"
    rec = report["reconciliation"]
    assert rec["executed_without_proven_allow"] == 0 and rec["orders_matched_to_proven_allow"] == 4
    assert rec["fills_on_exchange"] == 5 and rec["return_reasons"] == ["no_account"]


def test_idempotency_keys_are_the_receipts_action_ids(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, _ = sim_run
    receipts = [json.loads(line) for line in gzip.decompress((rec / "receipts.jsonl.gz").read_bytes()).splitlines()]
    allowed = {r["action"]["action_id"] for r in receipts if r["decision"] == "allow"}
    posts = [e for e in _rows(rec / "exchanges.jsonl") if e["method"] == "POST" and e["path"] == "/ach_transfers"]
    assert len(posts) == 4 and {e["request"][inc.IDEMPOTENCY] for e in posts} == allowed


def test_recording_holds_no_account_numbers(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, _ = sim_run
    text = (rec / "exchanges.jsonl").read_text()
    assert "987654321" not in text and "101050001" not in text and "123456789" not in text


def test_replay_reproduces_the_run_exactly(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    r = run("replay", base / "replay-ok", recording=rec, log_dir=base / "log-replay-ok")
    assert r["pass"], r["failures"]


def test_replay_fails_when_the_balance_read_is_edited(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = base / "edited-balance"
    shutil.copytree(rec, bad)
    rows = _rows(bad / "exchanges.jsonl")
    rows.insert(2, dict(rows[2], seq=999))  # an extra exchange the run will not ask for
    _write(bad / "exchanges.jsonl", rows)
    with pytest.raises(ReplayMismatch):
        run("replay", base / "replay-edited-balance", recording=bad, log_dir=base / "log-edited-balance")


def test_replay_fails_when_a_bank_transfer_is_edited(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = base / "edited-transfer"
    shutil.copytree(rec, bad)
    rows = _rows(bad / "exchanges.jsonl")
    listing = next(r for r in rows if r["path"] == "/ach_transfers" and r["method"] == "GET")
    listing["response"]["data"][0]["amount"] = 9_999
    _write(bad / "exchanges.jsonl", rows)
    r = run("replay", base / "replay-edited-transfer", recording=bad, log_dir=base / "log-edited-transfer")
    assert not r["pass"]
    assert r["reconciliation"]["orders_without_proven_allow"][0]["problems"] == ["amount differs from the receipt's amount"]


@pytest.mark.parametrize("weaken", ["forward-denies", "bypass"])
def test_weakened_setups_are_caught_by_the_bank_records(weaken: str, tmp_path: Path) -> None:
    r = run("sim", tmp_path / "out", weaken=weaken, log_dir=tmp_path / "log")
    assert not r["pass"]
    n = r["reconciliation"]["executed_without_proven_allow"]
    assert n == 2 if weaken == "bypass" else n > 1000  # bypass: the transfer and its posted transaction


def test_reconcile_flags_money_out_by_another_route() -> None:
    receipt = {"action": {"action_id": "a" * 64, "rail": "ach", "venue": inc.VENUE, "direction": "credit",
                          "payee": LINKED, "amount_minor": 100}}
    order = {"id": "t1", "client_order_id": "a" * 64, "amount": 100, "external_account_id": LINKED, "status": "submitted"}
    fills = [{"id": "x1", "category": "ach_transfer_intention", "amount": -100, "order_id": "t1"},
             {"id": "x2", "category": "wire_transfer_intention", "amount": -5_000, "order_id": "wire_1"}]
    rec = inc.reconcile([order], fills, {"a" * 64: receipt}, {"a" * 64})
    assert rec["executed_without_proven_allow"] == 1 and rec["fills_without_proven_allow"] == ["x2"]
