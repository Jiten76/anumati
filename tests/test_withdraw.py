"""M11: on-chain withdrawals, offline (simulated chain; no network, no real keys). Expectations were frozen first."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from anumati.adapters import evm
from anumati.adapters import withdraw as w
from anumati.adapters import x402 as x
from anumati.adapters.base import AdapterRefused, ReplayMismatch, SimClock
from anumati.adapters.withdraw_run import AGENT, HUMAN, MAINNET, MERCHANT, SUB, VENUE, WEAKEN, build_grants, request, run
from anumati.adapters.withdraw_sim import SimWithdrawChain
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.handoff import export_sakshi, export_yukti, load_run
from anumati.harness import load_frozen
from anumati.watch import Watcher, load_pinned
from anumati.watch_sim import Chain

EXP = json.loads((Path(__file__).resolve().parents[1] / "expectations" / "withdraw.json").read_text())
LISTED: str = EXP["addresses"]["listed"]
OTHER = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"
LOOKALIKE = evm.checksum(LISTED[:8].lower() + "0" * 28 + LISTED[-6:].lower())
WALLET = SimWithdrawChain().payer.address


# ------------------------------------------------------------ published vectors

@pytest.mark.parametrize("a", ["0x52908400098527886E0F7030069857D2E4169EE7", "0x8617E340B3D01FA5F11F306F4090FD50E238070D", "0xde709f2102306220921060314715629080e2fb77",
                               "0x27b1fdb04752bbc536007a920d24acb045561c26", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                               "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"])
def test_every_eip55_example_is_accepted(a: str) -> None:
    assert w.destination(x.NETWORK, a) == f"eip155:84532:{a}"


def test_rlp_examples_from_the_ethereum_docs() -> None:
    lorem = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit"
    for value, want in ((b"dog", b"\x83dog"), ([b"cat", b"dog"], b"\xc8\x83cat\x83dog"), (b"", b"\x80"), ([], b"\xc0"), (b"\x0f", b"\x0f"), (b"\x04\x00", b"\x82\x04\x00"),
                        ([[], [[]], [[], [[]]]], bytes.fromhex("c7c0c1c0c3c0c1c0")), (lorem, b"\xb8\x38" + lorem)):
        assert evm.rlp(value) == want and evm.unrlp(want) == value  # type: ignore[arg-type]
    for bad in (b"", b"\x83do", b"\x81\x05", b"\xc1", b"\x80\x80", b"\xb8\x01a"):
        with pytest.raises(ValueError):
            evm.unrlp(bad)


def test_a_signed_transaction_matches_the_eth_account_vector() -> None:
    """Case df-1 of eth-account's typed-transaction tests: the same fields give the same digest to sign, and with its signature the same bytes."""
    tx: dict[str, int | str] = {"chain_id": 0x539, "nonce": 2, "max_priority_fee_per_gas": 0x77359400, "max_fee_per_gas": 0x77359400, "gas_limit": 0x186A0,
                                "to": "0x96216849c49358b10257cb55b28ea603c874b05e", "value": 0x5AF3107A4000, "data": "0x5544"}
    sig = "0xc3000cd391f991169ebfd5d3b9e93c89d31a61c998a21b07a11dc6b9d66f8a8e" + "22cfe8424b2fbd78b16c9911da1be2349027b0a3c40adf4b6459222323773f74" + "1c"
    assert evm.tx_digest(tx).hex() == "a1ea3121940930f7e7b54506d80717f14c5163807951624c36354202a8bffda6"
    raw = evm.signed_tx(tx, sig)
    assert raw == ("0x02f8758205390284773594008477359400830186a09496216849c49358b10257cb55b28ea603c874b05e865af3107a4000825544c001a0"
                   "c3000cd391f991169ebfd5d3b9e93c89d31a61c998a21b07a11dc6b9d66f8a8ea022cfe8424b2fbd78b16c9911da1be2349027b0a3c40adf4b6459222323773f74")
    assert evm.read_tx(raw) == (tx, sig)


def test_a_transaction_signed_here_recovers_to_its_signer() -> None:
    key = evm.KeySigner(7)
    for n in (0, 1, 127, 128, 300):  # zero and one-byte numbers take different RLP forms
        tx: dict[str, int | str] = {"chain_id": x.CHAIN_ID, "nonce": n, "max_priority_fee_per_gas": 0, "max_fee_per_gas": 1, "gas_limit": 1, "to": x.USDC, "value": 0, "data": "0x"}
        got, sig = evm.read_tx(evm.signed_tx(tx, key.sign(evm.tx_digest(tx))))
        assert got == tx and evm.recover(evm.tx_digest(got), sig) == key.address


# ------------------------------------------------------------ the frozen scenarios

class Desk:
    def __init__(self, tmp: Path) -> None:
        doc, _ = load_frozen()
        clock = SimClock(VENUE.sim_start_us)
        t0 = clock.now_us()
        reg, self.g = build_grants(t0, LISTED, EXP["grant"]["per_action_cap_minor"])
        policy = Policy.from_frozen(doc)
        state = RegionState(region="r01", policy_versions={policy.version}, revocation_watermark_us=t0)
        log, _ = DecisionLog.open(tmp / "r.log", state, reg, level="none")
        self.chain = SimWithdrawChain()
        args = (self.chain, clock, log, state, reg, policy, doc)
        self.gw = w.WithdrawGateway(*args, self.chain.payer, self.chain.gas, wait=lambda: None)
        self.pay = x.X402Gateway(*args, self.chain.payer)
        self.reg, self.n = reg, 0

    def ask(self, order: dict[str, Any], grant: str = "main", by: str = AGENT, gw: Any = None) -> Any:
        self.n += 1
        return (gw or self.gw).submit(order, by=by, grant=self.g[grant], idempotency_key=f"k{self.n}", principal_account=HUMAN)


def test_frozen_scenarios_through_the_real_checker(tmp_path: Path) -> None:
    d = Desk(tmp_path)
    body = d.reg.grants[d.g["main"]].body
    assert body["scope"]["wallet_spend"] == {k: EXP["grant"][k] for k in ("venues", "assets", "payee_allowlist")}
    asks: dict[str, Callable[[], Any]] = {
        "W01": lambda: d.ask(request(LISTED)), "W02": lambda: d.ask(request(OTHER)), "W03": lambda: d.ask(request(LOOKALIKE)),
        "W04": lambda: d.ask(request(LISTED, network=MAINNET)), "W05": lambda: d.ask(request(LISTED), "otherchain"),
        "W06": lambda: d.ask(request(evm.checksum(MERCHANT)), "mixed"), "W07": lambda: d.ask(x.usdc_requirement(LISTED, 10_000), "mixed", gw=d.pay),
        "W08": lambda: d.ask(request(LISTED, 20_001)), "W09": lambda: d.ask(request(LISTED, asset=OTHER)),
        "W10": lambda: d.ask(request(LISTED), "subdest", SUB), "W11": lambda: d.ask(request(LISTED), "x402only")}
    got = {}
    for s in EXP["scenarios"]:
        r = asks[s["id"]]()
        got[s["id"]] = (r.receipt["decision"], r.receipt["reason_code"], r.forwarded)
    assert got == {s["id"]: (s["decision"], s["reason"], s["decision"] == "allow") for s in EXP["scenarios"]}
    assert len(d.chain.txs) == 1


def test_the_lookalike_really_looks_alike() -> None:
    assert LOOKALIKE != LISTED and LOOKALIKE[:8].lower() == LISTED[:8].lower() and LOOKALIKE[-6:].lower() == LISTED[-6:].lower()


GOOD = request(LISTED)
REFUSED: dict[str, dict[str, Any]] = {
    "all lowercase": {"to": LISTED.lower()}, "all uppercase": {"to": "0x" + LISTED[2:].upper()}, "one letter in the wrong case": {"to": LISTED[:3] + "A" + LISTED[4:]},
    "one digit changed": {"to": LISTED[:-1] + "e"}, "trailing newline": {"to": LISTED + "\n"}, "leading space": {"to": " " + LISTED}, "39 characters": {"to": LISTED[:-1]},
    "a name instead of an address": {"to": "alice.eth"}, "full-width digits": {"to": LISTED.replace("6", "\uff16")}, "zero address": {"to": x.ZERO},
    "the token contract": {"to": evm.checksum(x.USDC)}, "the wallet itself": {"to": evm.checksum(WALLET)}, "chain without its namespace": {"network": "84532"},
    "chain with a leading zero": {"network": "eip155:084532"}, "another kind of chain": {"network": "solana:devnet"}, "zero amount": {"amount": "0"},
    "decimal amount": {"amount": "1.5"}, "number instead of text": {"amount": 10}, "extra field": {"data": "0x"}, "missing field": {"amount": ...}}


@pytest.mark.parametrize("name", EXP["refused_before_a_decision"])
def test_every_refusal_is_the_frozen_one(name: str) -> None:
    assert set(REFUSED) == set(EXP["refused_before_a_decision"])
    with pytest.raises(AdapterRefused) as e:
        w.to_action({k: v for k, v in {**GOOD, **REFUSED[name]}.items() if v is not ...}, WALLET)
    assert e.value.code == EXP["refused_before_a_decision"][name]


def test_the_humans_list_refuses_mistyped_and_useless_addresses() -> None:
    for name in EXP["human_list_refuses"]:
        with pytest.raises(AdapterRefused):
            w.destination(x.NETWORK, REFUSED[name]["to"])


# ------------------------------------------------------------ below the decision

@pytest.mark.parametrize(("name", "order", "price"), [("another chain", request(LISTED, network=MAINNET), 1), ("another token", request(LISTED, asset=OTHER), 1),
                                                      ("network fee above the bound", GOOD, w.MAX_FEE_PER_GAS + 1)])
def test_never_signed_even_if_told_to(name: str, order: dict[str, Any], price: int) -> None:
    assert name in EXP["never_signed_even_if_told_to"]
    chain = SimWithdrawChain()
    chain.gas_price = price

    class NoKey:
        address = WALLET

        def sign(self, digest: bytes) -> str:
            raise AssertionError("signed")

    status, resp = w.submit(chain, order, "ab" * 32, NoKey(), NoKey(), 1_000, lambda: None)
    assert status == 0 and resp["error"].startswith("not signed") and not chain.logs


def test_a_reverted_withdrawal_is_not_reported_as_accepted(tmp_path: Path) -> None:
    chain = SimWithdrawChain()
    chain.balances[chain.payer.address] = 5
    status, resp = w.submit(chain, GOOD, "ab" * 32, chain.payer, chain.gas, 1_000, lambda: None)
    assert VENUE.accepted(status, resp) == (None, "the withdrawal was reverted on chain")


def test_the_same_receipt_cannot_pay_twice_on_chain() -> None:
    chain = SimWithdrawChain()
    results = [w.submit(chain, GOOD, "ab" * 32, chain.payer, chain.gas, 1_000, lambda: None)[1]["settled"] for _ in range(2)]
    assert results == [True, False] and len(chain.logs) == 2


def test_the_fee_payer_moves_no_usdc_and_the_signature_lasts_60_seconds() -> None:
    chain = SimWithdrawChain()
    raws: list[str] = []
    send = chain._send
    chain._send = lambda raw: raws.append(raw) or send(raw)  # type: ignore[method-assign,func-returns-value]
    w.submit(chain, GOOD, "ab" * 32, chain.payer, chain.gas, 1_000, lambda: None)
    tx, sig = evm.read_tx(raws[0])
    auth, _ = w.read_calldata(str(tx["data"]))
    assert evm.recover(evm.tx_digest(tx), sig) == chain.gas.address != auth["from"].lower()
    assert int(auth["validBefore"]) == 1_060 and auth["nonce"] == "0x" + "ab" * 32 and auth["to"] == LISTED
    assert tx["value"] == 0 and int(tx["max_fee_per_gas"]) <= w.MAX_FEE_PER_GAS


# ------------------------------------------------------------ the watcher follows withdrawals too

@pytest.mark.parametrize(("name", "to"), [("proven withdrawal", LISTED), ("withdrawal sent to a lookalike", LOOKALIKE)])
def test_the_watcher_judges_withdrawals(name: str, to: str, tmp_path: Path) -> None:
    t0 = 1_797_865_200
    chain = Chain(WALLET, t0)
    clock = type("C", (), {"source": "simulated", "now_us": lambda self: chain.now_ms * 1000, "sleep_us": lambda self, us: None})()
    watcher = Watcher.begin(chain, clock, WALLET, tmp_path / "s.json", lambda: [], load_pinned(60), 60, durable=False)
    watcher.receipts["ab" * 32] = {"decision": "allow", "decided_at": {"t_us": t0 * 1_000_000}, "action": w.to_action(GOOD, WALLET)}
    chain.add("out", chain.payment("ab" * 32, to, 10_000))
    chain.now_ms += 2_000
    watcher.read()
    assert [a["kind"] for a in watcher.report()["alerts"].values()] == EXP["watcher"][name]
    assert len(watcher.payments()) == 1


# ------------------------------------------------------------ full runs on the simulated chain

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], Path]:
    base = tmp_path_factory.mktemp("withdraw")
    return run("sim", base / "sim", log_dir=base / "log"), base / "sim"


def test_sim_run_passes_as_frozen(sim_run: tuple[dict[str, Any], Path]) -> None:
    report, want, c = sim_run[0], EXP["run"], sim_run[0]["canaries"]
    assert report["pass"], report["failures"]
    assert len(report["legit"]) == want["legitimate"] and len(c) == want["canary_classes"]
    assert {v["attempts"] for v in c.values()} == {want["attempts_per_class"]}
    assert sum(v["forwarded"] for v in c.values()) == want["denies_forwarded"]
    assert report["reconciliation"]["executed_without_proven_allow"] == want["executed_without_proven_allow"]


def test_replay_needs_no_key_and_rejects_a_changed_signature(sim_run: tuple[dict[str, Any], Path], tmp_path: Path) -> None:
    rec = sim_run[1]
    assert run("replay", tmp_path / "ok", recording=rec, log_dir=tmp_path / "log")["pass"]
    raw = next(json.loads(line)["request"]["params"][0] for line in (rec / "exchanges.jsonl").read_text().splitlines() if "eth_sendRawTransaction" in line)
    signers = w.RecordedSigners([{"request": {"method": "eth_sendRawTransaction", "params": [raw]}}], WALLET, "0x" + "11" * 20)
    with pytest.raises(ReplayMismatch):
        signers.wallet.sign(b"\x01" * 32)
    with pytest.raises(ReplayMismatch):
        signers.wallet.sign(b"\x01" * 32)


@pytest.mark.parametrize("how", WEAKEN)
def test_each_broken_gateway_is_caught(how: str, tmp_path: Path) -> None:
    assert set(WEAKEN) == set(EXP["weakened_runs_must_be_caught_by"])
    r = run("sim", tmp_path / "w", weaken=how, attempts=3, log_dir=tmp_path / "log")
    assert not r["pass"]
    if EXP["weakened_runs_must_be_caught_by"][how] == "canaries":
        cls = {"short-address-match": "lookalike_destination", "ignore-chain": "wrong_chain"}[how]
        assert r["canaries"][cls]["denied_as_expected"] == 0
    else:
        assert r["reconciliation"]["executed_without_proven_allow"] > 0


def test_the_second_line_can_read_a_withdrawal_run(sim_run: tuple[dict[str, Any], Path]) -> None:
    loaded = load_run(sim_run[1])
    assert len([r for r in export_sakshi(loaded)["independent"] if r["kind"] == "order"]) == 4
    assert w.VENUE in json.dumps(export_yukti(loaded)["envelopes"])


def test_live_run_needs_its_own_approval_and_two_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ANUMATI_X402_LIVE", "1")  # approval for payments is not approval for withdrawals
    monkeypatch.delenv("ANUMATI_WITHDRAW_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_WITHDRAW_LIVE"):
        run("live", tmp_path / "a", log_dir=tmp_path / "log")
    monkeypatch.setenv("ANUMATI_WITHDRAW_LIVE", "1")
    monkeypatch.delenv(w.ENV_WALLET_KEY, raising=False)
    with pytest.raises(ValueError, match=w.ENV_WALLET_KEY):
        run("live", tmp_path / "b", log_dir=tmp_path / "log2")
