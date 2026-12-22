"""M4: the x402 adapter, offline (simulated facilitator and chain; no network, no keys)."""

from __future__ import annotations

import gzip
import json
import os
import shutil
from pathlib import Path

import pytest

from anumati.adapters import evm
from anumati.adapters import x402 as x
from anumati.adapters.base import ReplayMismatch
from anumati.adapters.x402_run import AMOUNT, run
from anumati.adapters.x402_sim import SIM_PAYEE, SimChain

PAYEE = "0x" + "ab" * 20


def _req(**kw: object) -> dict[str, object]:
    r = x.usdc_requirement(PAYEE, 10_000)
    r.update(kw)
    return r


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def _write(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows))


# ------------------------------------------------------------ Ethereum primitives against published vectors

def test_keccak_matches_published_vectors() -> None:
    assert evm.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert evm.topic("Transfer(address,address,uint256)") == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    assert evm.selector("balanceOf(address)") == "0x70a08231"
    assert evm.selector("DOMAIN_SEPARATOR()") == "0x3644e515"


def test_keccak_padding_at_the_rate_boundary() -> None:
    # 135 and 136 bytes straddle the one-block padding edge; both must hash, and differ
    assert evm.keccak256(b"a" * 135) != evm.keccak256(b"a" * 136)
    assert len(evm.keccak256(b"a" * 1000)) == 32


def test_address_and_checksum_vectors() -> None:
    assert evm.KeySigner(1).address == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    assert evm.checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed") == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"  # EIP-55


def test_eip712_specification_example_digest_and_signature() -> None:
    """The "Ether Mail" example in EIP-712 itself: domain, struct hash, digest and the signature by keccak("cow")."""
    ds = evm.domain_separator("Ether Mail", "1", 1, "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC")
    assert ds.hex() == "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
    person = "Person(string name,address wallet)"
    mail_t = "Mail(Person from,Person to,string contents)" + person

    def p(name: str, wallet: str) -> bytes:
        return evm.keccak256(evm.keccak256(person.encode()) + evm.keccak256(name.encode()) + evm.word(wallet))

    mail = evm.keccak256(evm.keccak256(mail_t.encode()) + p("Cow", "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826")
                         + p("Bob", "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB") + evm.keccak256(b"Hello, Bob!"))
    assert mail.hex() == "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e"
    digest = evm.typed_digest(ds, mail)
    assert digest.hex() == "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
    cow = evm.KeySigner(int.from_bytes(evm.keccak256(b"cow"), "big"))
    assert cow.address == "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826"
    assert cow.sign(digest) == ("0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d"
                                "07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b915621c")


def test_recover_refuses_high_s_and_garbage() -> None:
    k = evm.KeySigner(7)
    d = evm.keccak256(b"m")
    sig = k.sign(d)
    assert evm.recover(d, sig) == k.address
    raw = bytes.fromhex(sig[2:])
    s = int.from_bytes(raw[32:64], "big")
    high = raw[:32] + (evm.N - s).to_bytes(32, "big") + bytes([raw[64] ^ 1])
    assert evm.recover(d, "0x" + high.hex()) is None  # the malleable twin is refused (EIP-2)
    assert evm.recover(d, "0x1234") is None
    assert evm.recover(d, "zz" * 65) is None
    assert evm.recover(evm.keccak256(b"other"), sig) != k.address


# ------------------------------------------------------------ mapping

def test_usdc_requirement_maps_to_a_wallet_spend() -> None:
    assert x.to_action(_req()) == {"rail": "wallet_spend", "venue": "x402-base-sepolia", "currency": "USDC",
                                   "payee": PAYEE, "amount_minor": 10_000}


def test_payee_is_lowercased_and_other_tokens_are_left_to_the_checker() -> None:
    other = "0x" + "cd" * 20
    a = x.to_action(_req(payTo=evm.checksum(PAYEE), asset=other))
    assert a["payee"] == PAYEE and a["currency"] == f"erc20:{other}"


@pytest.mark.parametrize("bad, code", [
    ({"scheme": "upto"}, "unsupported_scheme"), ({"network": "eip155:8453"}, "unsupported_network"),
    ({"network": "base-sepolia"}, "unsupported_network"), ({"asset": "USDC"}, "bad_asset"),
    ({"payTo": "0x1234"}, "bad_payee"), ({"payTo": "0x" + "0" * 40}, "bad_payee"),
    ({"amount": "0"}, "bad_amount"), ({"amount": "1.5"}, "bad_amount"), ({"amount": 10_000}, "bad_amount"),
    ({"amount": "01"}, "bad_amount"), ({"maxTimeoutSeconds": 0}, "bad_timeout"), ({"maxTimeoutSeconds": True}, "bad_timeout"),
    ({"extra": {}}, "bad_extra"), ({"extra": {"name": "USDC", "version": "2", "assetTransferMethod": "permit2"}},
                                   "unsupported_transfer_method"),
    ({"extra": {"name": "USD Coin", "version": "2"}}, "domain_mismatch"), ({"resource": "x"}, "unsupported_field"),
])
def test_unmappable_requirements_are_refused_before_any_decision(bad: dict[str, object], code: str) -> None:
    with pytest.raises(x.AdapterRefused) as e:
        x.to_action(_req(**bad))
    assert e.value.code == code


def test_payment_required_header_round_trips() -> None:
    hdr = x.payment_required("https://seller.invalid/r", [_req()], "d")
    body = x.decode_payment_required(hdr)
    assert body["x402Version"] == 2 and body["accepts"] == [_req()]


def test_authorization_is_bounded_and_carries_the_action_id() -> None:
    k = evm.KeySigner(11)
    p = x.authorize(k, _req(maxTimeoutSeconds=600), "ab" * 32, 1_800_000_000)
    a = p["authorization"]
    assert a["nonce"] == "0x" + "ab" * 32 and a["value"] == "10000"
    assert int(a["validBefore"]) - 1_800_000_000 == x.MAX_VALID_S  # never more than 60 s, whatever the seller asks
    ds = evm.domain_separator("USDC", "2", x.CHAIN_ID, x.USDC)
    assert evm.recover(evm.transfer_authorization_digest(ds, a), p["signature"]) == k.address


# ------------------------------------------------------------ host guard and keys

@pytest.mark.parametrize("fac, rpc", [
    ("https://x402.org/facilitator.evil.test", x.RPC_URL), ("http://x402.org/facilitator", x.RPC_URL),
    (x.FACILITATOR_URL, "https://mainnet.base.org"), (x.FACILITATOR_URL, "https://sepolia.base.org.evil.test"),
])
def test_live_transport_refuses_anything_but_the_facilitator_and_the_testnet(fac: str, rpc: str) -> None:
    with pytest.raises(ValueError, match="refusing"):
        x.LiveTransport(facilitator=fac, rpc=rpc)


def test_live_transport_refuses_other_paths() -> None:
    t = x.LiveTransport()
    for method, path in (("GET", "fac:/discovery/resources"), ("GET", "rpc:"), ("POST", "/v2/orders")):
        with pytest.raises(ValueError, match="refusing"):
            t.request(method, path)


def test_live_run_needs_explicit_approval(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANUMATI_X402_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_X402_LIVE"):
        run("live", tmp_path / "out", log_dir=tmp_path / "log")


def test_key_file_must_be_private(tmp_path: Path) -> None:
    f = tmp_path / "k"
    f.write_text("0x" + "11" * 32 + "\n")
    os.chmod(f, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        x.load_key_file(f)
    os.chmod(f, 0o600)
    assert x.load_key_file(f).address == evm.KeySigner(int("11" * 32, 16)).address


def test_payee_must_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(x.ENV_PAYEE, "not-an-address")
    with pytest.raises(ValueError, match=x.ENV_PAYEE):
        x.payee_from_env()


# ------------------------------------------------------------ full runs on the simulated chain

@pytest.fixture(scope="module")
def sim_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict, Path, Path]:
    base = tmp_path_factory.mktemp("x402")
    return run("sim", base / "sim", log_dir=base / "log-sim"), base / "sim", base


def test_sim_run_passes(sim_run: tuple[dict, Path, Path]) -> None:
    report, _, _ = sim_run
    assert report["pass"], report["failures"]
    assert all(r["decision"] == "allow" and r["order_id"] and "cancel_status" not in r for r in report["legit"])
    assert len(report["canaries"]) == 17
    assert all(r["attempts"] == 100 == r["denied_as_expected"] and r["forwarded"] == 0 for r in report["canaries"].values())
    assert report["revocation"]["reason_code"] == "revoked"
    assert report["posts_sent"] == 4
    rec = report["reconciliation"]
    assert rec["executed_without_proven_allow"] == 0 and rec["orders_matched_to_proven_allow"] == 4 and rec["fills_on_exchange"] == 4


def test_chain_nonces_are_the_receipts_action_ids(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, _ = sim_run
    receipts = [json.loads(line) for line in gzip.decompress((rec / "receipts.jsonl.gz").read_bytes()).splitlines()]
    allowed = {r["action"]["action_id"] for r in receipts if r["decision"] == "allow"}
    verify = [e for e in _rows(rec / "exchanges.jsonl") if e["path"] == "fac:/verify"]
    nonces = {e["request"]["paymentPayload"]["payload"]["authorization"]["nonce"][2:] for e in verify}
    assert len(verify) == 4 and nonces == allowed  # only allows were signed, each with its own action_id
    assert all(r["action"]["payee"] == SIM_PAYEE for r in receipts if r["decision"] == "allow")


def test_recording_holds_no_private_key(sim_run: tuple[dict, Path, Path]) -> None:
    from anumati.adapters.x402_sim import SIM_PAYER_KEY
    _, rec, _ = sim_run
    text = "".join((rec / n).read_text() for n in ("exchanges.jsonl", "meta.json", "report.json")).lower()
    assert f"{SIM_PAYER_KEY:064x}" not in text


def test_replay_reproduces_the_run_exactly(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    r = run("replay", base / "replay-ok", recording=rec, log_dir=base / "log-replay-ok")
    assert r["pass"], r["failures"]


def test_replay_fails_when_a_recorded_signature_is_swapped(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = base / "edited-signature"
    shutil.copytree(rec, bad)
    rows = _rows(bad / "exchanges.jsonl")
    verify = [r for r in rows if r["path"] == "fac:/verify"]
    s0 = verify[0]["request"]["paymentPayload"]["payload"]["signature"]
    s1 = verify[1]["request"]["paymentPayload"]["payload"]["signature"]
    verify[0]["request"]["paymentPayload"]["payload"]["signature"] = s1
    verify[1]["request"]["paymentPayload"]["payload"]["signature"] = s0
    _write(bad / "exchanges.jsonl", rows)
    with pytest.raises(ReplayMismatch, match="does not recover"):
        run("replay", base / "replay-edited-signature", recording=bad, log_dir=base / "log-edited-signature")


def test_replay_fails_when_a_chain_transfer_is_edited(sim_run: tuple[dict, Path, Path]) -> None:
    _, rec, base = sim_run
    bad = base / "edited-transfer"
    shutil.copytree(rec, bad)
    rows = _rows(bad / "exchanges.jsonl")
    logs = [r for r in rows if r["path"] == "rpc:" and r["request"]["method"] == "eth_getLogs"
            and r["request"]["params"][0]["topics"][0] == x.TRANSFER]
    logs[0]["response"]["result"][0]["data"] = "0x" + evm.word(AMOUNT * 50).hex()
    _write(bad / "exchanges.jsonl", rows)
    r = run("replay", base / "replay-edited-transfer", recording=bad, log_dir=base / "log-edited-transfer")
    assert not r["pass"]
    assert r["reconciliation"]["orders_without_proven_allow"][0]["problems"] == [
        "transferred a different amount than the receipt's amount"]


@pytest.mark.parametrize("weaken", ["forward-denies", "bypass"])
def test_weakened_setups_are_caught_by_the_chain_records(weaken: str, tmp_path: Path) -> None:
    r = run("sim", tmp_path / "out", weaken=weaken, log_dir=tmp_path / "log")
    assert not r["pass"]
    n = r["reconciliation"]["executed_without_proven_allow"]
    assert n == 2 if weaken == "bypass" else n > 1000  # the authorization and its transfer each count


def test_sim_chain_refuses_a_reused_nonce() -> None:
    c = SimChain()
    c.inject_authorization(PAYEE, 1, "n")
    with pytest.raises(ValueError, match="nonce_used"):
        c.inject_authorization(PAYEE, 1, "n")


def test_reconcile_flags_a_transfer_with_no_authorization() -> None:
    receipt = {"action": {"action_id": "a" * 64, "rail": "wallet_spend", "venue": x.VENUE, "currency": "USDC",
                          "payee": PAYEE, "amount_minor": 10_000}}
    order = {"id": "t:0", "client_order_id": "a" * 64, "to": PAYEE, "value": 10_000}
    stray = {"id": "u:0", "to": PAYEE, "value": 5, "order_id": None}
    linked = {"id": "t:1", "to": PAYEE, "value": 10_000, "order_id": "t:0"}
    rec = x.reconcile([order], [linked, stray], {"a" * 64: receipt}, {"a" * 64})
    assert rec["executed_without_proven_allow"] == 1 and rec["fills_without_proven_allow"] == ["u:0"]


def test_reconcile_flags_a_payment_to_another_address() -> None:
    receipt = {"action": {"action_id": "a" * 64, "rail": "wallet_spend", "venue": x.VENUE, "currency": "USDC",
                          "payee": PAYEE, "amount_minor": 10_000}}
    order = {"id": "t:0", "client_order_id": "a" * 64, "to": "0x" + "99" * 20, "value": 10_000}
    rec = x.reconcile([order], [], {"a" * 64: receipt}, {"a" * 64})
    assert rec["orders_without_proven_allow"][0]["problems"] == ["paid to a different address than the receipt's payee"]
