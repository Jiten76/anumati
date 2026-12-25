"""Revocation records, one region's view, and the twelve-region harness (SPEC B6 to B8, decision 0002)."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from anumati import regions as R
from anumati.grants import harness_private_key
from anumati.harness import load_frozen
from anumati.ids import synthetic_action_id
from anumati.receipt import seal
from anumati.revocation import Issuer, RegionView, authority_key, make_record, record_ok

PUB = authority_key().public_key()
POLICY, _ = load_frozen()


def _stream(n: int) -> list[dict]:
    iss = Issuer()
    out = []
    for i in range(n):
        out.append(iss.issue(1_000 + i, "revoke", f"{i:064x}") if i % 3 == 1 else iss.issue(1_000 + i, "heartbeat"))
    return out


def test_issue_times_strictly_increase() -> None:
    iss = Issuer()
    a, b = iss.issue(5, "heartbeat"), iss.issue(5, "heartbeat")
    assert b["body"]["issued_at_us"] > a["body"]["issued_at_us"] and b["body"]["seq"] == a["body"]["seq"] + 1


def test_watermark_waits_for_the_gap() -> None:
    recs = _stream(6)
    v = RegionView(pub=PUB)
    assert [b["seq"] for b in v.receive(recs[0])] == [1]
    assert v.receive(recs[2]) == [] and v.watermark_us == recs[0]["body"]["issued_at_us"]  # seq 3 waits for 2
    assert recs[1]["body"]["grant"] not in v.revocations
    assert [b["seq"] for b in v.receive(recs[1])] == [2, 3]
    assert v.watermark_us == recs[2]["body"]["issued_at_us"] and recs[1]["body"]["grant"] in v.revocations


def test_any_delivery_order_ends_in_the_same_view() -> None:
    recs = _stream(30)
    ref = RegionView(pub=PUB)
    for r in recs:
        ref.receive(r)
    for seed in range(20):
        shuffled = recs[:]
        random.Random(seed).shuffle(shuffled)
        v = RegionView(pub=PUB)
        for r in shuffled + shuffled[:5]:  # with some duplicates
            v.receive(r)
        assert (v.watermark_us, v.revocations, v.next_seq) == (ref.watermark_us, ref.revocations, ref.next_seq)


def test_forged_record_is_not_received_and_does_not_block_the_real_one() -> None:
    recs = _stream(3)
    real = recs[1]
    fake = make_record(real["body"]["seq"], real["body"]["issued_at_us"], "heartbeat", None, harness_private_key("signer:impostor"))
    v = RegionView(pub=PUB)
    v.receive(recs[0])
    assert v.receive(fake) == [] and v.rejected == 1 and v.next_seq == 2
    v.receive(real)
    assert real["body"]["grant"] in v.revocations


def test_malformed_records_are_rejected() -> None:
    good = _stream(2)[1]
    assert record_ok(good, PUB)
    variants = [
        {**good, "signature": good["signature"].upper()},
        {**good, "signature": good["signature"][:-2]},
        {"body": {**good["body"], "schema": "other/0"}, "signature": good["signature"]},
        {"body": {**good["body"], "grant": None}, "signature": good["signature"]},
        {"body": {**good["body"], "seq": True}, "signature": good["signature"]},
        {"body": good["body"]},
        "not a record",
    ]
    assert not any(record_ok(v, PUB) for v in variants)


def test_weakened_view_jumps_gaps_and_loses_late_records() -> None:
    """The harness switch must really break the safeguard, or the probe proves nothing."""
    recs = _stream(4)
    v = RegionView(pub=PUB, weaken_contiguity=True)
    v.receive(recs[0])
    v.receive(recs[3])
    assert v.watermark_us == recs[3]["body"]["issued_at_us"]  # claims seq 2's revocation is known
    v.receive(recs[1])
    assert recs[1]["body"]["grant"] not in v.revocations  # and then throws it away


def test_delay_is_seeded_and_never_below_the_region_base() -> None:
    a = [R.delay_ms(random.Random(7), "r12") for _ in range(3)]
    b = [R.delay_ms(random.Random(7), "r12") for _ in range(3)]
    assert a == b
    rng = random.Random(1)
    assert all(R.delay_ms(rng, r) >= R.LATENCY["base_ms"][r] for r in POLICY["regions"] for _ in range(200))


def _receipt(decision: str, t_us: int, chain: list[str]) -> dict:
    return seal({
        "schema": "anumati.receipt/1", "principal_ref": "0" * 64, "delegation_chain": chain, "scope_evaluated": [{} for _ in chain],
        "action": {"action_id": synthetic_action_id("x"), "rail": "order", "venue": "sim", "amount_minor": 1, "currency": "USD"},
        "decision": decision, "reason_code": "ok" if decision == "allow" else "revoked", "policy_ref": "0" * 64,
        "control_refs": ["PRA.PM.CN02"], "decided_at": {"t_us": t_us, "clock_source": "harness-monotonic", "skew_tolerance_ms": 500},
        "region": "r01", "revocation_watermark_us": 0, "check_version": "0",
    })


def test_auditor_counts_only_allows_at_or_after_the_effective_time() -> None:
    g = "a" * 64
    rec = Issuer().issue(10_000_000, "revoke", g)
    t_eff = 10_000_000 + POLICY["revocation_slo_ms"] * 1000
    receipts = [_receipt("allow", t_eff - 1, [g]), _receipt("allow", t_eff, ["b" * 64, g]), _receipt("deny", t_eff + 5, [g])]
    plan = R.Plan(name="unit", families=1)
    results = {"r01": {"receipts": receipts, "applied_at": {1: 10_100_000}, "rejected": 0, "duplicates": 0, "next_seq": 2, "lags_ms": [1.0], "worst_lags": []}}
    r = R.audit(plan, POLICY, [rec], results, 0, None, 0.0)
    assert r["violations"] == 1 and r["violation_examples"][0]["late_ms"] == 0
    assert r["allows_after_issue_inside_window"] == 1 and r["visibility_ms"]["p99"] == 100.0


def test_twelve_processes_forged_records_and_a_weakened_region(tmp_path: Path) -> None:
    """A short end-to-end run: real processes, real check(), every revocation record forged first."""
    slo = POLICY["revocation_slo_ms"]
    plan = R.build_plan("forged", families=8, seed=3, regions=POLICY["regions"], slo_ms=slo, forge_share=1.0)
    good = R.run_plan(plan, POLICY, tmp_path / "good")
    assert R.judge(good, slo, 12) == [], good
    assert good["forged_injected"] == 8 and good["records_rejected"] == 96 and good["decisions"] == 240
    assert any("nothing was allowed" in x for x in R.judge({**good, "allows_after_issue_inside_window": 0}, slo, 12))
    weak = R.run_plan(R.build_plan("forged", families=8, seed=3, regions=POLICY["regions"], slo_ms=slo, forge_share=1.0), POLICY, tmp_path / "weak", weaken="signature")
    assert weak["violations"] > 0


def test_a_broken_run_leaves_the_good_logs_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An outsider's rerun (2026-12-25) found the broken runs replacing the good run's 36 log files."""
    used: list[Path] = []

    def note(plan: R.Plan, policy_doc: dict, log_dir: Path, weaken: str | None = None) -> dict:
        used.append(log_dir)
        raise KeyboardInterrupt

    monkeypatch.setattr(R, "run_plan", note)
    for args in ([], ["--weaken", "watermark"], ["--weaken", "signature"], ["--weaken", "watermark", "--report", str(tmp_path / "weak" / "r.json")]):
        with pytest.raises(KeyboardInterrupt):
            R.main(["--scenario", "baseline", "--report", str(tmp_path / "good" / "r.json"), *args])
    assert len(set(used)) == 4 and used[0] == tmp_path / "good" / "logs" / "baseline"
