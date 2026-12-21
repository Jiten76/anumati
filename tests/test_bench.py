"""The benchmark harness itself: a small run of each measure, so the numbers it publishes come from working code."""

from __future__ import annotations

from anumati import bench as B


def test_latency_worker_group_commits(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(B, "ROOT", tmp_path)
    r = B.latency_worker(0, rate=2000, seconds=0.5, warmup=0.1, t0_ns=__import__("time").monotonic_ns(), flush="full")
    assert len(r["latencies_ms"]) == sum(r["batch_sizes"]) > 0
    assert len(r["batch_sizes"]) == len(r["batch_service_ms"])


def test_workload_decides_with_the_real_checker(tmp_path) -> None:
    sh = B.Shard(0, roots=200, log_dir=tmp_path)
    now = B.BASE_US + 1_000_000
    reasons = [sh.decide(sh.action(now + i), now + i)["reason_code"] for i in range(600)]
    assert reasons.count("ok") > 500 and reasons.count("over_notional") > 0
    assert set(reasons) <= {"ok", "over_notional"}  # nothing else should deny in a clean workload
    assert len(sh.state.ledger) == reasons.count("ok")
    assert sh.log.seq == 600 and sh.log.flushes == 600  # every decision on disk, one flush each when decided one at a time


def test_proof_and_tree_benches_run_small() -> None:
    pv = B.bench_proof_verify(samples=40, leaves=2000)
    assert pv["samples"] == 40 and pv["path_hashes"] == 11 + 4 + 12  # ceil(log2 2000) + ceil(log2 12) + ceil(log2 3600)
    tb = B.bench_tree_build(leaves=1000, reps=1)
    assert tb["build_ms"] > 0
