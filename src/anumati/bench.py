"""Latency, throughput, proof-verification and tree-build benchmarks (addendum "Performance";
SPEC B3 and the unit-economics table). Local harness only; every number is labelled
with the machine it ran on.

Run: PYTHONPATH=src python3 -m anumati.bench [--seconds S] [--workers W]

A *decision* is what a boundary does per action: ``check()``, build the receipt
body, seal it (canonical encoding and leaf hash at decision time), write it to the
region's durable decision log, apply it to region state, and flush the log to
stable storage before the answer counts as given (``anumati.decisionlog``). One
flush covers every decision waiting when it starts (group commit), so under load
several decisions share a flush. ``--flush full`` (the default) is the real
thing: ``F_FULLFSYNC`` on macOS. ``os`` (plain fsync) and ``none`` exist only to
show what the flush costs; they are labelled in the report and never gate. Workers are separate processes on one machine (one node),
each owning a disjoint shard of delegations: every limit Anumati enforces is
scoped to one root human's tree, so shards by root never share state.

The workload is synthetic and seeded: per shard 2,000 human roots; chains of 1 hop
(60%), 2 hops (30%) or 3 hops (10%); rails US equity orders 50%, event-contract
orders 20% (with market caps), wallet spend 15%, ACH 15%; about 3% of actions are
over their per-action cap and are denied. Region state is real: the ledger grows
with every allow for the whole run.

Measures (targets from frozen/policy.json):

* latency (the decision, owner decision 2026-12-21 to split B3): open loop.
  Each worker gets Poisson arrivals at a fixed rate, all workers at once, so the
  node runs at sustained load. Latency is completion minus *scheduled* arrival,
  so time spent queued behind a slow decision counts. A decision here is check,
  seal, log append and state update, without the flush. Targets: p99 <=
  decision_p99_ms, p99.9 <= decision_p999_ms.
* commit (the durable commit, published, no frozen target): the same open loop
  with every answer held until its full flush, at several offered loads, so the
  report shows where durable latency bends. It is the budget a caller must allow
  on top of the decision on the machine named in the report.
* throughput: closed loop, every worker deciding as fast as it can. Published,
  with no target; the 50,000/s peak is a design assumption, never a measurement.
* proof_verify: one region-second of 50,000 receipts closed into a signed hour;
  a sample of proofs each verified by the standalone verifier with its signature
  cache cleared first (cold, the honest single-proof cost). Target p99 <= proof_verify_p99_ms.
* tree_build: one 50,000-leaf second tree, reported as the share of one core
  needed to build a tree like it every second.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import multiprocessing as mp
import os
import platform
import random
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.harness import _receipt_body, load_frozen
from anumati.ids import synthetic_action_id
from anumati.receipt import seal

ROOT = Path(__file__).resolve().parents[2]
BASE_US = int(datetime(2026, 12, 20, 18, 0, tzinfo=UTC).timestamp()) * 1_000_000
BIG = 10**12

SCOPES: dict[str, dict[str, Any]] = {
    "equity": {"order": {"instrument_classes": ["us_equity"], "sides": ["buy", "sell"], "venues": ["sim"]}},
    "event": {"order": {"instrument_classes": ["event_contract"], "sides": ["buy", "sell"], "venues": ["sim"], "market_caps_minor": {"MKT-A": BIG, "MKT-B": BIG}}},
    "wallet": {"wallet_spend": {"assets": ["USDC"], "payee_allowlist": ["0xpayee01"], "venues": ["x402-sim"]}},
    "ach": {"ach": {"directions": ["debit", "credit"], "counterparty_classes": ["own_linked_account"], "venues": ["ach-sim"]}},
}
RAIL_OF = {"equity": "order", "event": "order", "wallet": "wallet_spend", "ach": "ach"}


def _pct(xs: list[float], q: float) -> float:
    s = sorted(xs)
    return s[max(0, math.ceil(q * len(s)) - 1)]


class Shard:
    """One worker's delegations, keys and region state."""

    def __init__(self, shard: int, roots: int = 2000, seed: int = 20261221, flush: str = "full", log_dir: Path | None = None) -> None:
        pol, _ = load_frozen()
        self.policy_doc = pol
        self.policy = Policy.from_frozen(pol)
        self.reg = Registry()
        self.state = RegionState(region="r01", policy_versions={pol["policy_version"]}, revocation_watermark_us=0)
        self.rng = random.Random(seed * 1000 + shard)
        self.leaves: list[tuple[str, str, str, str]] = []  # (actor, leaf hash, human, kind)
        self.n = 0
        self.shard = shard
        limits = {"notional_cap_minor": BIG, "per_action_cap_minor": 100_000, "velocity": {"max_actions": 10**7, "per_seconds": 3600}}
        common = {"region_shares_minor": {"r01": BIG}, "not_before_us": BASE_US - 3_600_000_000, "expires_us": BASE_US + 86_400_000_000}
        for i in range(roots):
            kind = self.rng.choices(list(SCOPES), weights=[50, 20, 15, 15])[0]
            depth = self.rng.choices([1, 2, 3], weights=[60, 30, 10])[0]
            names = [f"human:b{shard}-{i}"] + [f"agent:b{shard}-{i}-{d}" for d in range(depth)]
            parent = None
            for d in range(depth):
                key = harness_private_key(names[d])
                self.reg.add_key(names[d], key.public_key())
                g = sign_grant({"grantor": names[d], "grantee": names[d + 1], "parent": parent, "rails": [RAIL_OF[kind]],
                                "scope": SCOPES[kind], "limits": limits, "nonce": f"b{shard}-{i}-{d}", **common}, key)
                parent = self.reg.add(g)
            assert parent is not None  # depth >= 1, so at least one grant was added
            self.leaves.append((names[-1], parent, names[0], kind))
        path = (log_dir or ROOT / "build" / "bench" / "logs") / f"shard-{shard}.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")  # a benchmark scratch log, rewritten every run like report.json
        self.log, _ = DecisionLog.open(path, self.state, self.reg, level=flush)
        self.flush = flush

    def action(self, now_us: int) -> dict[str, Any]:
        actor, leaf, human, kind = self.leaves[self.rng.randrange(len(self.leaves))]
        self.n += 1
        amount = 100_001 if self.rng.random() < 0.03 else self.rng.randrange(100, 100_000)
        a: dict[str, Any] = {"action_id": synthetic_action_id(f"b{self.shard}-{self.n}"), "by": actor, "grant": leaf, "principal_account": human,
                             "rail": RAIL_OF[kind], "amount_minor": amount, "client_ts_us": now_us, "policy_version": "p1"}
        if kind in ("equity", "event"):
            a.update(venue="sim", side=self.rng.choice(["buy", "sell"]), quantity=1, currency="USD",
                     instrument_class="us_equity" if kind == "equity" else "event_contract")
            if kind == "event":
                a["market"] = self.rng.choice(["MKT-A", "MKT-B"])
        elif kind == "wallet":
            a.update(venue="x402-sim", currency="USDC", payee="0xpayee01")
        else:
            a.update(venue="ach-sim", currency="USD", direction=self.rng.choice(["debit", "credit"]), payee_class="own_linked_account")
        return a

    def _body(self, a: Any, res: Any, t: int, st: RegionState) -> dict[str, Any]:
        return _receipt_body(a, res, t, st, self.policy_doc)

    def decide_batch(self, items: list[tuple[dict[str, Any], int]]) -> list[dict[str, Any]]:
        """Decide in arrival order, then one flush; the receipts are on disk when this returns."""
        self.state.revocation_watermark_us = max(t for _, t in items)  # revocation feed current (the revocation harness covers lag)
        return self.log.decide(items, self.state, self.reg, self.policy, self._body)

    def decide(self, action: dict[str, Any], now_us: int) -> dict[str, Any]:
        return self.decide_batch([(action, now_us)])[0]


def _clock(t0_ns: int) -> int:
    return BASE_US + (time.monotonic_ns() - t0_ns) // 1000


def throughput_worker(shard: int, seconds: float, warmup: float, t0_ns: int, flush: str = "full", batch: int = 32) -> dict[str, Any]:
    sh = Shard(shard, flush=flush)

    def one_batch() -> list[dict[str, Any]]:
        now = _clock(t0_ns)
        return sh.decide_batch([(sh.action(now), now) for _ in range(batch)])

    end_warm = time.monotonic() + warmup
    while time.monotonic() < end_warm:
        one_batch()
    count, allows = 0, 0
    flushes0 = sh.log.flushes
    start = time.monotonic()
    stop = start + seconds
    while time.monotonic() < stop:
        rs = one_batch()
        count += len(rs)
        allows += sum(r["decision"] == "allow" for r in rs)
    el = time.monotonic() - start
    sh.log.close()
    return {"shard": shard, "decisions": count, "seconds": el, "per_s": count / el, "allows": allows, "ledger": len(sh.state.ledger),
            "flushes": sh.log.flushes - flushes0}


class GcPauses:
    """Times every garbage-collector pass, so a latency tail can be attributed rather than guessed."""

    def __init__(self) -> None:
        import gc

        self.pauses: list[tuple[int, float]] = []  # (generation, ms)
        self._t = 0
        gc.callbacks.append(self._cb)

    def _cb(self, phase: str, info: dict[str, Any]) -> None:
        if phase == "start":
            self._t = time.perf_counter_ns()
        else:
            self.pauses.append((info["generation"], (time.perf_counter_ns() - self._t) / 1e6))

    def summary(self) -> dict[str, Any]:
        by: dict[int, list[float]] = {}
        for g, ms in self.pauses:
            by.setdefault(g, []).append(ms)
        return {str(g): {"count": len(v), "max_ms": round(max(v), 2), "total_ms": round(sum(v), 1)} for g, v in sorted(by.items())}


def latency_worker(shard: int, rate: float, seconds: float, warmup: float, t0_ns: int, gc_mode: str = "default",
                   flush: str = "full", max_batch: int = 64) -> dict[str, Any]:
    import gc

    sh = Shard(shard, flush=flush)
    if gc_mode == "freeze":
        gc.collect()
        gc.freeze()  # setup objects (registry, keys) move out of the collector's reach
    pauses = GcPauses()
    slow: list[tuple[float, float, float]] = []  # (s into the run, latency ms, own batch service ms) for any decision over 20 ms
    rng = random.Random(shard)
    lat: list[float] = []
    flush_ms: list[float] = []
    batch_sizes: list[int] = []
    reasons: dict[str, int] = {}
    nxt = time.monotonic_ns()
    measure_from = nxt + int(warmup * 1e9)
    end = measure_from + int(seconds * 1e9)
    nxt += int(rng.expovariate(rate) * 1e9)  # first scheduled arrival
    while nxt < end:
        gap = nxt - time.monotonic_ns()
        if gap > 300_000:
            time.sleep((gap - 200_000) / 1e9)  # idle like a server, then spin the last 0.2 ms for an exact start
        while time.monotonic_ns() < nxt:
            pass
        # Everything that has arrived by now goes into one batch and one flush (group commit).
        due: list[int] = []
        now_ns = time.monotonic_ns()
        while nxt <= now_ns and nxt < end and len(due) < max_batch:
            due.append(nxt)
            nxt += int(rng.expovariate(rate) * 1e9)
        started = time.monotonic_ns()
        now_us = _clock(t0_ns)
        items = [(sh.action(BASE_US + (t - t0_ns) // 1000), now_us) for t in due]
        sh.state.revocation_watermark_us = now_us
        rs = sh.log.decide(items, sh.state, sh.reg, sh.policy, sh._body) if items else []
        done = time.monotonic_ns()
        if due and due[0] >= measure_from:
            batch_sizes.append(len(due))
            flush_ms.append((done - started) / 1e6)
            for t, r in zip(due, rs, strict=False):
                lat.append((done - t) / 1e6)
                if lat[-1] > 20:
                    slow.append((round((t - measure_from) / 1e9, 3), round(lat[-1], 1), round((done - started) / 1e6, 2)))
                reasons[r["reason_code"]] = reasons.get(r["reason_code"], 0) + 1
    sh.log.close()
    return {"shard": shard, "latencies_ms": lat, "reasons": reasons, "ledger": len(sh.state.ledger), "gc": pauses.summary(), "slow": slow[:200],
            "batch_sizes": batch_sizes, "batch_service_ms": flush_ms}


def _pool_run(fn: Any, args: list[tuple[Any, ...]]) -> list[Any]:
    ctx = mp.get_context("spawn")
    with ctx.Pool(len(args)) as pool:
        return pool.starmap(fn, args)


def bench_throughput(workers: int, seconds: float, flush: str = "full", batch: int = 32) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    one = _pool_run(throughput_worker, [(0, seconds, 2.0, t0, flush, batch)])[0]
    t0 = time.monotonic_ns()
    unflushed = _pool_run(throughput_worker, [(0, seconds, 2.0, t0, "none", batch)])[0]
    t0 = time.monotonic_ns()
    many = _pool_run(throughput_worker, [(w, seconds, 2.0, t0, flush, batch) for w in range(workers)])
    node = sum(m["per_s"] for m in many)
    return {"flush": flush, "batch": batch, "single_process_per_s": round(one["per_s"]), "single_process_no_flush_per_s": round(unflushed["per_s"]),
            "node_per_s": round(node), "workers": workers, "seconds": seconds,
            "flushes_per_s_node": round(sum(m["flushes"] for m in many) / seconds),
            "ledger_end_per_worker": [m["ledger"] for m in many], "allow_share": round(sum(m["allows"] for m in many) / sum(m["decisions"] for m in many), 3),
            "nodes_for_50000_per_s": math.ceil(50_000 / node) if node else None}


def bench_latency(workers: int, rate: float, seconds: float, gc_mode: str = "default", flush: str = "full") -> dict[str, Any]:
    t0 = time.monotonic_ns()
    res = _pool_run(latency_worker, [(w, rate, seconds, 2.0, t0, gc_mode, flush) for w in range(workers)])
    sizes = [x for r in res for x in r["batch_sizes"]]
    service = [x for r in res for x in r["batch_service_ms"]]
    lat = [x for r in res for x in r["latencies_ms"]]
    reasons: dict[str, int] = {}
    for r in res:
        for k, v in r["reasons"].items():
            reasons[k] = reasons.get(k, 0) + v
    return {"flush": flush, "workers": workers, "rate_per_worker": rate, "offered_per_s": rate * workers, "seconds": seconds, "decisions": len(lat),
            "batches": len(sizes), "batch_size_mean": round(sum(sizes) / len(sizes), 2) if sizes else 0, "batch_size_max": max(sizes, default=0),
            "batch_service_ms": {"p50": round(_pct(service, 0.5), 3), "p99": round(_pct(service, 0.99), 3), "max": round(max(service, default=0), 3)},
            "p50_ms": round(_pct(lat, 0.5), 3), "p99_ms": round(_pct(lat, 0.99), 3), "p999_ms": round(_pct(lat, 0.999), 3),
            "max_ms": round(max(lat), 3), "reasons": reasons, "ledger_end_per_worker": [r["ledger"] for r in res],
            "gc_mode": gc_mode, "gc_by_worker": [r["gc"] for r in res],
            "slow_service_ms_max": max((x[2] for r in res for x in r["slow"]), default=0.0), "slow_examples": [r["slow"][:5] for r in res]}


def bench_proof_verify(samples: int = 5000, leaves: int = 50_000) -> dict[str, Any]:
    from anumati.evidence import close_hour, hour_signer_key, pinned_key_document

    sh = Shard(99, roots=50)
    hour_s = BASE_US // 1_000_000
    t_us = (hour_s + 1800) * 1_000_000 + 500_000
    base = sh.decide(sh.action(t_us), t_us)
    from anumati.receipt import body_of
    body = body_of(base)
    receipts = []
    for i in range(leaves):  # one region-second at the 50,000/s design peak; bodies differ by action id
        b = json.loads(json.dumps(body))
        b["action"]["action_id"] = synthetic_action_id(f"pv-{i}")
        receipts.append(seal(b))
    t = time.perf_counter()
    closed = close_hour(receipts, hour_s, hour_signer_key(), check_leaves=False)
    close_s = time.perf_counter() - t
    spec = importlib.util.spec_from_file_location("anumati_standalone_verify", ROOT / "src" / "anumati" / "verify.py")
    assert spec is not None and spec.loader is not None
    V = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(V)
    key, kid, ctx = V.load_key(pinned_key_document())
    picks = set(random.Random(7).sample(range(leaves), samples))
    times, sizes = [], []
    for pos, proof in closed.proofs():
        if pos not in picks:
            continue
        V._SIG_CACHE.clear()
        t = time.perf_counter()
        errs = V.verify_proof(proof, key, kid, ctx)
        times.append((time.perf_counter() - t) * 1000)
        assert not errs, errs
        sizes.append(len(proof["receipt"]["root_ref"]["path"]) + len(proof["cross"]["path"]) + len(proof["hour"]["path"]))
    return {"leaves_in_second": leaves, "samples": len(times), "cold": True, "p50_ms": round(_pct(times, 0.5), 4),
            "p99_ms": round(_pct(times, 0.99), 4), "max_ms": round(max(times), 4), "path_hashes": max(sizes),
            "close_hour_s": round(close_s, 2)}


def bench_tree_build(leaves: int = 50_000, reps: int = 5) -> dict[str, Any]:
    import hashlib

    from anumati.merkle import Tree

    hs = [hashlib.sha256(b"\x00" + i.to_bytes(8, "big")).digest() for i in range(leaves)]
    best = float("inf")
    for _ in range(reps):
        t = time.perf_counter()
        Tree(hs)
        best = min(best, time.perf_counter() - t)
    return {"leaves": leaves, "build_ms": round(best * 1000, 2), "share_of_one_core_at_50000_per_s": round(best, 4)}


def hardware() -> dict[str, Any]:
    import subprocess

    cpu = platform.processor()
    mem = None
    if sys.platform == "darwin":
        cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip()
        mem = int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True).stdout.strip())
    import cryptography

    return {"cpu": cpu, "cores": os.cpu_count(), "load_average_at_start": [round(x, 2) for x in os.getloadavg()], "memory_bytes": mem, "os": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(), "cryptography": cryptography.__version__}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=20)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--rate", type=float, default=1000, help="open-loop arrivals per second per worker")
    ap.add_argument("--gc", choices=["default", "freeze"], default="default")
    ap.add_argument("--flush", choices=["full", "os", "none"], default="full", help="full is the real thing; os and none only show what the flush costs")
    ap.add_argument("--only", choices=["latency", "commit", "throughput", "proof", "tree"])
    ap.add_argument("--commit-rates", default="25,50,125,250", help="per-worker offered rates for the durable commit curve")
    ap.add_argument("--report", default="build/bench/report.json")
    args = ap.parse_args(argv)
    pol, _ = load_frozen()
    tg = pol["targets"]
    out: dict[str, Any] = {"schema": "anumati.bench-report/0", "label": "local harness, synthetic workload, seed 20261221", "hardware": hardware()}
    problems: list[str] = []
    if args.only in (None, "tree"):
        out["tree_build"] = bench_tree_build()
        print(f"tree build: 50,000 leaves in {out['tree_build']['build_ms']} ms, {out['tree_build']['share_of_one_core_at_50000_per_s']:.1%} of one core at 50,000/s")
    if args.only in (None, "proof"):
        pv = out["proof_verify"] = bench_proof_verify()
        print(f"proof verify (cold, {pv['path_hashes']} path hashes, 50,000-leaf second): p50 {pv['p50_ms']} ms, p99 {pv['p99_ms']} ms, max {pv['max_ms']} ms over {pv['samples']} proofs; target p99 <= {tg['proof_verify_p99_ms']} ms")
        if pv["p99_ms"] > tg["proof_verify_p99_ms"]:
            problems.append(f"proof verify p99 {pv['p99_ms']} ms over {tg['proof_verify_p99_ms']} ms")
    if args.only in (None, "throughput"):
        th = out["throughput"] = bench_throughput(args.workers, args.seconds, args.flush)
        print(f"throughput, flush {th['flush']}, batches of {th['batch']}: {th['single_process_per_s']}/s on one process "
              f"({th['single_process_no_flush_per_s']}/s with no flush), {th['node_per_s']}/s on {th['workers']} processes (one node, "
              f"{th['flushes_per_s_node']} flushes/s); "
              f"{th['nodes_for_50000_per_s']} such nodes for the 50,000/s design peak (arithmetic, not measured)")
    if args.only in (None, "latency"):
        la = out["latency"] = bench_latency(args.workers, args.rate, args.seconds, args.gc, "none")
        la["measures"] = "the decision: check, seal, log append, state update; the flush is the commit, measured separately"
        print(f"decision latency at {la['offered_per_s']:.0f}/s offered ({la['workers']} x {la['rate_per_worker']:.0f}/s, open loop, {la['decisions']} decisions, no flush): "
              f"p50 {la['p50_ms']} ms, p99 {la['p99_ms']} ms, p99.9 {la['p999_ms']} ms, max {la['max_ms']} ms; "
              f"targets p99 <= {tg['decision_p99_ms']}, p99.9 <= {tg['decision_p999_ms']}")
        if la["p99_ms"] > tg["decision_p99_ms"]:
            problems.append(f"decision p99 {la['p99_ms']} ms over {tg['decision_p99_ms']} ms")
        if la["p999_ms"] > tg["decision_p999_ms"]:
            problems.append(f"decision p99.9 {la['p999_ms']} ms over {tg['decision_p999_ms']} ms")
    if args.only in (None, "commit"):
        curve = []
        for r in [float(x) for x in args.commit_rates.split(",")]:
            c = bench_latency(args.workers, r, max(5.0, args.seconds / 2), args.gc, args.flush)
            curve.append({k: c[k] for k in ("flush", "offered_per_s", "decisions", "p50_ms", "p99_ms", "p999_ms", "max_ms",
                                            "batch_size_mean", "batch_service_ms")})
            print(f"durable commit at {c['offered_per_s']:.0f}/s offered, flush {c['flush']}: answer p50 {c['p50_ms']} ms, p99 {c['p99_ms']} ms, "
                  f"p99.9 {c['p999_ms']} ms (mean batch {c['batch_size_mean']}, batch service p99 {c['batch_service_ms']['p99']} ms); published, no target")
        out["commit"] = {"measures": "decision plus the full flush of its log before the answer (group commit); published budget, no frozen target",
                         "curve": curve}
    out["problems"] = problems
    p = Path(args.report)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=2) + "\n")
    for pr in problems:
        print("FAIL", pr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
