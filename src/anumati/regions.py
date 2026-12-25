"""Twelve-region revocation harness (addendum "Revocation"; SPEC B6 to B8; decision 0002).

Run: PYTHONPATH=src python3 -m anumati.regions [--scenario baseline|partition|forged|all] [--weaken X]

What runs:

* Twelve region processes (r01 to r12), each a separate OS process holding its
  own registry, RegionState and RegionView, and deciding actions with the real
  ``check()``. Every decision is sealed as a receipt in that process and
  written to the region's durable decision log (``anumati.decisionlog``, full
  flush) before the answer leaves; afterwards each log must hold exactly the
  receipts its region answered with.
* One revocation authority (in the parent) issuing signed records: a heartbeat
  every 50 ms and the scheduled revocations.
* A router that delivers every record to every region after a delay drawn from
  the published distribution (LATENCY below), so records arrive late, out of
  order, and sometimes dropped and resent. Regions talk only through OS pipes:
  no sockets, no network (M1 is offline).
* A load generator that sends actions to regions on a schedule, densest around
  each revocation's effective time (issued_at + T).

Clock: one shared monotonic clock (``time.monotonic_ns``, system-wide on macOS
and Linux), mapped onto the hour starting 2026-12-20T17:00Z. Each region reads
it at the moment it decides, so a region that is slow to process pays for it.

The auditor afterwards trusts no region's state. It uses only the authority's
signed records (signatures checked) and the sealed receipts (leaf hashes checked):

* violation: a receipt with decision allow, decided at or after a revocation's
  effective time, whose delegation chain contains the revoked grant. Target 0.
* visibility: for each revocation, the time from issued_at until the last region
  has applied it with no gap before it (its watermark passed issued_at). This
  comes from each region's own log, so it is a measurement, not evidence.

Scenarios:

* baseline: 1,000 revocations under the published distribution. Pass: p99
  visibility at or under 2,000 ms, 0 violations, every revocation reaches every region.
* partition: region r07 receives nothing for 6 s, then everything is released
  out of order. Pass: 0 violations; r07 denies stale_revocation_view while cut
  off; the revocations issued during the cut miss 2 s (the measure must show it).
* forged: for a fifth of the revocations an impostor delivers, first, a
  heartbeat with the same sequence number signed by the wrong key. Pass: every
  forgery rejected, every real revocation applied, 0 violations.

``--weaken`` switches off one region safeguard to show the harness notices:
contiguity (trust the newest record), signature (skip the record check),
watermark (pretend the view is always current). Each must produce violations.
"""

from __future__ import annotations

import argparse
import heapq
import json
import math
import multiprocessing as mp
import random
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.check import Policy, RegionState, refuse_malformed
from anumati.decisionlog import DecisionLog, read_frames
from anumati.grants import Grant, GrantRefused, Registry, harness_private_key, sign_grant
from anumati.harness import _receipt_body, load_frozen
from anumati.ids import synthetic_action_id
from anumati.receipt import body_of, verify_leaf
from anumati.revocation import Issuer, RegionView, authority_key, make_record, record_ok

ROOT = Path(__file__).resolve().parents[2]
BASE_US = int(datetime(2026, 12, 20, 17, 0, tzinfo=UTC).timestamp()) * 1_000_000
HEARTBEAT_MS = 50

# The published one-way delay distribution, authority to region, per record.
LATENCY: dict[str, Any] = {
    "base_ms": {"r01": 2, "r02": 8, "r03": 15, "r04": 25, "r05": 35, "r06": 45,
                "r07": 60, "r08": 75, "r09": 90, "r10": 110, "r11": 130, "r12": 150},
    "jitter": {"dist": "lognormal", "median_ms": 10, "sigma": 0.8},
    "spike": {"p": 0.01, "uniform_ms": [200, 1000]},
    "drop": {"p": 0.005, "resend_after_ms": 500},
}


def delay_ms(rng: random.Random, region: str) -> float:
    """One delivery delay; a dropped record is resent after the timeout, and may drop again."""
    total = 0.0
    while rng.random() < LATENCY["drop"]["p"]:
        total += LATENCY["drop"]["resend_after_ms"]
    total += LATENCY["base_ms"][region]
    total += rng.lognormvariate(math.log(LATENCY["jitter"]["median_ms"]), LATENCY["jitter"]["sigma"])
    if rng.random() < LATENCY["spike"]["p"]:
        total += rng.uniform(*LATENCY["spike"]["uniform_ms"])
    return float(total)


def harness_clock(t0_ns: int) -> int:
    return BASE_US + (time.monotonic_ns() - t0_ns) // 1000


# ---------------------------------------------------------------- region process

def region_main(region: str, conn: Any, t0_ns: int, grants: list[Grant], keys: dict[str, bytes], policy_doc: dict[str, Any], weaken: str | None,
                log_path: str, authority: bytes | None = None, live: bool = False) -> None:
    """``live`` (anumati.fleet, M15) also takes new grants and reports each revocation and decision as it happens."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    reg = Registry()
    for principal, raw in keys.items():
        reg.add_key(principal, Ed25519PublicKey.from_public_bytes(raw))
    refused: list[str] = []  # grants and calls this region would not take. Each is reported, and none may stop it.

    def load(g: Grant) -> None:
        try:
            reg.add(g)
        except GrantRefused as e:
            refused.append(f"grant {g.grant_hash}: {e}")
            if live:
                conn.send(("refused", region, refused[-1]))

    for g in grants:
        load(g)
    policy = Policy.from_frozen(policy_doc)
    view = RegionView(pub=Ed25519PublicKey.from_public_bytes(authority) if authority else authority_key().public_key(), weaken_contiguity=weaken == "contiguity", weaken_signature=weaken == "signature")
    state = RegionState(region=region, policy_versions={policy_doc["policy_version"]}, revocation_watermark_us=-1)
    state.revocations = view.revocations  # the checker reads the view's revocations directly
    log, _ = DecisionLog.open(Path(log_path), state, reg, level="full")  # emptied by the parent before the run: recovers nothing

    def receipt_of(a: Any, res: Any, t: int, st: RegionState) -> dict[str, Any]:
        return _receipt_body(a, res, t, st, policy_doc)
    applied_at: dict[int, int] = {}
    receipts: list[dict[str, Any]] = []
    lags_ms: list[float] = []
    lag_at: list[tuple[int, float]] = []
    conn.send(("ready", region))
    while True:
        # Take everything waiting. Revocation records are applied before any
        # decision, so the feed never queues behind a decision's disk flush; then
        # every waiting action is decided with one flush (group commit).
        msgs = [conn.recv()]
        while conn.poll():
            msgs.append(conn.recv())
        checks = []
        stop = False
        for msg in msgs:
            if msg[0] == "rec":
                for body in view.receive(msg[1]):
                    applied_at[body["seq"]] = harness_clock(t0_ns)
                    if live and body["kind"] == "revoke":
                        conn.send(("applied", region, body["seq"], applied_at[body["seq"]]))
            elif msg[0] == "grant":
                for principal, raw in msg[2].items():
                    reg.add_key(principal, Ed25519PublicKey.from_public_bytes(raw))
                load(msg[1])
            elif msg[0] == "check":
                try:
                    refuse_malformed(msg[1])
                    checks.append(msg[1])
                except ValueError as e:
                    refused.append(f"call: {e}")
            elif msg[0] == "stop":
                stop = True
        state.revocation_watermark_us = view.watermark_us
        if checks:
            now = harness_clock(t0_ns)
            if weaken == "watermark":
                state.revocation_watermark_us = now  # broken on purpose: claim a complete view
            for action in checks:
                lags_ms.append((now - action["client_ts_us"]) / 1000)
                lag_at.append(((now - BASE_US) // 1000, lags_ms[-1]))
            decided = log.decide([(a, now) for a in checks], state, reg, policy, receipt_of)  # on disk before anyone sees it
            receipts.extend(decided)
            if live:
                conn.send(("decided", region, decided))
            state.revocation_watermark_us = view.watermark_us
        if stop:
            log.close()
            conn.send(("done", region, {"receipts": receipts, "applied_at": applied_at, "rejected": view.rejected, "refused": refused,
                                         "duplicates": view.duplicates, "next_seq": view.next_seq, "lags_ms": lags_ms, "worst_lags": sorted(lag_at, key=lambda x: -x[1])[:5]}))
            return


# ---------------------------------------------------------------- scenario setup

@dataclass
class Plan:
    name: str
    families: int
    revoke_every_ms: int = 50
    first_revoke_ms: int = 3000
    partition: tuple[str, int, int] | None = None  # region, start ms, end ms
    forge_share: float = 0.0
    seed: int = 20261220
    grants: list[Grant] = field(default_factory=list)
    keys: dict[str, bytes] = field(default_factory=dict)
    revokes: list[tuple[int, str]] = field(default_factory=list)  # (ms offset, grant hash)
    actions: list[tuple[int, str, dict[str, Any]]] = field(default_factory=list)  # (ms offset, region, action)

    @property
    def end_ms(self) -> int:
        last = self.first_revoke_ms + (self.families - 1) * self.revoke_every_ms
        tail = 4500
        if self.partition:
            tail = max(tail, self.partition[2] - last + 3000)
        return last + tail


def build_plan(name: str, families: int, seed: int, regions: list[str], slo_ms: int, **kw: Any) -> Plan:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    p = Plan(name=name, families=families, seed=seed, **kw)
    rng = random.Random(seed)
    def split(cap: int) -> dict[str, int]:  # evenly, and together never over the cap (decision 0024)
        return dict.fromkeys(regions, cap // len(regions))

    scope = {"order": {"instrument_classes": ["us_equity"], "sides": ["buy", "sell"], "venues": ["sim"]}}
    for i in range(families):
        human, agent, sub = f"human:rv{i:05d}", f"agent:rv{i:05d}", f"agent:rv{i:05d}-sub"
        hk = harness_private_key(human)
        p.keys[human] = hk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        common = {"rails": ["order"], "scope": scope,
                  "not_before_us": BASE_US, "expires_us": BASE_US + 3_600_000_000}
        g0 = sign_grant({"grantor": human, "grantee": agent, "parent": None, "nonce": f"rv{i}-0", "region_shares_minor": split(10**9),
                         "limits": {"notional_cap_minor": 10**9, "per_action_cap_minor": 10**6, "velocity": {"max_actions": 10**6, "per_seconds": 3600}}, **common}, hk)
        p.grants.append(g0)
        chain_leaves = [(agent, g0.grant_hash)]
        if i % 2 == 0:  # half the families act through a subagent too: revoking g0 must cascade (A4)
            ak = harness_private_key(agent)
            p.keys[agent] = ak.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            g1 = sign_grant({"grantor": agent, "grantee": sub, "parent": g0.grant_hash, "nonce": f"rv{i}-1", "region_shares_minor": split(10**8),
                             "limits": {"notional_cap_minor": 10**8, "per_action_cap_minor": 10**5, "velocity": {"max_actions": 10**5, "per_seconds": 3600}}, **common}, ak)
            p.grants.append(g1)
            chain_leaves.append((sub, g1.grant_hash))
        r_ms = p.first_revoke_ms + i * p.revoke_every_ms
        p.revokes.append((r_ms, g0.grant_hash))
        times = [rng.uniform(r_ms - 1000, r_ms + slo_ms + 2000) for _ in range(20)]
        times += [rng.uniform(r_ms + slo_ms - 100, r_ms + slo_ms + 100) for _ in range(10)]  # the boundary
        for k, t in enumerate(times):
            by, leaf = rng.choice(chain_leaves)
            p.actions.append((int(t), rng.choice(regions), {
                "action_id": synthetic_action_id(f"rv-{i}-{k}"), "by": by, "grant": leaf, "principal_account": human,
                "rail": "order", "venue": "sim", "instrument_class": "us_equity", "side": "buy",
                "quantity": 1, "amount_minor": 100, "currency": "USD", "policy_version": "p1"}))
    p.actions.sort(key=lambda x: x[0])
    return p


# ---------------------------------------------------------------- the run

class Router:
    """Holds every in-flight message and delivers each at its due time, one writer per pipe."""

    def __init__(self, conns: dict[str, Any], t0_ns: int) -> None:
        self.conns, self.t0_ns = conns, t0_ns
        self.heap: list[tuple[int, int, str, Any]] = []
        self.cv = threading.Condition()
        self.n = 0
        self.closed = False

    def now_ms(self) -> float:
        return (time.monotonic_ns() - self.t0_ns) / 1e6

    def put(self, due_ms: float, region: str, msg: Any) -> None:
        with self.cv:
            self.n += 1
            heapq.heappush(self.heap, (int(due_ms * 1000), self.n, region, msg))
            self.cv.notify()

    def run(self) -> None:
        while True:
            with self.cv:
                while True:
                    if self.closed and not self.heap:
                        return
                    if self.heap:
                        wait = self.heap[0][0] / 1000 - self.now_ms()
                        if wait <= 0:
                            _, _, region, msg = heapq.heappop(self.heap)
                            break
                        self.cv.wait(wait / 1000)
                    else:
                        self.cv.wait(0.05)
            self.conns[region].send(msg)


def run_plan(plan: Plan, policy_doc: dict[str, Any], log_dir: Path, weaken: str | None = None) -> dict[str, Any]:
    regions = list(policy_doc["regions"])
    ctx = mp.get_context("spawn")
    t0_ns = time.monotonic_ns() + 2_000_000_000  # processes start before the clock's zero
    conns, procs = {}, []
    log_dir.mkdir(parents=True, exist_ok=True)
    for r in regions:
        (log_dir / f"{r}.log").write_bytes(b"")  # harness scratch, rewritten every run like report.json
    for r in regions:
        parent, child = ctx.Pipe()
        pr = ctx.Process(target=region_main, args=(r, child, t0_ns, plan.grants, plan.keys, policy_doc, weaken, str(log_dir / f"{r}.log")), daemon=True)
        pr.start()
        conns[r] = parent
        procs.append(pr)
    for r in regions:
        assert conns[r].recv() == ("ready", r)
    while time.monotonic_ns() < t0_ns:
        time.sleep(0.001)

    router = Router(conns, t0_ns)
    rng = random.Random(plan.seed ^ 0x5EED)
    issuer = Issuer()
    impostor = harness_private_key("signer:impostor")
    issued: list[dict[str, Any]] = []
    forged = 0

    def route(rec: dict[str, Any], sent_ms: float) -> None:
        nonlocal forged
        if rec["body"]["kind"] == "revoke" and rng.random() < plan.forge_share:
            b = rec["body"]
            fake = make_record(b["seq"], b["issued_at_us"], "heartbeat", None, impostor)
            forged += 1
            for r in regions:
                router.put(sent_ms + 1, r, ("rec", fake))  # arrives ahead of the real record
        for r in regions:
            due = sent_ms + delay_ms(rng, r)
            if plan.partition and r == plan.partition[0] and plan.partition[1] <= due < plan.partition[2]:
                due = plan.partition[2] + (due - sent_ms)  # held, then released out of order
            router.put(due, r, ("rec", rec))

    def authority() -> None:
        revokes = list(plan.revokes)
        next_hb = 0.0
        while True:
            now = router.now_ms()
            if now >= plan.end_ms:
                return
            while revokes and revokes[0][0] <= now:
                _, gh = revokes.pop(0)
                rec = issuer.issue(harness_clock(t0_ns), "revoke", gh)
                issued.append(rec)
                route(rec, router.now_ms())
            if now >= next_hb:
                rec = issuer.issue(harness_clock(t0_ns), "heartbeat")
                issued.append(rec)
                route(rec, router.now_ms())
                next_hb += HEARTBEAT_MS
            time.sleep(0.002)

    def load() -> None:
        for t_ms, region, action in plan.actions:
            wait = t_ms - router.now_ms()
            if wait > 0:
                time.sleep(wait / 1000)
            a = dict(action)
            a["client_ts_us"] = harness_clock(t0_ns)  # stamped by the client as it sends
            router.put(router.now_ms(), region, ("check", a))

    threads = [threading.Thread(target=router.run), threading.Thread(target=authority), threading.Thread(target=load)]
    started = time.perf_counter()
    for t in threads:
        t.start()
    threads[1].join()
    threads[2].join()
    while router.heap and router.now_ms() < plan.end_ms + 5000:
        time.sleep(0.05)
    with router.cv:
        router.closed = True
        router.cv.notify()
    threads[0].join()
    for r in regions:
        conns[r].send(("stop",))
    results = {}
    for r in regions:
        tag, region, data = conns[r].recv()
        results[region] = data
    for pr in procs:
        pr.join(timeout=10)
    out = audit(plan, policy_doc, issued, results, forged, weaken, time.perf_counter() - started)
    out["decision_logs"] = log_check(log_dir, results)
    return out


def log_check(log_dir: Path, results: dict[str, Any]) -> dict[str, Any]:
    """Each region's durable log must hold exactly the receipts it answered with, in order."""
    mismatched = []
    for region, data in sorted(results.items()):
        docs, _, torn = read_frames((log_dir / f"{region}.log").read_bytes())
        if torn or [d["receipt"]["receipt_id"] for d in docs] != [x["receipt_id"] for x in data["receipts"]]:
            mismatched.append(region)
    return {"dir": str(log_dir), "regions_matching": len(results) - len(mismatched), "mismatched": mismatched}


# ---------------------------------------------------------------- the auditor

def _pct(xs: list[float], q: float) -> float:
    if not xs:
        return float("nan")
    s = sorted(xs)
    return s[max(0, math.ceil(q * len(s)) - 1)]


def audit(plan: Plan, policy_doc: dict[str, Any], issued: list[dict[str, Any]], results: dict[str, Any], forged: int, weaken: str | None, seconds: float) -> dict[str, Any]:
    pub = authority_key().public_key()
    slo_us = policy_doc["revocation_slo_ms"] * 1000
    assert all(record_ok(r, pub) for r in issued), "an authority record does not verify"
    revoked = {r["body"]["grant"]: r["body"]["issued_at_us"] for r in issued if r["body"]["kind"] == "revoke"}
    by_seq = {r["body"]["seq"]: r["body"] for r in issued}

    violations, bad_leaf, decisions = [], 0, 0
    reasons: dict[str, int] = {}
    stale_by_region: dict[str, int] = {}
    allows_inside_window = 0
    lags = {r: d["lags_ms"] for r, d in results.items()}  # self-reported by each region: harness health, not evidence
    skew_examples: list[dict[str, Any]] = []
    for region, data in results.items():
        for rc in data["receipts"]:
            decisions += 1
            if verify_leaf(rc):
                bad_leaf += 1
                continue
            b = body_of(rc)
            reasons[b["reason_code"]] = reasons.get(b["reason_code"], 0) + 1
            if b["reason_code"] == "clock_skew" and len(skew_examples) < 10:
                skew_examples.append({"region": region, "at_ms": (b["decided_at"]["t_us"] - BASE_US) / 1000})
            if b["reason_code"] == "stale_revocation_view":
                stale_by_region[region] = stale_by_region.get(region, 0) + 1
            if b["decision"] != "allow":
                continue
            t = b["decided_at"]["t_us"]
            hits = [g for g in b["delegation_chain"] if g in revoked]
            for g in hits:
                if t >= revoked[g] + slo_us:
                    violations.append({"region": region, "action_id": b["action"]["action_id"], "late_ms": (t - revoked[g] - slo_us) / 1000})
                elif t >= revoked[g]:
                    allows_inside_window += 1

    vis_ms: list[float] = []
    missed: list[int] = []
    in_partition = over_slo = 0
    for seq, body in by_seq.items():
        if body["kind"] != "revoke":
            continue
        times = [results[r]["applied_at"].get(seq) for r in results]
        if any(x is None for x in times):
            missed.append(seq)
            continue
        v = (max(times) - body["issued_at_us"]) / 1000
        vis_ms.append(v)
        over_slo += v > policy_doc["revocation_slo_ms"]
        if plan.partition:
            off = (body["issued_at_us"] - BASE_US) / 1000
            # held at least T: issued no later than T before the region heals
            in_partition += plan.partition[1] <= off <= plan.partition[2] - policy_doc["revocation_slo_ms"]

    rejected = sum(d["rejected"] for d in results.values())
    return {
        "scenario": plan.name, "weaken": weaken, "seed": plan.seed, "seconds": round(seconds, 1),
        "revocations": len(revoked), "records": len(issued), "decisions": decisions,
        "violations": len(violations), "violation_examples": violations[:10], "bad_leaf": bad_leaf,
        "allows_after_issue_inside_window": allows_inside_window,
        "visibility_ms": {"p50": round(_pct(vis_ms, 0.50), 1), "p99": round(_pct(vis_ms, 0.99), 1), "max": round(max(vis_ms), 1) if vis_ms else None},
        "revocations_over_slo": over_slo, "revocations_never_applied_everywhere": len(missed),
        "revocations_issued_during_partition": in_partition,
        "stale_denies_by_region": stale_by_region, "reasons": reasons,
        "forged_injected": forged, "records_rejected": rejected,
        "delivery_lag_ms": {r: {"p99": round(_pct(x, 0.99), 1), "max": round(max(x), 1)} for r, x in sorted(lags.items())},
        "clock_skew_examples": skew_examples,
        "worst_lags_at_ms": {r: d["worst_lags"] for r, d in sorted(results.items())},
    }


def judge(r: dict[str, Any], slo_ms: int, regions: int) -> list[str]:
    """What must hold for the scenario to pass. Empty list = pass."""
    bad = []
    if r["violations"]:
        bad.append(f"{r['violations']} allow receipts after a revocation's effective time")
    if not r["allows_after_issue_inside_window"]:
        bad.append("nothing was allowed between a revocation and its effective time, so a deny afterwards shows nothing")
    if r["bad_leaf"]:
        bad.append(f"{r['bad_leaf']} receipts fail their leaf hash")
    if r.get("decision_logs", {}).get("mismatched"):
        bad.append(f"decision log differs from the answers in {r['decision_logs']['mismatched']}")
    if r["scenario"] == "baseline":
        if r["visibility_ms"]["p99"] > slo_ms:
            bad.append(f"visibility p99 {r['visibility_ms']['p99']} ms over the {slo_ms} ms SLO")
        if r["revocations_never_applied_everywhere"]:
            bad.append("a revocation never reached every region")
    if r["scenario"] == "partition":
        if not r["stale_denies_by_region"].get("r07"):
            bad.append("the cut-off region never denied stale_revocation_view")
        if r["revocations_over_slo"] < r["revocations_issued_during_partition"] or not r["revocations_issued_during_partition"]:
            bad.append("the visibility measure did not register the partition")
    if r["scenario"] == "forged":
        if r["records_rejected"] != r["forged_injected"] * regions or not r["forged_injected"]:
            bad.append(f"{r['records_rejected']} records rejected for {r['forged_injected']} forgeries x {regions} regions")
        if r["revocations_never_applied_everywhere"]:
            bad.append("a real revocation never reached every region")
    return bad


SCENARIOS: dict[str, dict[str, Any]] = {
    "baseline": {"families": 1000},
    "partition": {"families": 200, "partition": ("r07", 4000, 10000)},
    "forged": {"families": 200, "forge_share": 0.2},
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="all", choices=["all", *SCENARIOS])
    ap.add_argument("--families", type=int, help="override the scenario's revocation count")
    ap.add_argument("--weaken", choices=["contiguity", "signature", "watermark"])
    ap.add_argument("--seed", type=int, default=20261220)
    ap.add_argument("--report", default="build/revocation/report.json")
    args = ap.parse_args(argv)
    policy_doc, _ = load_frozen()
    slo = policy_doc["revocation_slo_ms"]
    names = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    logs = Path(args.report).parent / "logs" / (f"revocation-{args.weaken}" if args.weaken else "")  # a broken run never writes over a good one's logs
    reports, failed = [], False
    for name in names:
        kw = dict(SCENARIOS[name])
        if args.families:
            kw["families"] = args.families
        plan = build_plan(name, seed=args.seed, regions=policy_doc["regions"], slo_ms=slo, **kw)
        r = run_plan(plan, policy_doc, logs / name, args.weaken)
        r["problems"] = judge(r, slo, len(policy_doc["regions"]))
        failed |= bool(r["problems"])
        reports.append(r)
        v = r["visibility_ms"]
        print(f"{name}: {r['revocations']} revocations across 12 region processes, {r['decisions']} decisions; "
              f"visibility p50 {v['p50']} ms, p99 {v['p99']} ms, max {v['max']} ms; "
              f"{r['revocations_over_slo']} over {slo} ms; {r['violations']} allows after effective time; "
              f"stale denies {sum(r['stale_denies_by_region'].values())}; forged {r['forged_injected']}, rejected {r['records_rejected']}; "
              f"{r['seconds']} s -> {'PASS' if not r['problems'] else 'FAIL: ' + '; '.join(r['problems'])}")
    out = Path(args.report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"schema": "anumati.revocation-report/0", "latency": LATENCY, "heartbeat_ms": HEARTBEAT_MS,
                               "slo_ms": slo, "weaken": args.weaken, "scenarios": reports}, indent=2) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
