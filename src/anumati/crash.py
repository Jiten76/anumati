"""Crash harness for the durable decision log: kill -9, restart, check nothing was lost or doubled.

Run: PYTHONPATH=src python3 -m anumati.crash [--kills 200] [--weaken ack-before-write|no-recovery|no-repair]

What runs:

* A **node**: a separate OS process that recovers region r01 from its decision
  log, then decides batches of actions with the real ``check()`` through
  :meth:`DecisionLog.decide` (full flush), and answers each batch on stdout only
  after it is on disk. It never shuts down cleanly: every life ends in SIGKILL.
* A **driver** (this process) that plays the callers. It sends batches, reads the
  answers, kills the node, restarts it, and retries some of the actions whose
  answers it never got, with the same action id, as a real client would.

How each life ends (chosen at random per life):

* a timer: SIGKILL after a random 2 to 60 ms, wherever the node happens to be;
* a failpoint inside the node at an exact place: right after a frame is written
  but before the flush, right after the flush but before the answer is sent, or
  in the middle of writing a frame (the node writes a random prefix of the frame
  and kills itself, leaving a genuinely torn tail);
* the driver runs out of work for that life and kills the node anyway.

The workload is built to sit on the limits: tight notional caps and region
shares, event-market caps, velocity windows, duplicated nonces under one human,
and about 3% of actions resent under an id already answered. A simulated clock
(20 ms per action, the action's own timestamp equal to it) keeps the run
deterministic apart from where the kills land.

After the last life the auditor checks, using only the log file, the grant
bodies and the answers the driver received:

1. **No answered decision was lost.** Every answer the driver got is in the log
   with the same receipt id and decision.
2. **The log recovers.** Sequence numbers run 1..n with no gap, every receipt's
   leaf hash matches its body, and every torn tail was repaired.
3. **No action id was allowed twice.**
4. **Every limit holds**, recomputed from the logged allows with code written
   from the SPEC text, not by calling ``check()``: per-action caps, notional caps,
   the region share, event-market caps, velocity windows.
5. **Every nonce is bound to one grant.**
6. **Recovery is exact.** Replaying the logged decisions, in log order, through a
   fresh in-memory region with the original ``record()`` path and no crashes
   reproduces every receipt byte for byte. A crash changes nothing a caller can see,
   except that an action whose answer was lost comes back ``replayed`` on retry.
7. **A restarted node fails closed.** Before the revocation feed reaches it, every
   decision is ``stale_revocation_view``, or a denial from a rule ``check()``
   tests earlier (a duplicated nonce, for example).
8. **Every rule was exercised.** Each reason code the workload is built to hit
   occurred at least once.

``--weaken`` breaks one safeguard on purpose, and the harness must then fail:
``ack-before-write`` answers before writing (check 1), ``no-recovery`` restarts
with empty state (checks 3, 4, 6), ``no-repair`` leaves torn bytes in place (the
node refuses to start on the corrupted log).

What a process kill cannot show: a power cut. After SIGKILL the operating system
still holds every byte written, flushed or not. The flush level is covered by
``docs/durability.md``, not by this harness.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.check import Policy, RegionState, check, record
from anumati.decisionlog import DecisionLog, LogCorrupt, apply_receipt, read_frames, recover
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.harness import _receipt_body, load_frozen
from anumati.ids import synthetic_action_id
from anumati.receipt import seal

BASE_US = int(datetime(2026, 12, 21, 9, 0, tzinfo=UTC).timestamp()) * 1_000_000
STEP_US = 20_000
REGION = "r01"
WEAKEN = ("ack-before-write", "no-recovery", "no-repair")
EXPECTED_REASONS = ("ok", "replayed", "stale_revocation_view", "over_notional", "ancestor_cap_exhausted",
                    "region_share_exhausted", "over_market_cap", "velocity")

# A decision before the feed must be stale_revocation_view, unless a rule that
# check() tests earlier (SPEC B4a order, steps 1 to 12) denied it first.
BEFORE_REVOCATION_TEST = {"stale_revocation_view", "policy_version_mismatch", "clock_skew", "replayed", "missing_delegation",
                          "chain_broken", "bad_signature", "non_human_root", "scope_widened", "wrong_principal",
                          "not_yet_valid", "expired"}

SCOPES: dict[str, dict[str, Any]] = {
    "equity": {"order": {"instrument_classes": ["us_equity"], "sides": ["buy", "sell"], "venues": ["sim"]}},
    "wallet": {"wallet_spend": {"assets": ["USDC"], "payee_allowlist": ["0xpayee01"], "venues": ["x402-sim"]}},
    "ach": {"ach": {"directions": ["debit", "credit"], "counterparty_classes": ["own_linked_account"], "venues": ["ach-sim"]}},
}
RAIL_OF = {"equity": "order", "event": "order", "wallet": "wallet_spend", "ach": "ach"}


# ---------------------------------------------------------------- workload (rebuilt identically in both processes)

def _limits(notional: int, velocity: int, share: int) -> dict[str, Any]:
    return {"limits": {"notional_cap_minor": notional, "per_action_cap_minor": 9_000,
                       "velocity": {"max_actions": velocity, "per_seconds": 20}},
            "region_shares_minor": {REGION: share}}


def build_workload(roots: int, seed: int) -> tuple[Registry, list[dict[str, Any]]]:
    """Grants and the leaves actions are drawn from. Deterministic in (roots, seed)."""
    rng = random.Random(seed)
    reg = Registry()
    leaves: list[dict[str, Any]] = []
    window = {"not_before_us": BASE_US - 3_600_000_000, "expires_us": BASE_US + 86_400_000_000}
    for i in range(roots):
        kind = rng.choices(["equity", "event", "wallet", "ach"], weights=[40, 25, 20, 15])[0]
        scope = SCOPES.get(kind) or {"order": {"instrument_classes": ["event_contract"], "sides": ["buy", "sell"], "venues": ["sim"],
                                               "market_caps_minor": {"MKT-A": 24_000, "MKT-B": 24_000}}}
        share = rng.choice([30_000, 40_000])  # below the notional cap (the share binds) or equal to it (the cap is tested first)
        human, agent = f"human:c{i}", f"agent:c{i}"
        hk, ak = harness_private_key(human), harness_private_key(agent)
        reg.add_key(human, hk.public_key())
        reg.add_key(agent, ak.public_key())
        root = sign_grant({"grantor": human, "grantee": agent, "parent": None, "rails": [RAIL_OF[kind]], "scope": scope,
                           "nonce": f"c{i}-0", **_limits(40_000, 5, share), **window}, hk)
        rh = reg.add(root)
        leaf_hash, actor = rh, agent
        if rng.random() < 0.4:  # a second hop: same caps (so the parent's binds first), tighter velocity and market caps
            sub = f"agent:c{i}-sub"
            reg.add_key(sub, harness_private_key(sub).public_key())
            sub_scope = json.loads(json.dumps(scope))
            if kind == "event":
                sub_scope["order"]["market_caps_minor"] = {"MKT-A": 16_000, "MKT-B": 16_000}
            child = sign_grant({"grantor": agent, "grantee": sub, "parent": rh, "rails": [RAIL_OF[kind]], "scope": sub_scope,
                                "nonce": f"c{i}-1", **_limits(40_000, 4, share), **window}, ak)
            leaf_hash, actor = reg.add(child), sub
        leaves.append({"grant": leaf_hash, "by": actor, "human": human, "kind": kind})
        if i % 10 == 0:  # a twin grant from the same human reusing the root's nonce: only one may ever be used
            twin = f"agent:c{i}-twin"
            reg.add_key(twin, harness_private_key(twin).public_key())
            tg = sign_grant({"grantor": human, "grantee": twin, "parent": None, "rails": [RAIL_OF[kind]], "scope": scope,
                             "nonce": f"c{i}-0", **_limits(40_000, 5, share), **window}, hk)
            leaves.append({"grant": reg.add(tg), "by": twin, "human": human, "kind": kind})
    return reg, leaves


def make_action(rng: random.Random, n: int, leaf: dict[str, Any]) -> dict[str, Any]:
    amount = 9_001 if rng.random() < 0.02 else rng.randrange(500, 9_000)
    a: dict[str, Any] = {"action_id": synthetic_action_id(f"c-{n}"), "by": leaf["by"], "grant": leaf["grant"], "principal_account": leaf["human"],
                         "rail": RAIL_OF[leaf["kind"]], "amount_minor": amount, "policy_version": "p1"}
    if leaf["kind"] in ("equity", "event"):
        a.update(venue="sim", side=rng.choice(["buy", "sell"]), quantity=1, currency="USD",
                 instrument_class="us_equity" if leaf["kind"] == "equity" else "event_contract")
        if leaf["kind"] == "event":
            a["market"] = rng.choice(["MKT-A", "MKT-B"])
    elif leaf["kind"] == "wallet":
        a.update(venue="x402-sim", currency="USDC", payee="0xpayee01")
    else:
        a.update(venue="ach-sim", currency="USD", direction=rng.choice(["debit", "credit"]), payee_class="own_linked_account")
    return a


# ---------------------------------------------------------------- the node

def node_main(args: argparse.Namespace) -> int:
    policy_doc, _ = load_frozen()
    policy = Policy.from_frozen(policy_doc)
    reg, _ = build_workload(args.roots, args.seed)
    state = RegionState(region=REGION, policy_versions={policy_doc["policy_version"]}, revocation_watermark_us=-1)
    point, _, nth = (args.failpoint or "").partition(":")
    target = int(nth) if nth else 0
    hits: Counter[str] = Counter()
    rng = random.Random(os.getpid())

    def hit(name: str, data: bytes) -> None:
        hits[name] += 1
        if name == point and hits[name] == target:
            if name == "before_write" and data and args.torn:
                os.write(log.fd, data[: rng.randrange(1, len(data))])  # a write cut off part way
            os.kill(os.getpid(), signal.SIGKILL)

    try:
        if args.weaken == "no-recovery":
            log, rep = DecisionLog.open(Path(args.log), RegionState(region=REGION, policy_versions=set(), revocation_watermark_us=-1), reg)
        else:
            log, rep = DecisionLog.open(Path(args.log), state, reg, repair_torn=args.weaken != "no-repair")
    except LogCorrupt as e:
        print(json.dumps({"refused": str(e)}), flush=True)
        return 3
    log.failpoint = hit

    def receipt_of(a: Any, res: Any, t: int, st: RegionState) -> dict[str, Any]:
        return _receipt_body(a, res, t, st, policy_doc)

    print(json.dumps({"ready": rep.records, "torn_bytes": rep.torn_bytes}), flush=True)
    for line in sys.stdin:
        msg = json.loads(line)
        if "watermark" in msg:
            state.revocation_watermark_us = msg["watermark"]
            continue
        items = [(a, t) for a, t in msg["batch"]]
        if args.weaken == "ack-before-write":
            receipts = []
            for a, t in items:  # decide and answer first, write afterwards: the defect under test
                rc = seal(receipt_of(a, check(a, t, state, reg, policy), t, state))
                apply_receipt(rc, state, reg)
                receipts.append(rc)
            print(json.dumps({"ack": [[r["action"]["action_id"], r["decision"], r["reason_code"], r["receipt_id"]] for r in receipts]}), flush=True)
            for rc in receipts:
                log.append(rc)
            log.commit()
            continue
        receipts = log.decide(items, state, reg, policy, receipt_of)
        hit("before_ack", b"")
        print(json.dumps({"ack": [[r["action"]["action_id"], r["decision"], r["reason_code"], r["receipt_id"]] for r in receipts]}), flush=True)
    return 0


# ---------------------------------------------------------------- the driver

class Node:
    def __init__(self, args: argparse.Namespace, log: Path, failpoint: str | None, torn: bool) -> None:
        cmd = [sys.executable, "-m", "anumati.crash", "--node", "--log", str(log), "--roots", str(args.roots), "--seed", str(args.seed)]
        if failpoint:
            cmd += ["--failpoint", failpoint] + (["--torn"] if torn else [])
        if args.weaken:
            cmd += ["--weaken", args.weaken]
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env, bufsize=1)

    def send(self, msg: dict[str, Any]) -> bool:
        try:
            assert self.p.stdin is not None
            self.p.stdin.write(json.dumps(msg) + "\n")
            self.p.stdin.flush()
            return True
        except (BrokenPipeError, OSError):
            return False

    def recv(self) -> dict[str, Any] | None:
        assert self.p.stdout is not None
        line = self.p.stdout.readline()
        return json.loads(line) if line else None

    def signal_kill(self) -> None:
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGKILL)

    def kill(self) -> None:
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGKILL)
        self.p.wait()
        for f in (self.p.stdin, self.p.stdout):
            try:
                f.close()  # type: ignore[union-attr]
            except OSError:
                pass


def drive(args: argparse.Namespace, log: Path) -> dict[str, Any]:
    rng = random.Random(args.seed ^ 0xC2A5)
    _, leaves = build_workload(args.roots, args.seed)
    base: dict[str, dict[str, Any]] = {}     # action id -> the action as first sent (minus its timestamp)
    answered: dict[str, list[Any]] = {}      # receipt id -> [action id, decision, reason]
    unanswered: list[str] = []               # sent, no answer seen: candidates for retry
    probes: list[str] = []                   # action ids sent before the revocation feed reached a fresh node
    endings: Counter[str] = Counter()
    refused: list[str] = []
    n = 0
    clock = BASE_US
    per_life = max(1, args.actions // args.kills)
    for _life in range(args.kills):
        mode = rng.choices(["timer", "after_write", "torn", "after_commit", "before_ack", "budget"], weights=[36, 16, 16, 12, 14, 6])[0]
        failpoint = None
        if mode in ("after_write", "after_commit"):
            failpoint = f"{mode}:{rng.randrange(1, per_life // 2 + 2)}"
        elif mode == "torn":
            failpoint = f"before_write:{rng.randrange(1, per_life // 2 + 2)}"
        elif mode == "before_ack":
            failpoint = f"before_ack:{rng.randrange(1, per_life // 3 + 2)}"
        if args.weaken == "ack-before-write" and failpoint:
            failpoint = f"before_write:{rng.randrange(1, per_life)}"  # lands after the answer in this mode
        node = Node(args, log, failpoint, torn=mode == "torn")
        timer = None
        if mode == "timer":
            timer = threading.Timer(rng.uniform(0.002, 0.06), node.signal_kill)  # signal only: closing pipes another thread reads can deadlock
        hello = node.recv()
        if hello is None or "refused" in hello:
            refused.append((hello or {}).get("refused", "node exited before ready"))
            node.kill()
            endings["refused"] += 1
            break
        if timer:
            timer.start()
        alive = True
        if rng.random() < 0.2:  # before any feed: must fail closed
            n += 1
            clock += STEP_US
            a = make_action(rng, n, rng.choice(leaves))
            a["action_id"] = synthetic_action_id(f"probe-{n}")
            base[a["action_id"]] = a
            probes.append(a["action_id"])
            alive = node.send({"batch": [[{**a, "client_ts_us": clock}, clock]]}) and _take(node.recv(), answered, unanswered, [a["action_id"]])
        sent_this_life = 0
        while alive and sent_this_life < per_life:
            batch: list[list[Any]] = []
            for _ in range(rng.randrange(1, 9)):
                clock += STEP_US
                if unanswered and rng.random() < 0.5:
                    aid = unanswered.pop(rng.randrange(len(unanswered)))
                elif answered and rng.random() < 0.03:
                    aid = rng.choice(list(answered.values()))[0]
                    if aid in probes:  # never resend a probe (ids are hashed, so test membership, not a prefix)
                        continue
                else:
                    n += 1
                    a = make_action(rng, n, rng.choice(leaves))
                    base[a["action_id"]] = a
                    aid = a["action_id"]
                if any(b[0]["action_id"] == aid for b in batch):
                    continue
                batch.append([{**base[aid], "client_ts_us": clock}, clock])
            ids = [b[0]["action_id"] for b in batch]
            alive = node.send({"watermark": clock}) and node.send({"batch": batch})
            alive = alive and _take(node.recv(), answered, unanswered, ids)
            if not alive:
                unanswered.extend(i for i in ids if i not in unanswered)
            sent_this_life += len(batch)
        if timer:
            timer.cancel()
        endings[mode if not alive else "budget"] += 1
        node.kill()
    if not refused:  # one last restart, so a torn tail left by the final life is repaired and the log reopened
        node = Node(args, log, None, torn=False)
        hello = node.recv()
        if hello is None or "refused" in hello:
            refused.append((hello or {}).get("refused", "node exited before ready"))
        endings["final_restart"] += 1
        node.kill()
    return {"base": base, "answered": answered, "probes": probes, "endings": dict(endings), "refused": refused, "lives": sum(endings.values())}


def _take(msg: dict[str, Any] | None, answered: dict[str, list[Any]], unanswered: list[str], ids: list[str]) -> bool:
    if msg is None:
        return False
    for aid, decision, reason, rid in msg["ack"]:
        answered[rid] = [aid, decision, reason]
        if aid in unanswered:
            unanswered.remove(aid)
    return True


# ---------------------------------------------------------------- the auditor

def audit(args: argparse.Namespace, log: Path, run: dict[str, Any]) -> dict[str, Any]:
    policy_doc, _ = load_frozen()
    policy = Policy.from_frozen(policy_doc)
    reg, _ = build_workload(args.roots, args.seed)
    problems: list[str] = []
    if run["refused"]:
        problems.append(f"node refused to start: {run['refused'][0]}")

    data = log.read_bytes()
    try:
        docs, good, torn = read_frames(data)
    except LogCorrupt as e:
        problems.append(f"log is corrupt: {e}")
        docs, good, torn = [], 0, False
    receipts = [d["receipt"] for d in docs]
    seq_ok = [d.get("seq") for d in docs] == list(range(1, len(docs) + 1))
    if not seq_ok:
        problems.append("log sequence numbers are not 1..n")
    if torn:
        problems.append(f"log ends in {len(data) - good} torn bytes that recovery did not repair")
    try:
        recover(log, RegionState(region=REGION, policy_versions=set(), revocation_watermark_us=-1), reg, repair_torn=False)
    except LogCorrupt as e:
        problems.append(f"log does not recover: {e}")

    # 1. no answered decision lost
    logged = {r["receipt_id"]: r for r in receipts}
    lost = [rid for rid, (aid, dec, _) in run["answered"].items() if rid not in logged or logged[rid]["decision"] != dec]
    if lost:
        problems.append(f"{len(lost)} answered decisions are not in the log")

    # 3. no action id allowed twice
    allows = [r for r in receipts if r["decision"] == "allow"]
    twice = [aid for aid, c in Counter(r["action"]["action_id"] for r in allows).items() if c > 1]
    if twice:
        problems.append(f"{len(twice)} action ids allowed more than once")

    # 4. limits, recomputed from the SPEC text
    over: Counter[str] = Counter()
    spent: dict[str, int] = defaultdict(int)
    market: dict[tuple[str, str], int] = defaultdict(int)
    times: dict[str, list[int]] = defaultdict(list)
    for r in allows:
        t, amt, mk = r["decided_at"]["t_us"], r["action"]["amount_minor"], r["action"].get("market")
        for h in r["delegation_chain"]:
            b = reg.grants[h].body
            lim = b["limits"]
            if amt > lim["per_action_cap_minor"]:
                over["per_action"] += 1
            window = lim["velocity"]["per_seconds"] * 1_000_000
            if sum(1 for x in times[h] if x > t - window) >= lim["velocity"]["max_actions"]:
                over["velocity"] += 1
            spent[h] += amt
            times[h].append(t)
            if spent[h] > lim["notional_cap_minor"]:
                over["notional"] += 1
            if spent[h] > b["region_shares_minor"].get(REGION, 0):
                over["region_share"] += 1
            cap = b["scope"].get("order", {}).get("market_caps_minor", {}).get(mk) if mk else None
            if cap is not None:
                market[(h, mk)] += amt
                if market[(h, mk)] > cap:
                    over["market"] += 1
    if over:
        problems.append(f"limits exceeded: {dict(over)}")

    # 5. one grant per nonce
    bound: dict[str, set[str]] = defaultdict(set)
    for r in allows:
        for h in r["delegation_chain"]:
            bound[reg.grants[h].body["nonce"]].add(h)
    reused = [k for k, v in bound.items() if len(v) > 1]
    if reused:
        problems.append(f"{len(reused)} nonces used by more than one grant")

    # 6. exact replay through the original in-memory path
    ref = RegionState(region=REGION, policy_versions={policy_doc["policy_version"]}, revocation_watermark_us=-1)
    diverged = 0
    for r in receipts:
        t = r["decided_at"]["t_us"]
        a = {**run["base"][r["action"]["action_id"]], "client_ts_us": t}
        ref.revocation_watermark_us = r["revocation_watermark_us"] or -1
        res = check(a, t, ref, reg, policy)
        mine = seal(_receipt_body(a, res, t, ref, policy_doc))
        record(res, a, t, ref)
        diverged += mine["receipt_id"] != r["receipt_id"]
    if diverged:
        problems.append(f"{diverged} logged receipts differ from an uncrashed replay of the same history")

    # 7. fail closed after restart
    probe_ids = set(run["probes"])
    first_seen: set[str] = set()
    probe_receipts = []
    for r in receipts:  # the first decision on each probe id (a later one would be a retry)
        aid = r["action"]["action_id"]
        if aid in probe_ids and aid not in first_seen:
            first_seen.add(aid)
            probe_receipts.append(r)
    not_stale = [r for r in probe_receipts if r["reason_code"] not in BEFORE_REVOCATION_TEST]
    if not_stale:
        problems.append(f"{len(not_stale)} decisions before the feed reached a restarted node were not stale_revocation_view "
                        f"(or a rule the checker tests first)")

    # 8. coverage
    reasons = Counter(r["reason_code"] for r in receipts)
    retried_unanswered = sum(1 for r in receipts if r["reason_code"] == "replayed")
    missing = [c for c in EXPECTED_REASONS if not reasons.get(c)]
    if missing and not args.weaken:
        problems.append(f"workload never produced: {missing}")

    torn_files = sorted(p.name for p in log.parent.glob(log.name + ".torn-*"))
    return {
        "lives": run["lives"], "endings": run["endings"], "records": len(receipts), "allows": len(allows),
        "answered": len(run["answered"]), "logged_but_never_answered": len(receipts) - len(set(run["answered"]) & set(logged)),
        "torn_tails_repaired": len(torn_files), "probes_before_feed": len(probe_receipts),
        "reason_codes": dict(sorted(reasons.items())), "replayed_receipts": retried_unanswered,
        "lost_answers": len(lost), "allowed_twice": len(twice), "limits_exceeded": dict(over), "nonces_reused": len(reused),
        "replay_divergence": diverged, "problems": problems,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--failpoint", help=argparse.SUPPRESS)
    ap.add_argument("--torn", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--log", help=argparse.SUPPRESS)
    ap.add_argument("--kills", type=int, default=200)
    ap.add_argument("--actions", type=int, default=16_000)
    ap.add_argument("--roots", type=int, default=300)
    ap.add_argument("--seed", type=int, default=20261221)
    ap.add_argument("--weaken", choices=WEAKEN)
    ap.add_argument("--report", default="build/crash/report.json")
    args = ap.parse_args(argv)
    if args.node:
        return node_main(args)

    out = Path(args.report)
    run_dir = out.parent / "logs" / f"run-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}{'-' + args.weaken if args.weaken else ''}"
    run_dir.mkdir(parents=True, exist_ok=True)
    log = run_dir / f"{REGION}.log"
    started = time.perf_counter()
    run = drive(args, log)
    rep = audit(args, log, run)
    rep.update(schema="anumati.crash-report/0", weaken=args.weaken, seed=args.seed, log=str(log),
               seconds=round(time.perf_counter() - started, 1))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=2) + "\n")
    ok = not rep["problems"]
    print(f"{rep['lives']} lives, each ended by SIGKILL {rep['endings']}; {rep['records']} decisions logged, {rep['allows']} allows, "
          f"{rep['answered']} answered, {rep['logged_but_never_answered']} logged but never answered; "
          f"{rep['torn_tails_repaired']} torn tails repaired; {rep['probes_before_feed']} probes before the feed; "
          f"lost answers {rep['lost_answers']}, allowed twice {rep['allowed_twice']}, limits exceeded {sum(rep['limits_exceeded'].values())}, "
          f"nonces reused {rep['nonces_reused']}, replay divergence {rep['replay_divergence']}; {rep['seconds']} s -> "
          f"{'PASS' if ok else 'FAIL: ' + '; '.join(rep['problems'])}")
    print("reason codes: " + ", ".join(f"{k} {v}" for k, v in rep["reason_codes"].items()))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
