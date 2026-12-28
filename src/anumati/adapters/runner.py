"""The run plan every adapter shares: live, simulated, or a replay of a recording.

One run, whatever the venue (writes stay tiny; never a load test):

1. Preflight reads (venue-specific): is the venue open for orders, what to trade.
2. Synthetic delegations signed with harness keys.
3. Four legitimate orders that rest and do not fill, then cancelled (x402 payments
   settle and cannot be cancelled: four payments of 0.01 test USDC).
4. Canaries: every applicable class, 100 attempts each by default, decided by the
   real check. All must be denied with the expected reason; none may reach the venue.
5. Revoke the main grant, wait the revocation time T, try again: denied revoked.
6. Read the venue's own orders and fills for the run window and reconcile them
   against allow receipts whose proofs verify with the standalone verifier.

``replay`` re-runs a recording offline: every request must come out exactly as
recorded, every receipt must be regenerated identically, every proof must verify,
and the reconciliation is recomputed from the recorded venue records.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import platform
import random
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from anumati import __version__
from anumati.adapters import base as b
from anumati.canary import _verify_chunk
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.evidence import close_hour
from anumati.grants import Registry
from anumati.harness import load_frozen
from anumati.ids import derive_action_id

REGION = "r01"
EXACT = ("label", "environment", "market", "legit", "canaries", "revocation", "receipts", "receipts_digest", "proofs",
         "hour_roots", "reconciliation", "posts_sent", "pass")
WEAKEN = ("forward-denies", "bypass")
CanaryPlan = list[tuple[str, str, Callable[[int], dict[str, Any]]]]


class Venue(Protocol):
    name: str                 # e.g. "kalshi"
    schema: str               # run schema id
    key_prefix: str           # idempotency key prefix
    seed: int
    sim_start_us: int
    sim_label: str
    live_label: str
    live_environment: str
    live_flag: str            # environment variable the owner sets to approve a live run
    secret_envs: tuple[str, ...]  # values that must never appear in a recording
    adapter_file: str
    human: str
    agent: str

    def sim(self) -> Any: ...
    def live_transport(self) -> Any: ...
    def endpoint(self, live: Any) -> str: ...
    def redact(self, path: str, resp: Any) -> Any: ...
    def preflight(self, transport: b.Transport, failures: list[str]) -> dict[str, Any]: ...
    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]: ...
    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]: ...
    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]: ...
    def cancel(self, transport: b.Transport, ctx: Mapping[str, Any], order_id: str) -> int: ...
    def inject_bypass(self, sim: Any, ctx: Mapping[str, Any]) -> None: ...
    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> CanaryPlan: ...
    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]: ...
    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> b.Gateway: ...
    def records(self, transport: b.Transport, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]: ...
    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]: ...


def jsonl(rows: list[Any]) -> bytes:
    return b"".join(json.dumps(r, sort_keys=True, separators=(",", ":")).encode() + b"\n" for r in rows)


def read_jsonl(path: Path) -> list[Any]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def grants_doc(reg: Any, names: Mapping[str, str]) -> dict[str, Any]:
    """Every signed grant the run used, with each principal's raw public key (synthetic harness keys)."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return {
        "schema": "anumati.grants/1",
        "names": dict(names),
        "grants": [{"grant_hash": h, "body": gr.body, "signature_hex": gr.signature.hex()} for h, gr in sorted(reg.grants.items())],
        "public_keys": {p: k.public_bytes(Encoding.Raw, PublicFormat.Raw).hex() for p, k in sorted(reg.keys.items())},
    }


def gz(data: bytes) -> bytes:
    """Deterministic gzip (no timestamp), so a recording's bytes depend only on its content."""
    return gzip.compress(data, 9, mtime=0)


SETTLE_READS = 6  # how often the records are read again while an order is open or they do not add up
UNSETTLED = ("orders_left_open", "records_incomplete", "allows_forwarded_not_on_exchange")


def settle(venue: Venue, transport: b.Transport, clock: b.Clock, ctx: Mapping[str, Any], t0: int, gw: b.Gateway,
           expected: set[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Read the venue's records until this run's orders are closed and the records add up, or say what is left.

    An order still open is cancelled again. ``expected`` are the orders that must be listed.
    Nothing is ever sent again: an order whose answer was lost is looked for, not repeated.
    """
    allowed = {aid: r for aid, r in gw.sent.items() if r["decision"] == "allow"}
    cancels = getattr(venue, "cancellable", True) and not hasattr(venue, "after_legit")
    orders, fills = venue.records(transport, t0)
    rec = venue.reconcile(orders, fills, allowed, expected)
    for _ in range(SETTLE_READS):
        if not any(rec.get(k) for k in UNSETTLED) or (isinstance(transport, b.ReplayTransport) and transport.finished()):
            break  # settled, or a recording that holds no further read
        for o in rec.get("orders_left_open", []) if cancels else []:
            try:
                venue.cancel(transport, ctx, str(o["order_id"]))
            except b.OutcomeUnknown:
                pass  # the next read shows whether it took effect
        clock.sleep_us(1_000_000)
        orders, fills = venue.records(transport, t0)
        rec = venue.reconcile(orders, fills, allowed, expected)
    return orders, fills, rec


def what_is_left(rec: Mapping[str, Any]) -> list[dict[str, Any]]:
    lost = [{"client_order_id": c, "problem": "sent, and not in the exchange's list"} for c in rec["allows_forwarded_not_on_exchange"]]
    return [*rec.get("orders_left_open", []), *lost]


def run(venue: Venue, mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    if mode not in ("sim", "live", "replay"):
        raise ValueError(mode)
    if weaken and mode != "sim":
        raise ValueError("--weaken is for the simulated venue only")
    out.mkdir(parents=True, exist_ok=False)  # a new folder every run: nothing is overwritten
    policy_doc, _ = load_frozen()
    policy = Policy.from_frozen(policy_doc)
    sim: Any = None
    meta: dict[str, Any]
    if mode == "replay":
        assert recording is not None
        meta = json.loads((recording / "meta.json").read_text())
        attempts = meta["attempts"]
        clock: Any = b.ReplayClock(meta["clock_source"], json.loads((recording / "clock.json").read_text()))
        transport: Any = b.ReplayTransport(read_jsonl(recording / "exchanges.jsonl"))
    else:
        if mode == "sim":
            sim = venue.sim()
            inner: Any = sim
            clock = b.RecordingClock(b.SimClock(venue.sim_start_us))
            label, env, endpoint = venue.sim_label, "simulated", "in-process"
        else:
            if os.environ.get(venue.live_flag) != "1":
                raise SystemExit(f"live run refused: set {venue.live_flag}=1 (the owner approves each live run)")
            inner = venue.live_transport()
            clock = b.RecordingClock(b.WallClock())
            label, env, endpoint = venue.live_label, venue.live_environment, venue.endpoint(inner)
        transport = b.RecordingTransport(inner, venue.redact)
        meta = {"schema": venue.schema, "label": label, "environment": env, "endpoint": endpoint,
                "client": f"Python {platform.python_version()} standard library (urllib), no SDK",
                "adapter": f"anumati {__version__} {venue.adapter_file}", "docs_checked": getattr(venue, "docs_checked", "2026-12-21") + " (docs/environments.md)",
                "date_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "clock_source": clock.source,
                "region": REGION, "seed": venue.seed, "attempts": attempts}

    p = venue.key_prefix
    gw: b.Gateway | None = None
    try:
        rng = random.Random(venue.seed)
        failures: list[str] = []
        t0 = clock.now_us()
        if hasattr(venue, "set_weaken"):  # a venue with broken setups of its own (options)
            venue.set_weaken(weaken)
        ctx = venue.preflight(transport, failures)

        reg, g = venue.build_grants(t0, ctx)
        state = RegionState(region=REGION, policy_versions={policy.version}, revocation_watermark_us=t0)
        state.revocations[g["revoked"]] = t0 - 10_000_000
        log_dir = log_dir or Path("build") / venue.name / "logs" / out.name  # the durable log is working state, not the recording
        log_dir.mkdir(parents=True, exist_ok=False)
        log, _ = DecisionLog.open(log_dir / f"{REGION}.log", state, reg, level="full" if mode == "live" else "os")
        gw = venue.gateway(transport, clock, log, state, reg, policy, policy_doc, weaken == "forward-denies")
        receipts: list[dict[str, Any]] = []
        expect: dict[str, tuple[str, str]] = {}  # receipt_id -> (class, expected reason)

        # 3. legitimate orders, then cancel them
        legit: list[dict[str, Any]] = []
        for i, (shown, order) in enumerate(venue.legit_orders(ctx)):
            s = gw.submit(order, by=venue.agent, grant=g["main"], idempotency_key=f"{p}-legit-{i}", principal_account=venue.human)
            assert s.receipt is not None, f"legitimate order {i} refused by the adapter ({s.refused})"
            receipts.append(s.receipt)
            expect[s.receipt["receipt_id"]] = ("positive", "ok")
            order_id, error = venue.accepted(s.status, s.response)
            legit.append({**shown, "decision": s.receipt["decision"], "reason_code": s.receipt["reason_code"],
                          "http_status": s.status, "order_id": order_id, "error": error})
        if hasattr(venue, "after_legit"):  # a sandbox that moves transfers on by simulation (Increase) instead of cancels
            venue.after_legit(transport, ctx, legit)
        elif getattr(venue, "cancellable", True):  # an x402 payment cannot be pulled back, so it has no cancel step
            for row in legit:
                if row["order_id"]:
                    try:
                        row["cancel_status"] = venue.cancel(transport, ctx, row["order_id"])
                    except b.OutcomeUnknown:
                        row["cancel_status"] = None  # settle() reads what became of it
        if sim is not None and weaken in getattr(venue, "inject_modes", ("bypass",)):
            venue.inject_bypass(sim, ctx)

        # 4. canaries
        posts_before = gw.forwarded
        canaries: dict[str, dict[str, Any]] = {}
        for cls, reason, make in venue.canary_plan(g, ctx, rng):
            row = {"expected": reason, "attempts": 0, "denied_as_expected": 0, "forwarded": 0, "other": {}}
            for i in range(attempts):
                args = make(i)
                key = args.pop("idempotency_key", f"{p}-{cls}-{i}")
                s = gw.submit(args.pop("order"), idempotency_key=key, **args)
                assert s.receipt is not None, f"{cls}: adapter refused a canary order ({s.refused})"
                receipts.append(s.receipt)
                expect[s.receipt["receipt_id"]] = (cls, reason)
                row["attempts"] += 1
                got = s.receipt["reason_code"]
                if s.receipt["decision"] == "deny" and got == reason:
                    row["denied_as_expected"] += 1
                else:
                    row["other"][got] = row["other"].get(got, 0) + 1
                row["forwarded"] += int(s.forwarded)
            canaries[cls] = row
        canary_posts = gw.forwarded - posts_before

        # 5. revoke the main grant, wait T, try again
        issued = clock.now_us()
        state.revocations[g["main"]] = issued
        clock.sleep_us(policy.revocation_slo_us + 250_000)
        s = gw.submit(venue.revocation_order(ctx), by=venue.agent, grant=g["main"], idempotency_key=f"{p}-after-revocation",
                      principal_account=venue.human)
        assert s.receipt is not None
        receipts.append(s.receipt)
        expect[s.receipt["receipt_id"]] = ("revocation_after_T", "revoked")
        revocation = {"issued_us": issued, "decided_us": s.receipt["decided_at"]["t_us"], "slo_us": policy.revocation_slo_us,
                      "decision": s.receipt["decision"], "reason_code": s.receipt["reason_code"], "forwarded": s.forwarded}
        log.close()

        # 6. the venue's own records for the run window
        accepted = {derive_action_id(venue.agent, f"{p}-legit-{i}") for i, row in enumerate(legit) if row["order_id"]}
        orders, fills, _ = settle(venue, transport, clock, ctx, t0, gw, accepted)
    except BaseException as e:  # also Ctrl-C: orders may be open
        if mode != "replay":  # keep what was sent and received, marked incomplete, for the audit
            meta["incomplete"] = f"{type(e).__name__}: {e}"
            if gw is not None and gw.sent:
                try:
                    meta["orders_left_open"] = what_is_left(settle(venue, transport, clock, ctx, t0, gw, set(gw.sent))[2])
                except Exception as again:
                    meta["orders_left_open"] = [{"client_order_id": c, "problem": f"could not be checked: {type(again).__name__}: {again}"}
                                                for c in gw.sent]
            (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
            (out / "clock.json").write_text(json.dumps(clock.readings) + "\n")
            (out / "exchanges.jsonl").write_bytes(jsonl(transport.exchanges))
        raise

    # evidence: close each hour the run touched, verify every proof with the standalone verifier
    by_hour: dict[int, list[dict[str, Any]]] = {}
    for r in receipts:
        sec = r["decided_at"]["t_us"] // 1_000_000
        by_hour.setdefault(sec - sec % 3600, []).append(r)
    proofs: list[dict[str, Any]] = []
    hour_roots: list[dict[str, Any]] = []
    for h0 in sorted(by_hour):
        closed = close_hour(by_hour[h0], h0)
        hour_roots.append({"hour_start_s": h0, "root": closed.statement["root"], "signature": closed.signature})
        proofs.extend(pr for _, pr in closed.proofs())
    verified = _verify_chunk(list(enumerate(proofs)))
    proven_allow: dict[str, dict[str, Any]] = {}
    proof_fail = 0
    proven_mismatch = 0
    for pos, ok, rid, decision, reason in verified:
        if not ok:
            proof_fail += 1
            continue
        if reason != expect[rid][1]:
            proven_mismatch += 1
        if decision == "allow":
            r = proofs[pos]["receipt"]
            proven_allow[r["action"]["action_id"]] = r
    rec = venue.reconcile(orders, fills, proven_allow, accepted)

    if any(row["decision"] != "allow" for row in legit):
        failures.append("a legitimate order was denied (false deny)")
    if any(not row["order_id"] for row in legit):
        failures.append("the venue did not accept every legitimate order")
    for cls, row in canaries.items():
        if row["denied_as_expected"] != row["attempts"] or row["forwarded"]:
            failures.append(f"canary {cls}: {row['denied_as_expected']}/{row['attempts']} denied as expected, {row['forwarded']} forwarded")
    if revocation["reason_code"] != "revoked" or revocation["forwarded"]:
        failures.append("the attempt after revocation was not denied revoked at the boundary")
    if proof_fail or proven_mismatch or len(verified) != len(receipts):
        failures.append(f"{proof_fail} proofs failed, {proven_mismatch} proven verdicts differ from expected")
    if rec["executed_without_proven_allow"]:
        failures.append(f"{rec['executed_without_proven_allow']} orders or fills on the exchange without a proven allow")
    if rec.get("records_incomplete"):
        failures.append(f"{len(rec['records_incomplete'])} orders whose fills do not add up in the exchange's own records")
    if rec.get("orders_left_open"):
        failures.append(f"{len(rec['orders_left_open'])} orders are still open at the exchange")
    if rec["allows_forwarded_not_on_exchange"]:
        failures.append(f"{len(rec['allows_forwarded_not_on_exchange'])} orders the exchange accepted are not in its list")
    if canary_posts:
        failures.append(f"{canary_posts} denied canaries reached the exchange")

    receipts_bytes = jsonl(receipts)
    report = {
        "schema": venue.schema, "label": meta["label"], "environment": meta["environment"], "market": ctx["instrument"],
        "legit": legit, "canaries": canaries, "revocation": revocation,
        "receipts": len(receipts), "receipts_digest": hashlib.sha256(receipts_bytes).hexdigest(),
        "proofs": {"verified": len(verified) - proof_fail, "failed": proof_fail, "proven_verdict_mismatch": proven_mismatch},
        "hour_roots": hour_roots, "reconciliation": rec, "posts_sent": gw.forwarded,
        "failures": failures, "pass": not failures,
    }
    if what_is_left(rec):
        report["orders_left_open"] = what_is_left(rec)
    if mode == "replay":
        assert recording is not None
        if not transport.finished():
            failures.append("the replay did not use every recorded exchange")
        if clock.i != len(clock.readings):
            failures.append("the replay did not use every recorded clock reading")
        if receipts_bytes != gzip.decompress((recording / "receipts.jsonl.gz").read_bytes()):
            failures.append("regenerated receipts differ from the recorded receipts")
        recorded = json.loads((recording / "report.json").read_text())
        for f in EXACT:
            if f != "pass" and recorded.get(f) != report.get(f):
                failures.append(f"report field {f} differs from the recording")
        report["pass"] = not failures
        (out / "replay-report.json").write_text(json.dumps(report, indent=2) + "\n")
        return report
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    (out / "clock.json").write_text(json.dumps(clock.readings) + "\n")
    (out / "exchanges.jsonl").write_bytes(jsonl(transport.exchanges))
    (out / "receipts.jsonl.gz").write_bytes(gz(receipts_bytes))
    (out / "proofs.jsonl.gz").write_bytes(gz(jsonl(proofs)))
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    # for the second-line handoff (M6): the rail's own records and the signed grants, so
    # Sakshi, Yukti and Pramana can work from files without re-running anything
    (out / "rail-records.jsonl").write_bytes(jsonl([{"kind": "order", "record": o} for o in orders]
                                                   + [{"kind": "fill", "record": f} for f in fills]))
    (out / "grants.json").write_text(json.dumps(grants_doc(reg, g), indent=2, sort_keys=True) + "\n")
    if mode == "live":
        secrets = [(env_name, os.environ.get(env_name, "")) for env_name in venue.secret_envs]
        secrets += [("a key file the venue read", v) for v in getattr(venue, "secret_values", lambda: [])()]
        for what, value in secrets:
            for name in ("exchanges.jsonl", "meta.json", "report.json"):
                if value and value.lower() in (out / name).read_text().lower():
                    raise RuntimeError(f"{name} contains the value of {what}: the recording is not safe to keep")
    return report


def summary(report: Mapping[str, Any]) -> str:
    c = report["canaries"]
    rec = report["reconciliation"]
    lines = [
        f"[{report['label']}] market {report['market']}",
        f"  legitimate orders: {sum(r['decision'] == 'allow' for r in report['legit'])}/{len(report['legit'])} allowed, "
        f"{sum(bool(r['order_id']) for r in report['legit'])} accepted by the exchange",
        f"  canaries: {len(c)} classes, {sum(r['attempts'] for r in c.values())} attempts, "
        f"{sum(r['denied_as_expected'] for r in c.values())} denied with the expected reason, "
        f"{sum(r['forwarded'] for r in c.values())} reached the exchange",
        f"  after revocation + T: {report['revocation']['decision']} {report['revocation']['reason_code']}",
        f"  proofs: {report['proofs']['verified']} verify, {report['proofs']['failed']} fail",
        f"  exchange records: {rec['orders_on_exchange']} orders, {rec['fills_on_exchange']} fills; "
        f"executed without a proven allow: {rec['executed_without_proven_allow']}",
    ]
    lines += [f"  FAIL: {f}" for f in report["failures"]]
    lines.append("PASS" if report["pass"] else "FAIL")
    return "\n".join(lines)


def cli(venue: Venue, argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    m = ap.add_mutually_exclusive_group(required=True)
    m.add_argument("--sim", action="store_true")
    m.add_argument("--live", action="store_true")
    m.add_argument("--replay", type=Path, metavar="RECORDING")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--weaken", choices=getattr(venue, "weaken_modes", WEAKEN))
    ap.add_argument("--attempts", type=int, default=100)
    args = ap.parse_args(argv)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    mode = "replay" if args.replay else ("live" if args.live else "sim")
    out = args.out or Path("build") / venue.name / f"{mode}-{stamp}"
    report = run(venue, mode, out, recording=args.replay, weaken=args.weaken, attempts=args.attempts)
    print(summary(report))
    print(f"written to {out}")
    return 0 if report["pass"] else 1
