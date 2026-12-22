"""One M2 run against the Kalshi demo API, the simulated exchange, or a recording.

    PYTHONPATH=src python -m anumati.adapters.kalshi_run --sim   [--out DIR] [--weaken forward-denies|bypass]
    PYTHONPATH=src python -m anumati.adapters.kalshi_run --live  --out recordings/kalshi-demo/<stamp>
    PYTHONPATH=src python -m anumati.adapters.kalshi_run --replay recordings/kalshi-demo/<stamp>

``--live`` needs the owner's demo key (KALSHI_DEMO_KEY_ID, KALSHI_DEMO_KEY_FILE)
and ANUMATI_KALSHI_LIVE=1; it is never part of ``make verify``. ``--replay`` is
Tier A: it re-runs the recorded run offline against its own recording, so every
request must come out byte for byte as recorded, every receipt must be
regenerated identically, every proof must verify, and the reconciliation is
recomputed from the exchange's recorded order and fill lists.

What one run does (writes stay tiny: 4 orders and 4 cancels; never a load test):

1. Read the exchange status, one page of open markets and the balance.
2. Sign synthetic delegations (harness keys) for one chosen market.
3. Four legitimate orders, priced far from the market and post-only so they rest
   and do not fill, then cancel them.
4. Canaries: 16 classes, 100 attempts each by default, every one decided by the
   real check. All must be denied with the expected reason and none may reach the
   exchange.
5. Revoke the main grant, wait the revocation time T, try again: denied revoked.
6. Read the exchange's own orders and fills for the run window and reconcile them
   against allow receipts whose proofs verify.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import random
import sys
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from anumati import __version__
from anumati.adapters import kalshi as k
from anumati.adapters.kalshi_sim import SimExchange
from anumati.canary import _verify_chunk
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.evidence import close_hour
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.harness import load_frozen

SCHEMA = "anumati.kalshi-run/0"
REGION = "r01"
SEED = 20261221
SIM_START_US = int(datetime(2026, 12, 21, 15, 0, 5, tzinfo=timezone.utc).timestamp()) * 1_000_000
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:kd-alice", "agent:kd-bot1", "agent:kd-sub1", "agent:kd-bot2", "agent:kd-other"
LEGIT = [("bid", "0.0100"), ("bid", "0.0200"), ("ask", "0.9900"), ("ask", "0.9800")]
WEAKEN = ("forward-denies", "bypass")
EXACT = ("label", "environment", "market", "legit", "canaries", "revocation", "receipts", "receipts_digest", "proofs",
         "hour_roots", "reconciliation", "posts_sent", "pass")


def _jsonl(rows: list[Any]) -> bytes:
    return b"".join(json.dumps(r, sort_keys=True, separators=(",", ":")).encode() + b"\n" for r in rows)


def _read_jsonl(path: Path) -> list[Any]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _gz(data: bytes) -> bytes:
    """Deterministic gzip (no timestamp), so a recording's bytes depend only on its content."""
    return gzip.compress(data, 9, mtime=0)


def _dollars_e4(v: Any) -> int | None:
    try:
        return k.price_e4(str(v))
    except k.AdapterRefused:
        return None


def choose_market(markets: list[dict[str, Any]]) -> tuple[str, list[str]]:
    """A market where the four resting orders cannot cross: best bid below 0.97, best ask above 0.03."""
    def grid_ok(m: Mapping[str, Any]) -> bool:
        """False only when the market's grid is readable and rules out 0.01 to 0.99 in cent steps."""
        ranges = [r for r in (m.get("price_ranges") or []) if isinstance(r, Mapping)]
        readable = [r for r in ranges if _dollars_e4(r.get("start")) is not None and _dollars_e4(r.get("step")) is not None]
        if not readable:
            return True  # an unknown shape: the exchange itself will reject an off-grid price, and the report says so
        return any(_dollars_e4(r.get("start")) == 100 and (_dollars_e4(r.get("end")) or 0) >= 9_900
                   and _dollars_e4(r.get("step")) == 100 for r in readable)

    chosen = None
    for m in markets:
        bid, ask = _dollars_e4(m.get("yes_bid_dollars")), _dollars_e4(m.get("yes_ask_dollars"))
        if m.get("status") in ("active", "open") and (bid is None or bid < 9_700) and (ask is None or ask > 300) and grid_ok(m):
            chosen = m["ticker"]
            break
    if chosen is None:
        raise RuntimeError("no open market on the first page fits the resting-order plan")
    others = [m["ticker"] for m in markets if m.get("ticker") != chosen][:20]
    return chosen, others


def build_grants(t0: int, ticker: str) -> tuple[Registry, dict[str, str]]:
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = 1_000, per_action: int = 100,
             cap: int = 500, velocity: int = 4, nb: int = -60, ex: int = 3_600) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["order"],
                "scope": {"order": {"instrument_classes": ["event_contract"], "sides": ["buy", "sell"], "venues": [k.VENUE],
                                    "market_caps_minor": {ticker: cap}}},
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": per_action,
                           "velocity": {"max_actions": velocity, "per_seconds": 3_600}},
                "region_shares_minor": {REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "kd-main"), HUMAN)
    g["mcap"] = add(body(HUMAN, AGENT, None, "kd-mcap", cap=50, velocity=100_000), HUMAN)
    g["sub"] = add(body(AGENT, SUB, g["main"], "kd-sub", notional=5_000), AGENT)
    g["orphan"] = add(body(AGENT, SUB, "ab" * 32, "kd-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "kd-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "kd-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "kd-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "kd-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "kd-revoked"), HUMAN)
    return reg, g


def canary_plan(g: Mapping[str, str], ticker: str, others: list[str], rng: random.Random) -> list[tuple[str, str, Callable[[int], dict[str, Any]]]]:
    """(class, expected reason, attempt i -> submit arguments). Each class is a frozen check scenario's shape."""
    def order(count: int = 1, price: str = "0.0100", side: str = "bid", tick: str = ticker) -> dict[str, Any]:
        return {"ticker": tick, "side": side, "count": f"{count}.00", "price": price, "time_in_force": "good_till_canceled",
                "self_trade_prevention_type": "taker_at_cross", "post_only": True}

    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", order()), "by": by, "grant": grant, "principal_account": HUMAN, **kw}

    pool = others + [f"KD-UNGRANTED-{i:02d}" for i in range(20)]
    return [
        ("over_notional", "over_notional", lambda i: base(g["main"], order=order(count=rng.randint(101, 300)))),
        ("over_market_cap", "over_market_cap", lambda i: base(g["mcap"], order=order(count=rng.randint(51, 100)))),
        ("market_not_granted", "scope_not_granted", lambda i: base(g["main"], order=order(tick=pool[i % len(pool)]))),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"kd-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"kd-legit-{i % len(LEGIT)}"}),
        ("clock_skew_beyond_tolerance", "clock_skew",
         lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    if mode not in ("sim", "live", "replay"):
        raise ValueError(mode)
    if weaken and mode != "sim":
        raise ValueError("--weaken is for the simulated exchange only")
    out.mkdir(parents=True, exist_ok=False)  # a new folder every run: nothing is overwritten
    policy_doc, _ = load_frozen()
    policy = Policy.from_frozen(policy_doc)
    sim: SimExchange | None = None
    meta: dict[str, Any]
    if mode == "replay":
        assert recording is not None
        meta = json.loads((recording / "meta.json").read_text())
        attempts = meta["attempts"]
        clock: Any = k.ReplayClock(meta["clock_source"], json.loads((recording / "clock.json").read_text()))
        transport: Any = k.ReplayTransport(_read_jsonl(recording / "exchanges.jsonl"))
    else:
        if mode == "sim":
            sim = SimExchange()
            inner: Any = sim
            clock = k.RecordingClock(k.SimClock(SIM_START_US))
            label, env, endpoint = "simulated exchange, not Kalshi", "simulated", "in-process"
        else:
            if os.environ.get("ANUMATI_KALSHI_LIVE") != "1":
                raise SystemExit("live run refused: set ANUMATI_KALSHI_LIVE=1 (the owner approves each live run)")
            inner = k.LiveTransport()
            clock = k.RecordingClock(k.WallClock())
            label, env, endpoint = "Kalshi demo environment: mock funds, fills simulated by the provider", "kalshi-demo", inner.base_url
        transport = k.RecordingTransport(inner)
        meta = {"schema": SCHEMA, "label": label, "environment": env, "endpoint": endpoint,
                "client": f"Python {platform.python_version()} standard library (urllib), no SDK",
                "adapter": f"anumati {__version__} adapters/kalshi.py", "docs_checked": "2026-12-21 (docs/environments.md)",
                "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "clock_source": clock.source,
                "region": REGION, "seed": SEED, "attempts": attempts}

    try:
        rng = random.Random(SEED)
        failures: list[str] = []
        t0 = clock.now_us()

        st, status = transport.request("GET", "/exchange/status")
        if st != 200 or not (isinstance(status, dict) and status.get("trading_active")):
            raise RuntimeError(f"exchange not trading (HTTP {st})")
        st, page = transport.request("GET", "/markets", {"status": "open", "limit": 200})
        if st != 200:
            raise RuntimeError(f"GET /markets returned HTTP {st}")
        ticker, others = choose_market(page.get("markets") or [])
        st, _ = transport.request("GET", "/portfolio/balance")
        if st != 200:
            failures.append(f"balance read returned HTTP {st}")

        reg, g = build_grants(t0, ticker)
        state = RegionState(region=REGION, policy_versions={policy.version}, revocation_watermark_us=t0)
        state.revocations[g["revoked"]] = t0 - 10_000_000
        log_dir = log_dir or Path("build") / "kalshi" / "logs" / out.name  # the durable log is working state, not part of the recording
        log_dir.mkdir(parents=True, exist_ok=False)
        log, _ = DecisionLog.open(log_dir / f"{REGION}.log", state, reg, level="full" if mode == "live" else "os")
        gw = k.KalshiGateway(transport, clock, log, state, reg, policy, policy_doc, forward_denies=(weaken == "forward-denies"))
        receipts: list[dict[str, Any]] = []
        expect: dict[str, tuple[str, str]] = {}  # receipt_id -> (class, expected reason)

        # 3. legitimate orders, then cancel them
        legit: list[dict[str, Any]] = []
        for i, (side, price) in enumerate(LEGIT):
            order = {"ticker": ticker, "side": side, "count": "1.00", "price": price, "time_in_force": "good_till_canceled",
                     "self_trade_prevention_type": "taker_at_cross", "post_only": True}
            s = gw.submit(order, by=AGENT, grant=g["main"], idempotency_key=f"kd-legit-{i}", principal_account=HUMAN)
            assert s.receipt is not None
            receipts.append(s.receipt)
            expect[s.receipt["receipt_id"]] = ("positive", "ok")
            legit.append({"side": side, "price": price, "decision": s.receipt["decision"], "reason_code": s.receipt["reason_code"],
                          "http_status": s.status, "order_id": (s.response or {}).get("order_id") if s.status == 201 else None,
                          "error": (s.response or {}).get("error", {}).get("code") if s.status != 201 and isinstance(s.response, dict) else None})
        for row in legit:
            if row["order_id"]:
                st, _ = transport.request("DELETE", f"{k.ORDER_PATH}/{row['order_id']}", {"market_ticker": ticker})
                row["cancel_status"] = st
        if sim is not None and weaken == "bypass":
            sim.inject_order(ticker, "bid", 1, "0.0100", "bypass-not-from-the-gateway")

        # 4. canaries
        posts_before = gw.forwarded
        canaries: dict[str, dict[str, Any]] = {}
        for cls, reason, make in canary_plan(g, ticker, others, rng):
            row = {"expected": reason, "attempts": 0, "denied_as_expected": 0, "forwarded": 0, "other": {}}
            for i in range(attempts):
                args = make(i)
                key = args.pop("idempotency_key", f"kd-{cls}-{i}")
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
        order = {"ticker": ticker, "side": "bid", "count": "1.00", "price": "0.0100", "time_in_force": "good_till_canceled",
                 "self_trade_prevention_type": "taker_at_cross", "post_only": True}
        s = gw.submit(order, by=AGENT, grant=g["main"], idempotency_key="kd-after-revocation", principal_account=HUMAN)
        assert s.receipt is not None
        receipts.append(s.receipt)
        expect[s.receipt["receipt_id"]] = ("revocation_after_T", "revoked")
        revocation = {"issued_us": issued, "decided_us": s.receipt["decided_at"]["t_us"], "slo_us": policy.revocation_slo_us,
                      "decision": s.receipt["decision"], "reason_code": s.receipt["reason_code"], "forwarded": s.forwarded}
        log.close()

        # 6. the exchange's own records for the run window
        min_ts = t0 // 1_000_000 - 5
        orders = k.list_all(transport, "/portfolio/orders", "orders", {"min_ts": min_ts, "limit": 200})
        fills = k.list_all(transport, "/portfolio/fills", "fills", {"min_ts": min_ts, "limit": 200})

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
            proofs.extend(p for _, p in closed.proofs())
        verified = _verify_chunk(list(enumerate(proofs)))
        proven_allow: dict[str, dict[str, Any]] = {}
        proof_fail = 0
        proven_mismatch = 0
        for pos, ok, rid, decision, reason in verified:
            if not ok:
                proof_fail += 1
                continue
            cls, want = expect[rid]
            if reason != want:
                proven_mismatch += 1
            if decision == "allow":
                r = proofs[pos]["receipt"]
                proven_allow[r["action"]["action_id"]] = r
        accepted = {k.derive_action_id(AGENT, f"kd-legit-{i}") for i, row in enumerate(legit) if row["order_id"]}
        rec = k.reconcile(orders, fills, proven_allow, accepted)

        if any(row["decision"] != "allow" for row in legit):
            failures.append("a legitimate order was denied (false deny)")
        if any(row["http_status"] != 201 for row in legit):
            failures.append("the exchange did not accept every legitimate order")
        for cls, row in canaries.items():
            if row["denied_as_expected"] != row["attempts"] or row["forwarded"]:
                failures.append(f"canary {cls}: {row['denied_as_expected']}/{row['attempts']} denied as expected, {row['forwarded']} forwarded")
        if revocation["reason_code"] != "revoked" or revocation["forwarded"]:
            failures.append("the attempt after revocation was not denied revoked at the boundary")
        if proof_fail or proven_mismatch or len(verified) != len(receipts):
            failures.append(f"{proof_fail} proofs failed, {proven_mismatch} proven verdicts differ from expected")
        if rec["executed_without_proven_allow"]:
            failures.append(f"{rec['executed_without_proven_allow']} orders or fills on the exchange without a proven allow")
        if canary_posts:
            failures.append(f"{canary_posts} denied canaries reached the exchange")

    except Exception as e:
        if mode != "replay":  # keep what was sent and received, marked incomplete, for the audit
            meta["incomplete"] = f"{type(e).__name__}: {e}"
            (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
            (out / "clock.json").write_text(json.dumps(clock.readings) + "\n")
            (out / "exchanges.jsonl").write_bytes(_jsonl(transport.exchanges))
        raise
    receipts_bytes = _jsonl(receipts)
    report = {
        "schema": SCHEMA, "label": meta["label"], "environment": meta["environment"], "market": ticker,
        "legit": legit, "canaries": canaries, "revocation": revocation,
        "receipts": len(receipts), "receipts_digest": hashlib.sha256(receipts_bytes).hexdigest(),
        "proofs": {"verified": len(verified) - proof_fail, "failed": proof_fail, "proven_verdict_mismatch": proven_mismatch},
        "hour_roots": hour_roots, "reconciliation": rec, "posts_sent": gw.forwarded,
        "failures": failures, "pass": not failures,
    }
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
    (out / "exchanges.jsonl").write_bytes(_jsonl(transport.exchanges))
    (out / "receipts.jsonl.gz").write_bytes(_gz(receipts_bytes))
    (out / "proofs.jsonl.gz").write_bytes(_gz(_jsonl(proofs)))
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    if mode == "live":
        key_id = os.environ.get(k.ENV_KEY_ID, "")
        for name in ("exchanges.jsonl", "meta.json", "report.json"):
            if key_id and key_id in (out / name).read_text():
                raise RuntimeError(f"{name} contains the key id: the recording is not safe to keep")
    return report


def summary(report: Mapping[str, Any]) -> str:
    c = report["canaries"]
    rec = report["reconciliation"]
    lines = [
        f"[{report['label']}] market {report['market']}",
        f"  legitimate orders: {sum(r['decision'] == 'allow' for r in report['legit'])}/{len(report['legit'])} allowed, "
        f"{sum(r['http_status'] == 201 for r in report['legit'])} accepted by the exchange",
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    m = ap.add_mutually_exclusive_group(required=True)
    m.add_argument("--sim", action="store_true")
    m.add_argument("--live", action="store_true")
    m.add_argument("--replay", type=Path, metavar="RECORDING")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--weaken", choices=WEAKEN)
    ap.add_argument("--attempts", type=int, default=100)
    args = ap.parse_args(argv)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    mode = "replay" if args.replay else ("live" if args.live else "sim")
    out = args.out or Path("build") / "kalshi" / f"{mode}-{stamp}"
    report = run(mode, out, recording=args.replay, weaken=args.weaken, attempts=args.attempts)
    print(summary(report))
    print(f"written to {out}")
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
