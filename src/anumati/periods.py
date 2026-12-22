"""Signing-period harness (M7, decision 0011): the same evidence signed every hour, minute and second.

Run: PYTHONPATH=src python3 -m anumati.periods [--weaken skip-idle|no-prev]

Input: the frozen scenario receipts from build/evidence/proofs.jsonl. For each
period it proves every receipt, checks the exact counts frozen in
expectations/signing-periods.json, plants each failure listed there and
requires the reason the verifier gives, measures the cost, then flips every bit
of every proof (tools/tamper.py) and of a short statement chain.

Cost is measured on the 3,600 seconds of the frozen hour and scaled by 24 for a
day; that is arithmetic, and labelled so. Timings are taken before the sweep,
which uses every core. ``--weaken`` breaks the signer on purpose: the run must
then fail.
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import os
import statistics
import sys
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / "tools"))  # last, so tools/numbers.py cannot shadow the standard library

import tamper  # type: ignore[import-not-found]  # noqa: E402

from anumati import evidence as E  # noqa: E402
from anumati.canonical import canonical_bytes, leaf_hash  # noqa: E402
from anumati.merkle import Tree  # noqa: E402

DAY_S, HASH_B = 86_400, 32
OUT = ROOT / "build" / "periods"
WEAKEN = ("skip-idle", "no-prev")


def dumps(v: Any) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def path_hashes(n: int) -> int:
    t = Tree([i.to_bytes(4, "big") + bytes(28) for i in range(n)])
    return max(len(t.path(i)) for i in (0, n // 2, n - 1))


def relink(signed: list[dict[str, Any]], prev: str = E.GENESIS_PREV, link: bool = True) -> list[dict[str, Any]]:
    """Re-sign statements into a chain: what someone holding the signing key could do."""
    out = []
    for one in signed:
        s = one["statement"]
        out.append(E.sign_period(s["start_s"], s["seconds"], s["regions"], s["root"], s["receipts"], prev))
        if link:
            prev = leaf_hash(out[-1]["statement"])
    return out


def weakened(signed: list[dict[str, Any]], how: str | None) -> list[dict[str, Any]]:
    if how == "skip-idle":
        return relink([x for x in signed if x["statement"]["receipts"]])
    if how == "no-prev":
        return relink(signed, link=False)
    return signed


def altered(one: dict[str, Any], prev: str) -> dict[str, Any]:
    """The same period with a different root, freshly signed."""
    s = one["statement"]
    return E.sign_period(s["start_s"], s["seconds"], s["regions"], "ab" * 32, s["receipts"], prev)


def planted(proofs: dict[int, list[dict[str, Any]]], signed: list[dict[str, Any]], start: int) -> dict[str, list[str]]:
    """Each planted failure and everything the verifier says about it. ``signed`` is the honest minute chain."""
    V, pkey, pkid, pctx = tamper._verifier(60)
    _, hkey, hkid, hctx = tamper._verifier(3600)
    end = start + 3600

    def chain(c: list[dict[str, Any]]) -> list[str]:
        return list(V.verify_chain(c, pkey, pkid, pctx, 60, start, end))

    idle = next(i for i, x in enumerate(signed) if i and not x["statement"]["receipts"])
    swapped = [*signed]
    swapped[3], swapped[4] = swapped[4], swapped[3]
    rewritten = [*signed]
    rewritten[5] = altered(signed[5], signed[5]["statement"]["prev"])

    short_hour = copy.deepcopy(proofs[3600][0])
    short_hour["statement"]["seconds"] = 60
    short_hour["signature"] = E.hour_signer_key().sign(E.HOUR_SIGNING_CONTEXT + canonical_bytes(short_hour["statement"])).hex()
    crossed = copy.deepcopy(proofs[60][0])
    crossed["signature"] = E.period_signer_key().sign(E.HOUR_SIGNING_CONTEXT + canonical_bytes(crossed["statement"])).hex()

    cases: dict[str, Callable[[], list[str]]] = {
        "idle_period_skipped": lambda: chain(signed[:idle] + signed[idle + 1:]),
        "period_dropped_and_relinked": lambda: chain(relink(signed[:7] + signed[8:])),
        "periods_swapped": lambda: chain(swapped),
        "last_period_missing": lambda: chain(signed[:-1]),
        "first_period_missing": lambda: chain(relink(signed[1:])),
        "one_period_rewritten_and_resigned": lambda: chain(rewritten),
        "hourly_proof_offered_for_a_faster_period": lambda: V.verify_proof(proofs[3600][0], pkey, pkid, pctx, 60),
        "faster_proof_offered_as_hourly": lambda: V.verify_proof(proofs[60][0], hkey, hkid, hctx),
        "minute_proof_offered_as_second": lambda: V.verify_proof(proofs[60][0], pkey, pkid, pctx, 1),
        "hour_statement_covering_60_seconds": lambda: V.verify_proof(short_hour, hkey, hkid, hctx),
        "period_statement_signed_as_an_hour": lambda: V.verify_proof(crossed, pkey, pkid, pctx, 60),
        # not catchable from the chain alone: everything from statement 5 on, rewritten and re-signed
        "chain_rewritten_to_its_end_and_resigned": lambda: chain(
            signed[:5] + relink([altered(signed[5], ""), *signed[6:]], signed[5]["statement"]["prev"])),
    }
    return {name: run() for name, run in cases.items()}


def timed(fn: Callable[[], Any], repeats: int = 5) -> float:
    """Median seconds over ``repeats`` runs."""
    out = []
    for _ in range(repeats):
        t = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t)
    return statistics.median(out)


def sign_all(key: Any, messages: list[bytes]) -> None:
    for m in messages:
        key.sign(m)


def check_statements(V: Any, key: Any, kid: str, ctx: bytes, signed: list[dict[str, Any]], period: int, start: int) -> None:
    """Check one hour of statements with nothing remembered from an earlier check."""
    V._SIG_CACHE.clear()
    if period == 3600:
        V._signature_ok(key, signed[0]["signature"], ctx + canonical_bytes(signed[0]["statement"]))
    else:
        V.verify_chain(signed, key, kid, ctx, period, start, start + 3600)


def sweep_chain(signed: list[dict[str, Any]], period: int) -> dict[str, int]:
    """Flip every bit of a five-statement chain, one at a time."""
    V, key, kid, ctx = tamper._verifier(period)
    lines = [dumps(x).encode() for x in signed[:5]]
    start = signed[0]["statement"]["start_s"]
    end = start + 5 * period
    out = {"mutations": 0, "survived": 0}
    for n, line in enumerate(lines):
        buf = bytearray(line)
        for i in range(len(buf)):
            for bit in range(8):
                buf[i] ^= 1 << bit
                out["mutations"] += 1
                try:
                    obj = json.loads(bytes(buf))
                except (ValueError, UnicodeDecodeError):
                    obj = None
                if obj is not None and not V.verify_chain([*signed[:n], obj, *signed[n + 1:5]], key, kid, ctx, period, start, end):
                    out["survived"] += 1
                buf[i] ^= 1 << bit
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--weaken", choices=WEAKEN)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--report", type=Path, default=OUT / "report.json")
    args = ap.parse_args()
    exp = json.loads((ROOT / "expectations" / "signing-periods.json").read_text())
    receipts = [json.loads(x)["receipt"] for x in (ROOT / "build" / "evidence" / "proofs.jsonl").read_text().splitlines()]
    first = E.receipt_second(receipts[0])
    start = first - first % 3600
    OUT.mkdir(parents=True, exist_ok=True)
    problems: list[str] = []
    V: Any
    signed: list[dict[str, Any]]
    want: dict[str, Any]
    rows: dict[str, dict[str, Any]] = {}
    cost: dict[str, dict[str, Any]] = {}
    proofs: dict[int, list[dict[str, Any]]] = {}
    chains: dict[int, list[dict[str, Any]]] = {}
    region_and_cross = path_hashes(50_000) + path_hashes(len(E.REGIONS))

    for period in E.PERIODS:
        V, key, kid, ctx = tamper._verifier(period)
        want = exp["periods"][str(period)]
        if period == 3600:
            hour = E.close_hour(receipts, start)
            proofs[period] = [p for _, p in hour.proofs()]
            signed = [{"statement": hour.statement, "signature": hour.signature}]
        else:
            closed = E.close_periods(receipts, start, 3600, period)
            proofs[period] = [p for _, p in closed.proofs()]
            signed = chains[period] = weakened(closed.signed, args.weaken)
            problems += [f"{period} s chain: {e}" for e in V.verify_chain(signed, key, kid, ctx, period, start, start + 3600)[:3]]
        bad = [e for p in proofs[period] for e in V.verify_proof(p, key, kid, ctx, period)]
        if bad or len(proofs[period]) != len(receipts):
            problems.append(f"{period} s: {len(proofs[period])} proofs for {len(receipts)} receipts, errors {bad[:3]}")
        top = path_hashes(period)
        row: dict[str, Any] = {
            "proof_schema": proofs[period][0]["schema"], "statement_schema": signed[0]["statement"]["schema"],
            "signatures_per_day": len(signed) * DAY_S // 3600, "statements_in_the_frozen_hour": len(signed),
            "period_path_hashes": top, "full_proof_path_bytes_at_50000": (region_and_cross + top) * HASH_B,
            "longest_wait_for_a_signature_s": signed[0]["statement"]["seconds"],
        }
        problems += [f"{period} s {k}: expected {want[k]}, got {v}" for k, v in row.items() if v != want[k]]
        lines = [dumps(p) for p in proofs[period]]
        (OUT / f"proofs-{period}.jsonl").write_text("\n".join(lines) + "\n")
        (OUT / f"statements-{period}.jsonl").write_text("\n".join(dumps(x) for x in signed) + "\n")
        row["proofs_verified"] = len(proofs[period])
        row["mean_proof_bytes"] = round(statistics.mean(map(len, lines)))
        row["statement_bytes_per_day"] = sum(len(dumps(x)) + 1 for x in signed) * DAY_S // 3600
        rows[str(period)] = row

        skey = E.hour_signer_key() if period == 3600 else E.period_signer_key()
        messages = [ctx + canonical_bytes(x["statement"]) for x in signed]
        reps = math.ceil(1000 / len(messages))
        sign_s = timed(partial(sign_all, skey, messages * reps)) / (reps * len(messages))

        cost[str(period)] = {"sign_us_per_statement": round(sign_s * 1e6, 1), "sign_s_per_day": round(sign_s * row["signatures_per_day"], 3),
                             "chain_verify_s_per_day": round(timed(partial(check_statements, V, key, kid, ctx, signed, period, start)) * 24, 3)}

    plants: dict[str, dict[str, Any]] = {}
    if not args.weaken:
        got = planted(proofs, chains[60], start)
        if set(got) != set(exp["planted"]) | set(exp["must_not_be_caught_yet"]):
            problems.append("planted cases differ from the frozen list")
        for name, errs in got.items():
            reason = exp["planted"].get(name)
            ok = any(reason in e for e in errs) if reason else not errs
            plants[name] = {"expected": reason or "not caught (known limit, M8)", "as_expected": ok, "said": errs[:2]}
            if not ok:
                problems.append(f"planted {name}: expected {reason or 'no finding'}, verifier said {errs[:3]}")

    sweeps: dict[str, dict[str, int]] = {}
    if not problems:
        for period in (60, 1):  # the hourly proofs are swept by make tamper
            r = tamper.run(OUT / f"proofs-{period}.jsonl", args.workers, period=period)
            c = sweep_chain(chains[period], period)
            sweeps[str(period)] = {"mutations": r["mutations"], "survived": r["survived"], "unchanged_parse": r["unchanged_parse"],
                                   "chain_mutations": c["mutations"], "chain_survived": c["survived"]}
            if r["survived"] or c["survived"] or r["mutations"] < exp["tamper"]["min_mutations_per_period"]:
                problems.append(f"{period} s tamper sweep: {sweeps[str(period)]}")

    report = {"schema": "anumati.periods-report/0", "weaken": args.weaken, "receipts": len(receipts), "periods": rows, "planted": plants,
              "tamper": sweeps, "cost": cost, "pass": not problems, "problems": problems,
              "note": "Frozen-scenario receipts, one hour, synthetic. Per-day figures are the measured hour x 24. Signing time is one Ed25519 signature "
                      "in software with a harness key, trees not included; an HSM or a remote signer would be slower."}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for p, row in rows.items():
        c = cost[p]
        print(f"every {p} s: {row['signatures_per_day']:,} signatures/day, {row['statement_bytes_per_day']:,} B/day of statements, proof path "
              f"{row['full_proof_path_bytes_at_50000']} B; sign {c['sign_us_per_statement']} us each, chain verify {c['chain_verify_s_per_day']} s/day")
    if plants:
        print(f"planted cases as expected: {sum(x['as_expected'] for x in plants.values())}/{len(plants)}")
    for p, s in sweeps.items():
        print(f"tamper at {p} s: {s['mutations']:,} proof and {s['chain_mutations']:,} chain mutations, {s['survived'] + s['chain_survived']} survived")
    for x in problems:
        print(f"FAIL {x}")
    print("PASS" if not problems else "FAIL")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
