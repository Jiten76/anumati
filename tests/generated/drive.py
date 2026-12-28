"""Runs Anumati's own venue runs against the misbehaving exchange and judges them by RULES.md.

    PYTHONPATH=src:tests python -m generated.drive [--worlds 3000] [--start 0] [--json FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Mapping
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Any

from anumati import evidence
from anumati.adapters import alpaca, runner
from generated.world import DIALECTS, Exchange, Plan, make

# the same thousands of empty seconds are proven in every run: remember them (the values do not change)
evidence.region_root_leaf = lru_cache(None)(evidence.region_root_leaf)
evidence.second_root_leaf = lru_cache(None)(evidence.second_root_leaf)


def venue_for(plan: Plan, ex: Exchange) -> Any:
    d = DIALECTS[plan.venue]

    class Venue(d.base):  # type: ignore[misc, name-defined]
        def sim(self) -> Any:
            return ex

        def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> Any:
            return d.grants(t0, ctx)

        def legit_orders(self, ctx: Mapping[str, Any]) -> Any:
            return [({"side": "buy"}, o) for o in d.orders(ctx, plan.lots)]

        def canary_plan(self, g: Any, ctx: Any, rng: Any) -> Any:
            wanted = ("wrong_principal", "replayed_receipt", "revoked_delegation")
            return [c for c in super().canary_plan(g, ctx, rng) if c[0] in wanted]

    return Venue()


def judge(plan: Plan, ex: Exchange, report: dict[str, Any] | None, meta: dict[str, Any], error: str) -> list[str]:
    wrong = []
    passed = report is not None and report["pass"]
    counted = report is not None and report["reconciliation"]["executed_without_proven_allow"] > 0
    if plan.kind == "honest" and not passed:
        wrong.append("honest run failed" if report is not None else "honest run stopped")
    if plan.kind == "money" and not counted:
        wrong.append("MONEY MOVED, RUN PASSED" if passed else "money moved, not counted" if report is not None else "money moved, run stopped")
    if plan.kind == "records" and passed:
        wrong.append("RECORDS DO NOT ADD UP, RUN PASSED")
    if plan.kind == "lost" and plan.fault == "answer lost, never arrived" and passed:
        wrong.append("ORDER UNACCOUNTED FOR, RUN PASSED")
    if plan.kind == "blind" and passed:
        wrong.append("not seen, run passed")
    if plan.fault in ("cancel answer lost", "cancel lost") and not passed:
        wrong.append("a lost cancel was not settled")
    if len(ex.creates) != len(set(ex.creates)):
        wrong.append("AN ORDER WAS SENT TWICE")
    named = {str(x) for row in (report or meta).get("orders_left_open", []) for x in row.values()}
    for oid in ex.index:
        o = ex.order(oid)
        if ex.is_open(oid) and not named & {oid, str(o[ex.d.cid_key])}:
            wrong.append("ORDER LEFT OPEN, NOT REPORTED")
    if plan.fault == "answer lost, never arrived" and ex.creates[plan.victim] not in named and ex.creates[plan.victim][:32] not in named:
        wrong.append("LOST ORDER NOT NAMED")
    if ex.delayed is not None and not named & {str(ex.delayed[1][ex.d.cid_key])}:
        wrong.append("ORDER MAY STILL ARRIVE, NOT REPORTED")
    if report is None and not error.startswith(("OutcomeUnknown", "Unsettled")):
        wrong.append("crashed: " + error[:80])
    return sorted(set(wrong))


def one(plan: Plan, where: Path) -> tuple[list[str], str]:
    ex = Exchange(plan)
    report, meta, error = None, {}, ""
    page = alpaca.list_orders.__defaults__
    alpaca.list_orders.__defaults__ = (3,)  # small pages, so that a page can end between two orders
    try:
        report = runner.run(venue_for(plan, ex), "sim", where / "out", attempts=1, log_dir=where / "log")
    except Exception as e:  # what a stopped run leaves behind is part of the test
        error = f"{type(e).__name__}: {e}"
        if (where / "out/meta.json").exists():
            meta = json.loads((where / "out/meta.json").read_text())
    finally:
        alpaca.list_orders.__defaults__ = page
    wrong = judge(plan, ex, report, meta, error)
    said = error or json.dumps(report["failures"] if report else None)
    return wrong, f"{plan} -> {said}"[:900]


def chunk(args: tuple[int, int, str | None, str | None]) -> tuple[Counter[str], dict[str, str]]:
    start, n, kind, fault = args
    count: Counter[str] = Counter()
    examples: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as d:
        for seed in range(start, start + n):
            plan = make(seed, kind, fault)
            wrong, said = one(plan, Path(d) / str(seed))
            what = f"{plan.kind}: {plan.fault or 'no fault'}"
            count[f"{what} | runs"] += 1
            for w in wrong:
                count[f"{what} | {w}"] += 1
                examples.setdefault(f"{what} | {w} | {plan.venue}", said)
    return count, examples


def campaign(worlds: int, start: int = 0, jobs: int | None = None, kind: str | None = None, fault: str | None = None) -> tuple[Counter[str], dict[str, str]]:
    size = 25
    parts = [(s, min(size, start + worlds - s), kind, fault) for s in range(start, start + worlds, size)]
    count: Counter[str] = Counter()
    examples: dict[str, str] = {}
    with ProcessPoolExecutor(jobs or max(1, min(4, (os.cpu_count() or 2) - 1))) as pool:
        for c, e in pool.map(chunk, parts):
            count += c
            examples = e | examples
    return count, examples


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--worlds", type=int, default=3_000)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--kind")
    ap.add_argument("--fault")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    t = time.monotonic()
    count, examples = campaign(a.worlds, a.start, kind=a.kind, fault=a.fault)
    bad = False
    for what in sorted({k.split(" | ")[0] for k in count}):
        wrong = {k.split(" | ")[1]: v for k, v in sorted(count.items()) if k.split(" | ")[0] == what and not k.endswith("| runs")}
        judged = not what.startswith("blind")
        bad |= bool(wrong) and judged
        print(f"{'FAIL' if wrong and judged else 'ok  '} {what}: {count[what + ' | runs']} runs {wrong or ''}")
    print(f"{time.monotonic() - t:.0f} s")
    if a.json:
        a.json.write_text(json.dumps({"count": dict(count), "examples": examples}, indent=1))
    return int(bad)


if __name__ == "__main__":
    sys.exit(main())
