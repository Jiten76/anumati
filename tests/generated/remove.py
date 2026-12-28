"""Removes one safeguard at a time from a copy of Anumati; the misbehaving exchange must notice.

A control comes first: the same copy with nothing removed must pass, so that a broken copy
cannot look like a noticed removal.

    PYTHONPATH=src:tests python -m generated.remove
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE, RUN, ALP, GEM, KAL = "base.py", "runner.py", "alpaca.py", "gemini.py", "kalshi.py"
#: name: (file, the safeguard, what replaces it, the runs that need it)
SAFEGUARDS: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "an order needs a proven receipt": (BASE, 'problems = ["no proven allow receipt for this client_order_id"]', "continue", ("--fault", "around the gateway")),
    "the order is compared": (BASE, 'problems, unverified = judge(o, r["action"])', "problems, unverified = [], False", ("--kind", "money")),
    "one receipt, one order": (BASE, 'problems = [f"a second order for one receipt; order {first.get(order_id_key)} used it"]', "continue", ("--fault", "ordered twice")),
    "not more than allowed": (BASE, 'if max(total, state.filled or 0) * units > a["quantity"] * SCALE:', "if False:", ("--fault", "overfilled")),
    "the fill's market": (BASE, 'if any(f.market != a["market"] for f in fills):', "if False:", ("--fault", "fill in another market")),
    "no worse than the limit": (BASE, '(f.price > state.limit if a["side"] == "buy" else f.price < state.limit)', "False", ("--fault", "worse price")),
    "both sides have a worse price": (BASE, '(f.price > state.limit if a["side"] == "buy" else f.price < state.limit)', "f.price > state.limit", ("--fault", "worse price")),
    "a fill needs an order": (BASE, 'if str(f.get("order_id")) not in order_ids]', "if False]", ("--fault", "fill of no order")),
    "fills add up": (BASE, "if state.filled != total:", "if False:", ("--fault", "fill missing")),
    "open orders are listed": (BASE, "if reader.order(o).open:", "if False:", ("--fault", "never closes")),
    "one order listed twice is one": (BASE, "(reader is not None or first == o)", "first == o", ("--kind", "honest")),
    "a missing order fails the run": (RUN, 'if rec["allows_forwarded_not_on_exchange"]:', "if False:", ("--fault", "order missing")),
    "fills that do not add up fail the run": (RUN, 'if rec.get("records_incomplete"):', "if False:", ("--fault", "fill twice")),
    "an open order fails the run": (RUN, 'if rec.get("orders_left_open"):', "if False:", ("--fault", "never closes")),
    "the records are read again": (RUN, "SETTLE_READS = 6", "SETTLE_READS = 0", ("--kind", "honest")),
    "an open order is cancelled again": (RUN, 'rec.get("orders_left_open", []) if cancels else []', "[]", ("--fault", "cancel lost")),
    "a stopped run cleans up": (RUN, "if gw is not None and gw.sent:", "if False:", ("--fault", "answer lost, arrived")),
    "a lost cancel does not stop the run": (RUN, 'row["cancel_status"] = None  # settle() reads what became of it', "raise", ("--fault", "cancel answer lost")),
    "a stopped run names lost orders": (RUN, 'for c in rec["allows_forwarded_not_on_exchange"]]', "for c in ()]", ("--fault", "answer lost, never arrived")),
    "orders with one time are not lost": (ALP, "after = earlier[-1]", "after = times[-1]", ("--kind", "honest")),
    "the newer copy counts": (ALP, 'out[str(o.get("id"))] = o', 'out.setdefault(str(o.get("id")), o)', ("--kind", "honest")),
}

CONTROL = "nothing removed"


def notice(name: str) -> tuple[str, bool, str]:
    file, old, new, runs = SAFEGUARDS.get(name, ("", "", "", ()))
    with tempfile.TemporaryDirectory() as d:
        skip = shutil.ignore_patterns("__pycache__")
        for part in ("src", "tests/generated", "frozen", "schema", "expectations", "keys", "contract"):
            shutil.copytree(ROOT / part, Path(d) / part, ignore=skip)
        if file:
            target = Path(d) / "src/anumati/adapters" / file
            text = target.read_text()
            assert text.count(old) == 1, f"{name}: the safeguard's text was found {text.count(old)} times"
            target.write_text(text.replace(old, new))
        p = subprocess.run([sys.executable, "-m", "generated.drive", "--worlds", "160", *runs], check=False, cwd=d, text=True, capture_output=True,
                           env={**os.environ, "PYTHONPATH": f"{d}/src{os.pathsep}{d}/tests"})
        said = [x for x in p.stdout.splitlines() if x.startswith("FAIL")]
        return name, bool(p.returncode and said), (said or [p.stderr.strip()[-300:]])[0][:190]


if __name__ == "__main__":
    _, failed, detail = notice(CONTROL)
    if failed or detail:
        raise SystemExit(f"the copy with nothing removed does not pass: {detail}")
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(notice, SAFEGUARDS))
    for name, seen, detail in results:
        print(f"{'noticed' if seen else 'NOT NOTICED'}  {name}: {detail}")
    print(f"{sum(r[1] for r in results)} of {len(results)} removals noticed")
    raise SystemExit(not all(r[1] for r in results))
