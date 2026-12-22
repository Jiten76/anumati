"""``make kalshi``, ``make alpaca``, ``make x402`` and ``make increase``: an adapter, offline. No network, no keys.

    PYTHONPATH=src python tools/adapter_check.py kalshi|alpaca|x402|increase

1. One full run against the venue's simulated exchange (SIMULATED, not the venue) must pass.
2. That run's recording must replay exactly (Tier A machinery).
3. Two deliberately broken setups must FAIL, each caught by reconciling the
   exchange's own records: a gateway that forwards denies, and an order placed on
   the account around the gateway.
4. Every committed live recording under recordings/<environment>/ must replay:
   same requests byte for byte, identical receipts, every proof verifying, and
   reconciliation recomputed from the recorded exchange records.

Report: build/<venue>/report.json
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from anumati.adapters import alpaca_run, increase_run, kalshi_run, x402_run
from anumati.adapters.runner import run as run_venue
from anumati.adapters.runner import summary

ROOT = Path(__file__).resolve().parents[1]
VENUES = {"kalshi": kalshi_run.VENUE, "alpaca": alpaca_run.VENUE, "x402": x402_run.VENUE, "increase": increase_run.VENUE}


def main(name: str) -> int:
    venue = VENUES[name]
    recordings = ROOT / "recordings" / venue.live_environment

    def run(mode: str, out: Path, **kw: object) -> dict:
        return run_venue(venue, mode, out, **kw)  # type: ignore[arg-type]

    base = ROOT / "build" / name / datetime.now(timezone.utc).strftime("check-%Y%m%dT%H%M%S%fZ")
    logs = base / "logs"
    out: dict[str, object] = {"schema": f"anumati.{name}-check/0"}
    ok = True

    sim = run("sim", base / "sim", log_dir=logs / "sim")
    print(summary(sim))
    rep = run("replay", base / "sim-replay", recording=base / "sim", log_dir=logs / "sim-replay")
    print(f"replay of the simulated run: {'PASS' if rep['pass'] else 'FAIL'}")
    ok &= sim["pass"] and rep["pass"]
    out["sim"] = {k: sim[k] for k in ("label", "market", "legit", "canaries", "revocation", "receipts", "receipts_digest", "proofs",
                                      "hour_roots", "reconciliation", "posts_sent", "pass")}
    out["sim_replay_pass"] = rep["pass"]

    weakened = {}
    for w in ("forward-denies", "bypass"):
        r = run("sim", base / f"weaken-{w}", weaken=w, log_dir=logs / f"weaken-{w}")
        caught = not r["pass"] and r["reconciliation"]["executed_without_proven_allow"] > 0
        weakened[w] = {"pass": r["pass"], "executed_without_proven_allow": r["reconciliation"]["executed_without_proven_allow"], "caught": caught}
        print(f"weakened {w}: {'caught' if caught else 'NOT CAUGHT'} "
              f"({r['reconciliation']['executed_without_proven_allow']} without a proven allow)")
        ok &= caught
    out["weakened"] = weakened

    replays = {}
    for rec in sorted(p for p in recordings.glob("*") if (p / "report.json").exists()) if recordings.exists() else []:
        r = run("replay", base / f"replay-{rec.name}", recording=rec, log_dir=logs / f"replay-{rec.name}")
        c = r["canaries"].values()
        replays[rec.name] = {"pass": r["pass"], "failures": r["failures"], "receipts": r["receipts"], "market": r["market"],
                             "canary_classes": len(c), "fewest_attempts_in_a_class": min(x["attempts"] for x in c),
                             "canary_denied_as_expected": sum(x["denied_as_expected"] for x in c),
                             "canary_attempts": sum(x["attempts"] for x in c),
                             "executed_without_proven_allow": r["reconciliation"]["executed_without_proven_allow"]}
        print(f"live recording {rec.name}: {'PASS' if r['pass'] else 'FAIL'} ({r['receipts']} receipts)")
        for f in r["failures"]:
            print(f"  FAIL: {f}")
        ok &= r["pass"]
    if not replays:
        print("live recordings: none committed yet (the first live run needs the owner's key and approval)")
    out["live_recordings"] = replays
    out["pass"] = bool(ok)
    (ROOT / "build" / name).mkdir(parents=True, exist_ok=True)
    (ROOT / "build" / name / "report.json").write_text(json.dumps(out, indent=2) + "\n")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in VENUES:
        sys.exit(f"usage: adapter_check.py {{{'|'.join(VENUES)}}}")
    sys.exit(main(sys.argv[1]))
