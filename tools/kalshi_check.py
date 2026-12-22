"""``make kalshi``: the M2 adapter, offline. No network, no keys.

1. One full run against the simulated exchange (SIMULATED, not Kalshi) must pass.
2. That run's recording must replay exactly (Tier A machinery).
3. Two deliberately broken setups must FAIL, each caught by reconciling the
   exchange's own records: a gateway that forwards denies, and an order placed on
   the account around the gateway.
4. Every committed live recording under recordings/kalshi-demo/ must replay:
   same requests byte for byte, identical receipts, every proof verifying, and
   reconciliation recomputed from the recorded exchange records.

Report: build/kalshi/report.json
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from anumati.adapters.kalshi_run import run, summary

ROOT = Path(__file__).resolve().parents[1]
RECORDINGS = ROOT / "recordings" / "kalshi-demo"


def main() -> int:
    base = ROOT / "build" / "kalshi" / datetime.now(timezone.utc).strftime("check-%Y%m%dT%H%M%S%fZ")
    logs = base / "logs"
    out: dict[str, object] = {"schema": "anumati.kalshi-check/0"}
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
    for rec in sorted(p for p in RECORDINGS.glob("*") if (p / "report.json").exists()) if RECORDINGS.exists() else []:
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
        print("live recordings: none committed yet (the first live run needs the owner's demo key and approval)")
    out["live_recordings"] = replays
    out["pass"] = bool(ok)
    (ROOT / "build" / "kalshi").mkdir(parents=True, exist_ok=True)
    (ROOT / "build" / "kalshi" / "report.json").write_text(json.dumps(out, indent=2) + "\n")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
