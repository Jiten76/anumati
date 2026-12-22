"""Tamper sweep (addendum: flipping any single byte in any committed receipt, root or proof
makes verification fail; at least 1,000,000 mutations, count published).

Run: PYTHONPATH=src python3 tools/tamper.py [--proofs build/evidence/proofs.jsonl] [--workers W]

Exhaustive, not sampled: for every byte of every proof line (receipt, region
path and root, cross-region path and root, hour path, signed hour statement,
signature), flip each of its 8 bits in turn, one mutation at a time, and hand
the mutated line to the standalone verifier (src/anumati/verify.py, loaded
from its file, which imports nothing from the package). Newline bytes are
skipped: they separate proofs rather than belong to one.

Each mutation lands in exactly one bucket:

  rejected_unreadable   the line is no longer valid JSON (a reader rejects it)
  rejected_verify       it parses, and the verifier reports at least one failure
  unchanged_parse       it parses to the same object as the original (no change
                        in meaning, so nothing to catch); counted, and listed
  survived              it parses to a different object and still verifies.
                        Must be 0.

The run fails unless survived is 0 and the mutation count reaches the frozen
target (policy.json targets.tamper_mutations).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
HOUR_S = 3600
_V: dict[str, Any] = {}


def _verifier(period: int = HOUR_S) -> Any:
    """The standalone verifier with the key pinned for this signing period (decision 0011)."""
    name = "hour-signer.json" if period == HOUR_S else "period-signer.json"
    if name not in _V:
        spec = importlib.util.spec_from_file_location("anumati_standalone_verify", ROOT / "src" / "anumati" / "verify.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        key, kid, ctx = mod.load_key(json.loads((ROOT / "keys" / name).read_text()))
        _V[name] = (mod, key, kid, ctx)
    return _V[name]


def sweep_line(line_no: int, line: bytes, start: int, stop: int, period: int = HOUR_S) -> dict[str, Any]:
    """Flip every bit of bytes [start, stop) of one proof line."""
    mod, key, kid, ctx = _verifier(period)
    original = json.loads(line)
    assert not mod.verify_proof(original, key, kid, ctx, period), f"line {line_no} does not verify before mutation"
    buf = bytearray(line)
    out: dict[str, Any] = {"mutations": 0, "rejected_unreadable": 0, "rejected_verify": 0, "unchanged_parse": 0, "survived": 0, "survivors": [], "unchanged": []}
    for i in range(start, stop):
        orig = buf[i]
        for bit in range(8):
            buf[i] = orig ^ (1 << bit)
            out["mutations"] += 1
            try:
                obj = json.loads(bytes(buf))
            except (ValueError, UnicodeDecodeError):
                out["rejected_unreadable"] += 1
                continue
            if obj == original:
                out["unchanged_parse"] += 1
                if len(out["unchanged"]) < 20:
                    out["unchanged"].append((line_no, i, bit, chr(orig), chr(orig ^ (1 << bit))))
                continue
            if mod.verify_proof(obj, key, kid, ctx, period):
                out["rejected_verify"] += 1
            else:
                out["survived"] += 1
                if len(out["survivors"]) < 20:
                    out["survivors"].append((line_no, i, bit, line[max(0, i - 40): i + 40].decode("ascii", "replace")))
        buf[i] = orig
    return out


def _job(args: tuple[int, bytes, int, int, int]) -> dict[str, Any]:
    return sweep_line(*args)


def run(proofs_path: Path, workers: int, chunk: int = 2000, period: int = HOUR_S) -> dict[str, Any]:
    lines = [ln.rstrip(b"\n") for ln in proofs_path.read_bytes().splitlines() if ln.strip()]
    jobs = [(n, ln, a, min(a + chunk, len(ln)), period) for n, ln in enumerate(lines, 1) for a in range(0, len(ln), chunk)]
    total: dict[str, Any] = {"mutations": 0, "rejected_unreadable": 0, "rejected_verify": 0, "unchanged_parse": 0, "survived": 0, "survivors": [], "unchanged": []}
    parts = ProcessPoolExecutor(max_workers=workers).map(_job, jobs) if workers else map(_job, jobs)
    for part in parts:
        for k in ("mutations", "rejected_unreadable", "rejected_verify", "unchanged_parse", "survived"):
            total[k] += part[k]
        total["survivors"] += part["survivors"]
        total["unchanged"] += part["unchanged"]
    total["proofs"] = len(lines)
    total["bytes"] = sum(len(ln) for ln in lines)
    total["survivors"] = total["survivors"][:50]
    total["unchanged"] = total["unchanged"][:50]
    return total


def main() -> int:
    policy = json.loads((ROOT / "frozen" / "policy.json").read_text())
    target = policy["targets"]["tamper_mutations"]
    ap = argparse.ArgumentParser()
    ap.add_argument("--proofs", default="build/evidence/proofs.jsonl")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--report", default="build/tamper/report.json")
    args = ap.parse_args()
    t0 = time.perf_counter()
    r = run(Path(args.proofs), args.workers)
    r["seconds"] = round(time.perf_counter() - t0, 1)
    r["target"] = target
    for s in r["survivors"][:10]:
        print("SURVIVED", s)
    print(f"{r['mutations']} single-bit mutations over {r['bytes']} bytes of {r['proofs']} proofs: "
          f"{r['rejected_unreadable']} unreadable, {r['rejected_verify']} rejected by the verifier, "
          f"{r['unchanged_parse']} unchanged in meaning, {r['survived']} survived; {r['seconds']} s on {args.workers} worker(s)")
    out = Path(args.report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"schema": "anumati.tamper-report/0", **r}, indent=2) + "\n")
    if r["mutations"] < target:
        print(f"note: {r['mutations']} mutations is below the target of {target}")
    return 0 if r["survived"] == 0 and r["mutations"] >= target else 1


if __name__ == "__main__":
    sys.exit(main())
