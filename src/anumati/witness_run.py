"""The witness harness (M8, decision 0012): three witness processes, a log, and every way we know to fool them.

Run: PYTHONPATH=src python3 -m anumati.witness_run [--weaken witness-no-check|witness-forgets]

1. **Honest run.** 24 hourly statements (the frozen hour and 23 idle ones) and the
   60 one-minute statements of the frozen hour, each logged, checkpointed and sent
   to three separate witness processes. No refusals; every statement must end up
   provable in a co-signed checkpoint; the detector must find nothing.
2. **Planted attacks.** Every case in expectations/witness.json, each against fresh
   witnesses, each caught by whom and for the reason written there.
3. **Consistency proofs** for every pair of sizes up to 65, right and wrong ones.
4. **Tamper sweep.** Every bit of the witnessed statements, one at a time. The swept
   ones carry exactly the two co-signatures needed: with a spare third, damaging one
   rightly changes nothing.

``--weaken`` swaps in a bad witness; the run must then fail. Everything runs on
one machine with harness keys: it shows the protocol, not independence.
Report: build/witness/report.json
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from anumati import evidence as E
from anumati import verify as V
from anumati.grants import harness_private_key
from anumati.log import COSIGNATURE_CONTEXT, NEEDED, WITNESSES, StatementLog
from anumati.merkle import Tree
from anumati.periods import altered, dumps, relink
from anumati.witness import KEY_ENV, compare

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build" / "witness"
PINS_PATH = ROOT / "keys" / "witness-pins.json"
WEAKEN = ("witness-no-check", "witness-forgets")


class Refused(Exception):
    pass


class Remote:
    """One witness process, spoken to over its standard input and output."""

    def __init__(self, name: str, log: StatementLog, state: Path, weaken: str | None = None) -> None:
        self.name, self.log, self.state, self.weaken = name, log, state, weaken
        self.cosign_s: list[float] = []
        self.refusals: list[str] = []
        if not state.exists() and weaken != "forgets":
            r = subprocess.run(self._args("--init"), env=self._env(), capture_output=True, text=True)
            if r.returncode:
                raise Refused(r.stderr.strip())
        self.start()

    def _args(self, *extra: str) -> list[str]:
        weak = ["--weaken", self.weaken] if self.weaken else []
        return [sys.executable, "-m", "anumati.witness", "--name", self.name, "--state", str(self.state), "--pins", str(PINS_PATH),
                "--log", self.log.name, "--first", str(self.log.first_s), "--period", str(self.log.period), *weak, *extra]

    def _env(self) -> dict[str, str]:
        return {**os.environ, "PYTHONPATH": str(ROOT / "src"), KEY_ENV: harness_private_key(self.name).private_bytes_raw().hex()}

    def start(self) -> None:
        self.p = subprocess.Popen(self._args(), env=self._env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def ask(self, q: dict[str, Any]) -> dict[str, Any]:
        assert self.p.stdin and self.p.stdout and self.p.stderr
        try:
            self.p.stdin.write(json.dumps(q) + "\n")
            self.p.stdin.flush()
            line = self.p.stdout.readline()
        except BrokenPipeError:
            line = ""
        if not line:
            self.p.wait(timeout=20)
            raise Refused(self.p.stderr.read().strip())
        return dict(json.loads(line))

    def kill(self) -> None:
        self.p.kill()  # SIGKILL
        self.close()

    def close(self) -> None:
        for f in (self.p.stdin, self.p.stdout, self.p.stderr):
            if f:
                try:
                    f.close()
                except BrokenPipeError:
                    pass
        self.p.wait(timeout=20)

    def last_size(self) -> int:
        last = self.ask({"op": "last"})["last"]
        return int(last["checkpoint"]["size"]) if last else 0

    def cosign(self, log: StatementLog, signed: dict[str, Any] | None = None, proof: list[str] | None = None) -> dict[str, Any]:
        """Ask for a co-signature on ``log``'s checkpoint, with the honest consistency proof unless given one."""
        signed = signed or log.checkpoint()
        size, m = signed["checkpoint"]["size"], self.last_size()
        if proof is None:
            proof = log.consistency(m, size) if 0 < m < size <= len(log.leaves) else []
        t = time.perf_counter()
        r = self.ask({"op": "cosign", **signed, "proof": proof})
        self.cosign_s.append(time.perf_counter() - t)
        if not r["ok"]:
            self.refusals.append(r["reason"])
        return r


def make_log(name: str, statements: list[dict[str, Any]], first_s: int, period: int, check_place: bool = True) -> StatementLog:
    log = StatementLog(name, first_s, period)
    for st in statements:
        log.append(st, check_place)
    return log


def prefix(log: StatementLog, n: int) -> StatementLog:
    out = StatementLog(log.name, log.first_s, log.period)
    out.leaves = log.leaves[:n]
    return out


def honest(name: str, statements: list[dict[str, Any]], first_s: int, period: int, d: Path, weaken: str | None, pins: V.Pins) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    """Log, checkpoint and co-sign one statement at a time, then prove every statement and compare every view."""
    log = StatementLog(name, first_s, period)
    ws = [Remote(w, log, d / f"{name.replace('/', '-')}-{w[-2:]}.json", weaken) for w in WITNESSES]
    views, bundles, problems = [], [], []
    worst_proof = 0
    try:
        for n, st in enumerate(statements):
            log.append(st)
            signed = log.checkpoint()
            if n:
                worst_proof = max(worst_proof, len(log.consistency(n, n + 1)))
            replies = [w.cosign(log, signed) for w in ws]
            cos = [r["cosignature"] for r in replies if r["ok"]]
            views.append({"holder": f"holder {n}", **signed, "cosignatures": cos})
            now = log.witnessed(n, signed, cos)
            problems += [f"{name} statement {n}, when logged: {e}" for e in V.verify_witnessed(now, st, pins, log.identity)]
        final = views[-1]
        for n, st in enumerate(statements):
            bundles.append(log.witnessed(n, {k: final[k] for k in ("checkpoint", "signature")}, final["cosignatures"][:NEEDED]))
            problems += [f"{name} statement {n}, at the end: {e}" for e in V.verify_witnessed(bundles[-1], st, pins, log.identity)]
        found = compare(views, log.consistency, pins, log.identity)
        refusals = [r for w in ws for r in w.refusals]
        problems += [f"{name}: {x}" for x in found[:3] + refusals[:3]]
    finally:
        for w in ws:
            w.close()
    row = {"statements": len(statements), "inclusion_path_hashes": max(len(b["path"]) for b in bundles), "refusals": len(refusals),
           "unwitnessed_statements": sum("statement" in p for p in problems), "detector_findings": len(found), "cosignatures": sum(len(v["cosignatures"]) for v in views),
           "consistency_proof_hashes_worst": worst_proof, "witnessed_bytes_mean": round(statistics.mean(len(dumps(b)) for b in bundles)),
           "cosign_s": [t for w in ws for t in w.cosign_s]}
    return row, problems, bundles


def attacks(minutes: list[dict[str, Any]], hours: list[dict[str, Any]], start: int, first_hour: int, d: Path, weaken: str | None, pins: V.Pins) -> dict[str, list[str]]:
    """Each planted case and what the party that should catch it says."""
    stm = [x["statement"] for x in minutes]
    prev = minutes[5]["statement"]["prev"]
    forked = [x["statement"] for x in minutes[:5] + relink([altered(minutes[5], prev), *minutes[6:]], prev)]
    name = "anumati-harness/attack-60"
    true, fork = make_log(name, stm, start, 60), make_log(name, forked, start, 60)
    count = iter(range(1000))

    def fresh(weak: str | None = weaken, who: str = WITNESSES[0]) -> Remote:
        return Remote(who, true, d / f"attack-{next(count)}.json", weak)

    def said(w: Remote, *steps: Callable[[Remote], dict[str, Any]]) -> list[str]:
        """Run the steps; the last reply is the verdict."""
        try:
            for s in steps:
                r = s(w)
            return [] if r["ok"] else [r["reason"]]
        except Refused as e:
            return [str(e)]
        finally:
            w.close()

    def at30(w: Remote) -> dict[str, Any]:
        return w.cosign(prefix(true, 30))

    def show_fork(w: Remote) -> dict[str, Any]:
        return w.cosign(fork)

    def restart_then_fork(w: Remote) -> dict[str, Any]:
        w.kill()
        w.start()
        return w.cosign(fork)

    def damage(how: str) -> Callable[[Remote], dict[str, Any]]:
        def go(w: Remote) -> dict[str, Any]:
            w.kill()
            if not w.state.exists():
                pass  # a weakened witness that never wrote any: it must still be caught below
            elif how == "missing":
                w.state.rename(w.state.with_suffix(".moved"))
            else:
                raw = bytearray(w.state.read_bytes())
                raw[len(raw) // 2] ^= 1
                w.state.write_bytes(raw)
            w.start()
            return w.cosign(true)
        return go

    forged = true.checkpoint()
    forged["signature"] = harness_private_key("agent:not-the-operator").sign(b"anumati.checkpoint/0\x00" + V.canonical(forged["checkpoint"])).hex()
    other = make_log("anumati-harness/other", stm, start, 60).checkpoint()

    out = {
        "history_rewritten_to_its_end_and_resigned": said(fresh(), at30, show_fork),
        "same_size_different_root": said(fresh(), lambda w: w.cosign(true), show_fork),
        "log_rolled_back": said(fresh(), at30, lambda w: w.cosign(prefix(true, 20))),
        "checkpoint_not_signed_by_the_operator": said(fresh(), lambda w: w.cosign(true, forged)),
        "checkpoint_of_another_log": said(fresh(), lambda w: w.cosign(true, other)),
        "fork_after_the_witness_is_killed_and_restarted": said(fresh(), at30, restart_then_fork),
        "witness_state_missing": said(fresh(), at30, damage("missing")),
        "witness_state_damaged": said(fresh(), at30, damage("damaged")),
    }

    # What the verifier sees. Honest witnesses w1 to w3 co-sign the true log at two sizes.
    def cosigned(log: StatementLog, size: int, weak: str | None = None, who: tuple[str, ...] = WITNESSES) -> list[dict[str, Any]]:
        got = []
        for w in who:
            r = fresh(weak, w)
            got.append(r.cosign(log, log.checkpoint(size))["cosignature"])
            r.close()
        return got

    c60, c30 = cosigned(true, 60), cosigned(true, 30)
    cp60, cp30 = true.checkpoint(60), true.checkpoint(30)

    def check(cos: list[dict[str, Any]], statement: dict[str, Any] = stm[7], log: StatementLog = true, signed: dict[str, Any] = cp60, index: int = 7) -> list[str]:
        return V.verify_witnessed(log.witnessed(index, signed, cos), statement, pins, log.identity)

    stranger_key = harness_private_key("witness:stranger")
    stranger = {"witness": E.key_id(E.public_key_hex(stranger_key)), "signature": stranger_key.sign(COSIGNATURE_CONTEXT + V.canonical(cp60["checkpoint"])).hex()}
    assert not check(c60)
    old = true.witnessed(7, cp60, c60)
    gap = make_log("anumati-harness/attack-3600", [h["statement"] for i, h in enumerate(hours) if i != 3], first_hour, 3600, check_place=False)
    gap_signed, gap_cos = gap.checkpoint(), []
    for who in WITNESSES[:2]:
        r = Remote(who, gap, d / f"gap-{who[-2:]}.json")
        gap_cos.append(r.cosign(gap)["cosignature"])
        r.close()
    out |= {
        "one_cosignature_only": check(c60[:1]),
        "one_witness_counted_twice": check([c60[0], c60[0]]),
        "cosignature_from_an_unknown_witness": check([c60[0], stranger]),
        "cosignature_moved_from_another_checkpoint": check(c30),
        "rewritten_statement_with_the_old_log_proof": V.verify_witnessed({**old, "statement_hash": V.leaf(forked[7]).hex()}, forked[7], pins, true.identity),
        "one_hour_missing_from_the_log": V.verify_witnessed(gap.witnessed(10, gap_signed, gap_cos), hours[11]["statement"], pins, gap.identity),
    }

    # What comparing shows. The operator proves whatever it can from the log it shows.
    ids = {E.key_id(E.public_key_hex(harness_private_key(w))): w for w in WITNESSES}

    def view(holder: str, signed: dict[str, Any], cos: list[dict[str, Any]]) -> dict[str, Any]:
        return {"holder": holder, **signed, "cosignatures": cos}

    f60, careless = fork.checkpoint(60), cosigned(fork, 60)  # fresh witnesses: what careless ones would also have signed
    true_view = view("holder A", cp60, c60[:2])
    out |= {
        "split_view_same_size": compare([true_view, view("holder B", f60, careless[2:])], fork.consistency, pins, true.identity, ids),
        "split_view_different_sizes": compare([view("holder A", cp30, c30[:2]), view("holder B", f60, careless[2:])], fork.consistency, pins, true.identity, ids),
        "operator_offers_no_consistency_proof": compare([view("holder A", cp30, c30[:2]), view("holder B", f60, careless[2:])], lambda m, n: None, pins, true.identity, ids),
        "enough_careless_witnesses_and_nobody_compares": V.verify_witnessed(fork.witnessed(7, f60, careless[:2]), forked[7], pins, fork.identity),
    }
    # One careless witness really shown both histories, in one process.
    w = fresh("no-check", WITNESSES[1])
    a, b = w.cosign(true), w.cosign(fork)
    w.close()
    out["careless_witness_signed_both_histories"] = compare(
        [view("holder A", cp60, [a["cosignature"]]), view("holder B", f60, [b["cosignature"]])], fork.consistency, pins, true.identity, ids)
    return out


def consistency_pairs(top: int) -> tuple[int, int]:
    """Every pair of sizes up to ``top``: the right proof must pass and four wrong claims must fail."""
    leaves = [hashlib.sha256(b"\x00leaf" + bytes([i])).digest() for i in range(top)]
    trees = [Tree(leaves[:n]) for n in range(1, top + 1)]
    pairs = wrong = 0
    bad = b"\x01" * 32
    for n, new in enumerate(trees, 1):
        for m, old in enumerate(trees[:n], 1):
            p = [h.hex() for h in new.consistency(m)]
            pairs += 1
            wrong += not V.extends(m, old.root, n, new.root, p)
            wrong += V.extends(m, bad, n, new.root, p) + V.extends(m, old.root, n, new.root, [*p, bad.hex()])
            if m < n:
                wrong += V.extends(m, old.root, n, bad, p) + V.extends(m, old.root, n, new.root, p[:-1])
    return pairs, wrong


def sweep(cases: list[tuple[dict[str, Any], dict[str, Any]]], pins: V.Pins, identities: list[dict[str, Any]]) -> dict[str, int]:
    """Flip every bit of each witnessed statement, one at a time."""
    out = {"mutations": 0, "survived": 0}
    for (bundle, st), log in zip(cases, identities, strict=True):
        buf = bytearray(dumps(bundle).encode())
        for i in range(len(buf)):
            for bit in range(8):
                buf[i] ^= 1 << bit
                out["mutations"] += 1
                try:
                    obj = json.loads(bytes(buf))
                except (ValueError, UnicodeDecodeError):
                    obj = None
                if obj is not None and not V.verify_witnessed(obj, st, pins, log):
                    out["survived"] += 1
                buf[i] ^= 1 << bit
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--weaken", choices=WEAKEN)
    ap.add_argument("--report", type=Path, default=OUT / "report.json")
    args = ap.parse_args(argv)
    weak = args.weaken.removeprefix("witness-") if args.weaken else None
    exp = json.loads((ROOT / "expectations" / "witness.json").read_text())
    pins = V.Pins(json.loads(PINS_PATH.read_text()))
    receipts = [json.loads(x)["receipt"] for x in (ROOT / "build" / "evidence" / "proofs.jsonl").read_text().splitlines()]
    start = E.receipt_second(receipts[0]) // 3600 * 3600
    first_hour = start - 12 * 3600
    minutes = E.close_periods(receipts, start, 3600, 60).signed
    closed = [E.close_hour(receipts if h == start else [], h) for h in range(first_hour, first_hour + 24 * 3600, 3600)]
    hours: list[dict[str, Any]] = [{"statement": h.statement, "signature": h.signature} for h in closed]
    OUT.mkdir(parents=True, exist_ok=True)

    problems: list[str] = []
    logs: dict[str, dict[str, Any]] = {}
    cost: dict[str, Any] = {}
    cases: list[tuple[dict[str, Any], dict[str, Any]]] = []
    identities: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        d = Path(tmp)
        for period, first, signed in ((3600, first_hour, hours), (60, start, minutes)):
            name = f"anumati-harness/{period}"
            statements = [x["statement"] for x in signed]
            row, bad, bundles = honest(name, statements, first, period, d, weak, pins)
            times = sorted(row.pop("cosign_s"))
            cost[str(period)] = {"cosign_ms_p50": round(statistics.median(times) * 1e3, 2), "cosign_ms_max": round(times[-1] * 1e3, 2), "samples": len(times)}
            problems += bad[:5]
            want = exp["logs"][str(period)] | exp["honest"]
            problems += [f"{name} {k}: expected {v}, got {row[k]}" for k, v in want.items() if row[k] != v]
            logs[str(period)] = row
            (OUT / f"witnessed-{period}.jsonl").write_text("".join(dumps(b) + "\n" for b in bundles))
            for n in (0, len(bundles) - 1):
                cases.append((bundles[n], statements[n]))
                identities.append({"log": name, "first_s": first, "period": period})
        got = attacks(copy.deepcopy(minutes), hours, start, first_hour, d, weak, pins)

    allowed = exp["must_not_be_caught_by_the_verifier_alone"]
    if set(got) != set(exp["planted"]) | set(allowed):
        problems.append("planted cases differ from the frozen list")
    plants: dict[str, Any] = {}
    for case, said in got.items():
        spec = exp["planted"].get(case)
        ok = any(spec["reason"] in s for s in said) if spec else not said
        plants[case] = {"by": spec["by"] if spec else "nobody, by design", "as_expected": ok, "said": [s.removeprefix("REFUSED ") for s in said[:3]]}
        if not ok:
            problems.append(f"planted {case}: expected {spec['reason'] if spec else 'no finding'}, got {said[:3]}")

    pairs, wrong = consistency_pairs(exp["consistency_proofs"]["every_pair_up_to_size"])
    if wrong != exp["consistency_proofs"]["wrong_verdicts"]:
        problems.append(f"consistency proofs: {wrong} wrong verdicts")
    swept = sweep(cases, pins, identities)
    if swept["survived"] != exp["tamper"]["survived"] or swept["mutations"] < exp["tamper"]["min_mutations"]:
        problems.append(f"tamper sweep: {swept}")

    report = {"schema": "anumati.witness-report/0", "weaken": args.weaken, "witnesses": len(WITNESSES), "needed": NEEDED, "logs": logs, "planted": plants,
              "consistency": {"pairs": pairs, "wrong_verdicts": wrong}, "tamper": swept, "cost": cost, "pass": not problems, "problems": problems,
              "note": "Three witness processes on one machine with harness keys: the protocol, not independence. Co-sign time includes the pipe and a full flush of the witness's state."}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for p, row in logs.items():
        print(f"log signed every {p} s: {row['statements']} statements, {row['cosignatures']} co-signatures, {row['refusals']} refusals, {row['detector_findings']} detector findings; "
              f"witnessed statement {row['witnessed_bytes_mean']} B; co-sign median {cost[p]['cosign_ms_p50']} ms, max {cost[p]['cosign_ms_max']} ms")
    print(f"planted cases as expected: {sum(x['as_expected'] for x in plants.values())}/{len(plants)}")
    print(f"consistency proofs: {pairs:,} size pairs, {wrong} wrong verdicts; tamper: {swept['mutations']:,} mutations, {swept['survived']} survived")
    for x in problems:
        print(f"FAIL {x}")
    print("PASS" if not problems else "FAIL")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
