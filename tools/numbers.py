"""The number gate (SPEC G6, G13; addendum "Reperformance").

Run: PYTHONPATH=src python3 tools/numbers.py [--fresh] [--refresh]

Default (``make numbers``), after ``make evidence``:

1. **Unit economics.** Every row of SPEC's unit-economics table is recomputed two
   ways: from the table's own working (catches a hand-typed result), and from the
   system as built (real Merkle trees of 50,000, 12 and 3,600 leaves, the signed
   hour statements in build/evidence). A row where the build differs from the table
   fails unless it is listed in ``AMENDED`` with the decision that changed it, and
   the amended value must then equal what the build computes.
2. **Proof size.** Every proof in build/evidence/proofs.jsonl carries at most
   ceil(log2 n) hashes per tree layer (addendum: 32 x ceil(log2 n) bytes plus
   fixed overhead).
3. **README.** The results block in README.md must equal the block this script
   renders from the committed reference outputs in results/. The test count in
   the README must equal the live ``pytest --collect-only`` count. Every README
   line that quotes a rate must say it is synthetic or name its seed (G13).

``--fresh`` (CI, after ``make verify``) also compares each fresh build report
with its committed reference: fields that are deterministic must be identical
(a drift means the README is now wrong), measured fields must meet their targets.

``--refresh`` copies the current build reports into results/ (absolute paths
removed), records date, commit, hardware and command in results/manifest.json,
and rewrites the README block. Run it only after a full ``make verify``.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from anumati.merkle import Tree  # noqa: E402

BEGIN, END = "<!-- results:begin (tools/numbers.py --refresh writes this block) -->", "<!-- results:end -->"
DAY_S, HOUR_S, HASH_B = 86_400, 3_600, 32

# Rows of the sealed SPEC table that the build changed on purpose, with the decision.
AMENDED: dict[str, tuple[int, str]] = {
    "Signatures per day": (24, "decision 0001 C6: one signed hour statement covers all twelve regions, so 24 a day, not 12 x 24"),
    "Full proof, excluding the record and signature": (
        1024, "decision 0001 C6: the cross-region layer adds ceil(log2 12) = 4 hashes, so 16 + 4 + 12 = 32 hashes"),
}

# Where each reference output comes from. name -> (build report, command, what it is)
SOURCES: dict[str, tuple[str, str]] = {
    "scenarios": ("build/scenarios/report.json", "make scenarios"),
    "legit": ("build/legit/report.json", "make legit"),
    "canary": ("build/canary/report.json", "make canaries"),
    "attenuation": ("build/attenuation/report.json", "make attenuation"),
    "region-limits": ("build/region-limits/report.json", "make region-limits"),
    "silent-limits": ("build/silent-limits/report.json", "make silent-limits"),
    "tamper": ("build/tamper/report.json", "make tamper"),
    "periods": ("build/periods/report.json", "make periods"),
    "witness": ("build/witness/report.json", "make witness"),
    "watch": ("build/watch/report.json", "make watch"),
    "revocation": ("build/revocation/report.json", "make revocation"),
    "crash": ("build/crash/report.json", "make crash"),
    "kalshi": ("build/kalshi/report.json", "make kalshi"),
    "alpaca": ("build/alpaca/report.json", "make alpaca"),
    "options": ("build/options/report.json", "make options"),
    "withdraw": ("build/withdraw/report.json", "make withdraw"),
    "crypto": ("build/crypto/report.json", "make crypto"),
    "cards": ("build/cards/report.json", "make cards"),
    "custody": ("build/custody/report.json", "make custody"),
    "review": ("build/review/report.json", "make review"),
    "x402": ("build/x402/report.json", "make x402"),
    "increase": ("build/increase/report.json", "make increase"),
    "economics": ("build/numbers/report.json", "make numbers"),
    "bench": ("build/bench/report.json", "make bench"),
    "bench-decision": ("build/bench/report-decision.json", "make bench BENCH_ARGS=\"--only latency\""),
    "bench-latency-runs": ("build/bench/latency-runs.json", "bash run.sh, docs/cloud-benchmark.md"),
    "bench-commit": ("build/bench/report-commit.json", "make bench BENCH_ARGS=\"--only commit\""),
}
IN_VERIFY = ("scenarios", "legit", "canary", "attenuation", "region-limits", "silent-limits", "tamper", "periods", "witness", "watch", "revocation", "crash", "kalshi", "alpaca", "x402", "increase", "options", "withdraw", "crypto", "cards", "review")

# Deterministic fields: a fresh run must reproduce them exactly.
EXACT: dict[str, tuple[str, ...]] = {
    "scenarios": ("steps", "matches", "scenarios"),
    "legit": ("corpus_sha256", "receipts_digest", "actions", "grants", "revocations", "allows", "false_denies",
              "edge_tags", "proofs_verified", "executed_without_proven_allow"),
    "canary": ("attempts_per_class", "healthy", "hour_statement"),
    "attenuation": ("chains", "violations", "stats"),
    "region-limits": ("families", "measures", "stats", "cards", "broken", "pass"),
    "silent-limits": ("grants_generated", "measures", "stats", "cases", "broken", "pass"),
    "tamper": ("mutations", "survived", "proofs", "bytes"),
    "periods": ("receipts", "periods", "planted", "tamper", "pass"),
    "witness": ("witnesses", "needed", "logs", "planted", "consistency", "tamper", "pass"),
    "watch": ("planted", "refusals", "schedules", "weakened", "pass"),
    "kalshi": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
    "alpaca": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
    "options": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
    "withdraw": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
    "crypto": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
    "cards": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
    "review": ("expectations", "cases", "broken", "pass"),
    "x402": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
    "increase": ("sim", "sim_replay_pass", "weakened", "live_recordings"),
}


def load(path: Path) -> Any:
    return json.loads(path.read_text())


# ---------------------------------------------------------------- 1. unit economics

def spec_table() -> dict[str, tuple[str, str]]:
    text = (ROOT / "SPEC.md").read_text()
    block = text.split("### Unit economics", 1)[1].split("\n\n", 2)[1]
    rows: dict[str, tuple[str, str]] = {}
    for line in block.splitlines()[2:]:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 3:
            rows[cells[0]] = (cells[1], cells[2])
    return rows


def first_int(s: str) -> int:
    m = re.search(r"\d[\d,]*", s)
    if not m:
        raise ValueError(f"no number in {s!r}")
    return int(m.group().replace(",", ""))


def path_hashes(n: int) -> int:
    t = Tree([n.to_bytes(4, "big") + bytes(28) for n in range(n)])
    return max(len(t.path(i)) for i in (0, n // 2, n - 1))


def economics() -> dict[str, Any]:
    policy = load(ROOT / "frozen" / "policy.json")
    regions = len(policy["regions"])
    hours = [json.loads(x) for x in (ROOT / "build" / "evidence" / "hours.jsonl").read_text().splitlines() if x.strip()]
    statements_per_hour = len(hours) / len({h["statement"]["hour_start_s"] for h in hours})
    region_path, cross_path, hour_path = path_hashes(50_000), path_hashes(regions), path_hashes(HOUR_S)

    # (table working recomputed, as built)
    computed: dict[str, tuple[int, int]] = {
        "Second roots per day": (12 * DAY_S, regions * DAY_S),
        "Storage for second roots": (round(12 * DAY_S * HASH_B / 1e6), round(regions * DAY_S * HASH_B / 1e6)),
        "Signatures per day": (12 * 24, int(24 * statements_per_hour)),
        "Second-tree path at 50,000 leaves": (math.ceil(math.log2(50_000)) * HASH_B, region_path * HASH_B),
        "Hour-tree path": (math.ceil(math.log2(HOUR_S)) * HASH_B, hour_path * HASH_B),
        "Full proof, excluding the record and signature": (
            (math.ceil(math.log2(50_000)) + math.ceil(math.log2(HOUR_S))) * HASH_B,
            (region_path + cross_path + hour_path) * HASH_B),
    }
    table = spec_table()
    rows, problems = [], []
    for name, (from_working, built) in computed.items():
        if name not in table:
            problems.append(f"row missing from SPEC table: {name}")
            continue
        stated = first_int(table[name][1])
        row = {"row": name, "table": stated, "table_working": from_working, "built": built}
        if from_working != stated:
            problems.append(f"{name}: the table's own working gives {from_working}, the table says {stated}")
        if built != stated:
            amended = AMENDED.get(name)
            if amended is None:
                problems.append(f"{name}: the build gives {built}, the table says {stated}, and no decision amends it")
            elif amended[0] != built:
                problems.append(f"{name}: amended to {amended[0]} but the build gives {built}")
            else:
                row["amended_by"] = amended[1]
        rows.append(row)
    for name in table:
        if name not in computed and "measured" not in table[name][1]:
            problems.append(f"SPEC row not checked by this gate: {name}")
    return {"rows": rows, "regions": regions, "path_hashes": {"region_50000": region_path, "cross_12": cross_path, "hour_3600": hour_path},
            "problems": problems}


# ---------------------------------------------------------------- 2. proof size

def proof_sizes() -> dict[str, Any]:
    worst, n, problems = 0, 0, []
    for line in (ROOT / "build" / "evidence" / "proofs.jsonl").read_text().splitlines():
        if not line.strip():
            continue
        p = json.loads(line)
        n += 1
        layers = [(p["receipt"]["root_ref"]["size"], len(p["receipt"]["root_ref"]["path"])),
                  (p["cross"]["size"], len(p["cross"]["path"])), (p["hour"]["size"], len(p["hour"]["path"]))]
        hashes = 0
        for size, got in layers:
            bound = math.ceil(math.log2(size)) if size > 1 else 0
            if got > bound:
                problems.append(f"proof {n}: {got} hashes in a layer of {size} leaves, bound {bound}")
            hashes += got
        worst = max(worst, hashes)
    return {"proofs": n, "max_path_hashes": worst, "max_path_bytes": worst * HASH_B, "problems": problems}


# ---------------------------------------------------------------- 3. README

def pytest_count() -> int:
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"], cwd=ROOT, capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": str(ROOT / "src")}).stdout
    m = re.search(r"(\d+) tests? collected", out)
    if not m:
        raise SystemExit(f"could not read the pytest count:\n{out[-500:]}")
    return int(m.group(1))


def fmt(n: float) -> str:
    return f"{n:,.0f}" if float(n).is_integer() else f"{n:,}"


def adapter_rows(r: dict[str, Any], link: dict[str, str], name: str, venue: str, kind: str, live_env: str,
                 simulated: str | None = None, needs: str = "the owner's account and approval",
                 live_kind: str = "sandbox") -> list[tuple[str, ...]]:
    """Two rows per adapter: the offline run against the simulated venue, and live recordings (or their absence)."""
    rep = r[name]
    ks = rep["sim"]
    lives = rep["live_recordings"]
    offline = (f"{venue} adapter, offline ({simulated or f'SIMULATED {kind}, not {venue}'})", "0 denies forwarded, 0 executed without a proven allow, broken setups caught",
               f"{sum(c['forwarded'] for c in ks['canaries'].values())} of {fmt(sum(c['attempts'] for c in ks['canaries'].values()))} canary denies forwarded, "
               f"{ks['reconciliation']['executed_without_proven_allow']} executed without a proven allow; "
               f"{sum(w['caught'] for w in rep['weakened'].values())}/{len(rep['weakened'])} broken setups caught", "any", f"`make {name}`", link[name])
    live = (f"{len(lives)} recorded run(s), {sum(v['canary_denied_as_expected'] for v in lives.values())}/"
            f"{sum(v['canary_attempts'] for v in lives.values())} canary attempts denied with the expected reason, "
            f"at least {min(v['fewest_attempts_in_a_class'] for v in lives.values())} a class; "
            f"{sum(v['executed_without_proven_allow'] for v in lives.values())} executed without a proven allow on the {kind}'s records; "
            f"replay {'passes' if all(v['pass'] for v in lives.values()) else 'FAILS'}") if lives \
        else f"no live run yet (needs {needs})"
    return [offline, (f"Canary detection in a live {live_kind} ({live_env})", "100%, at least 100 a class", live, "",
                      f"`make {name}` (replay)", link[name] if lives else "")]


def render(results: Path) -> str:
    m = load(results / "manifest.json")
    r = {name: load(results / f"{name}.json") for name in SOURCES if (results / f"{name}.json").exists()}
    link = {name: f"[{name}.json](results/{name}.json)" for name in r}
    leg, can, att, tam, rev, cr, eco = (r["legit"], r["canary"], r["attenuation"], r["tamper"], r["revocation"], r["crash"], r["economics"])
    base = next(s for s in rev["scenarios"] if s["scenario"] == "baseline")
    viol = sum(s["violations"] for s in rev["scenarios"])
    bd, bc, bf = r["bench-decision"]["latency"], r["bench-commit"]["commit"]["curve"], r["bench"]
    hw_b = bf["hardware"]
    hw = f"{hw_b['cpu']}, {hw_b['cores']} cores"
    seed = leg["seed"]
    lab = f"synthetic, generator seed {seed}"
    bseed = re.search(r"seed (\d+)", bf["label"])
    blab = f"synthetic, bench seed {bseed.group(1) if bseed else '?'}"
    classes = len(can["classes"])
    verdicts = sum(c["decisions"] for c in can["classes"].values())
    confirmed = sum(c["confirmed"] for c in can["classes"].values())
    lr = r["bench-latency-runs"]
    old = f"; timed on version `{lr['package_commit']}`"  # the checker has changed since, see docs/benchmarks.md
    lat_ok = lr["runs_meeting_both"] == len(lr["runs"])
    pv = bf["proof_verify"]
    th = bf["throughput"]
    worst_commit = max(bc, key=lambda x: x["offered_per_s"])
    amended = [row["row"] for row in eco["rows"] if "amended_by" in row]
    per = r["periods"]
    pers, pcost = per["periods"], per["cost"]
    ptam = per["tamper"].values()
    pmut = sum(t["mutations"] + t["chain_mutations"] for t in ptam)
    psurv = sum(t["survived"] + t["chain_survived"] for t in ptam)
    pcases = [p for p in per["planted"].values() if not p["expected"].startswith("not caught")]
    wit = r["witness"]
    wcases = [p for p in wit["planted"].values() if not p["by"].startswith("nobody")]
    wat, cus, rlm = r["watch"], r["custody"], r["region-limits"]
    slm = r["silent-limits"]
    spd = cus["speed"]
    rvw = r["review"]
    rtm = rvw["timing"]
    wats = [c for c in wat["planted"].values() if not c.get("known_limit")]
    sch = wat["schedules"]
    rows = [
        ("Frozen scenarios (SPEC Part F)", "all match", f"{r['scenarios']['matches']}/{r['scenarios']['steps']} steps", "any", "`make scenarios`", link["scenarios"]),
        ("False denies on the legitimate corpus", "0", f"{leg['false_denies']} of {fmt(leg['actions'])} actions ({lab}; {fmt(leg['edge_actions'])} on an exact limit)",
         "any", "`make legit`", link["legit"]),
        ("Executed without a valid allow receipt", "0", f"{leg['executed_without_proven_allow']} of {fmt(leg['rail_executed'])} (local simulated rail, {lab})", "any", "`make legit`", link["legit"]),
        ("Canary detection, every class", "100%, at least 10,000 a class", f"{classes} classes, {fmt(confirmed)}/{fmt(verdicts)} verdicts confirmed by proof (some classes take several decisions)", "any", "`make canaries`", link["canary"]),
        ("Attenuation: no grant chain wider than its parent", "0 violations in at least 100,000 chains", f"{len(att['violations'])} in {fmt(att['chains'])}", "any", "`make attenuation`", link["attenuation"]),
        ("Limits hold across 12 regions that never talk to each other (SIMULATED regions)", "0 over a limit in at least 20,000 grant chains, broken checkers caught",
         f"{sum(v for k, v in rlm['measures'].items() if k.startswith(('over_', 'allowed_')))} over a limit and {rlm['measures']['denied_though_every_part_had_room']} denied with room left in {fmt(rlm['families'])}; "
         f"{sum(b['caught'] for b in rlm['broken'])}/{len(rlm['broken'])} broken checkers caught", "any", "`make region-limits`", link["region-limits"]),
        ("No signed limit is ignored: a limit nobody enforces is refused and named (synthetic grants)", "0 accepted, 0 good grants refused, 0 other payments stopped, in at least 20,000 grant chains; broken checkers caught",
         f"{slm['measures']['accepted_at_signing_with_an_invented_limit']} accepted, {slm['measures']['good_grants_refused_at_signing']} good grants refused and "
         f"{slm['measures']['denied_past_signing_for_a_kind_it_is_not_about']} other payments stopped in {fmt(slm['grants_generated'])}; {sum(b['caught'] for b in slm['broken'])}/{len(slm['broken'])} broken checkers caught",
         "any", "`make silent-limits`", link["silent-limits"]),
        ("Tamper: every one-bit change to a receipt, root or proof detected", "100% of at least 1,000,000", f"{fmt(tam['mutations'] - tam['survived'])}/{fmt(tam['mutations'])}", "any", "`make tamper`", link["tamper"]),
        ("Signing every minute and every second: one-bit changes detected", "100% of at least 1,000,000 per period", f"{fmt(pmut - psurv)}/{fmt(pmut)}, proofs and statement chains together", "any", "`make periods`", link["periods"]),
        ("Signing every minute and every second: planted failures caught", "every one", f"{sum(p['as_expected'] for p in pcases)}/{len(pcases)}; a full rewrite by the key holder is a known limit", "any", "`make periods`", link["periods"]),
        ("Cost of signing every hour / minute / second", "published, no target",
         " / ".join(fmt(pers[p]["signatures_per_day"]) for p in ("3600", "60", "1")) + " signatures a day; "
         + " / ".join(f"{pers[p]['statement_bytes_per_day'] / 1e6:.2f}" for p in ("3600", "60", "1")) + " MB of statements a day; "
         + f"{pcost['1']['chain_verify_s_per_day']:.1f} s to check a day of one-second statements (one measured synthetic hour x 24)", hw, "`make periods`", link["periods"]),
        ("Settlement watcher: planted thefts, reorganizations and endpoint faults (SIMULATED chain, not Base Sepolia)", "every planted case",
         f"{sum(c['pass'] for c in wats)}/{len(wats)} as expected, plus one known limit not caught", "any", "`make watch`", link["watch"]),
        ("Settlement watcher against random schedules (SIMULATED chain)", "0 missed, 0 false alerts",
         f"{sch['missed']} missed and {sch['false_alerts']} false alerts in {sch['count']} schedules with {sch['thefts']} unauthorized actions and {sch['reorgs']} reorganizations", "any", "`make watch`", link["watch"]),
        ("Witnessed log: forks, rollbacks and split views caught", "every planted case", f"{sum(p['as_expected'] for p in wcases)}/{len(wcases)}, plus one known limit not caught, with {wit['witnesses']} witness processes on one machine (the protocol, not independence)", "any", "`make witness`", link["witness"]),
        ("Witnessed log: one-bit changes detected", "100%", f"{fmt(wit['tamper']['mutations'] - wit['tamper']['survived'])}/{fmt(wit['tamper']['mutations'])}", "any", "`make witness`", link["witness"]),
        ("Cost of one witness co-signature", "published, no target", f"median {wit['cost']['3600']['cosign_ms_p50']} ms, including a full flush of the witness's state", hw, "`make witness`", link["witness"]),
        ("Key custody: signing through a token held by a separate process (SoftHSM: software, not hardware)", "every frozen case, broken setups caught",
         f"{sum(c['as_expected'] for c in cus['cases'])}/{len(cus['cases'])} as expected; {sum(c['caught'] for c in cus['broken'])}/{len(cus['broken'])} broken setups caught", hw, "`make custody`", link["custody"]),
        ("Cost of one signature through the signer", "published, no target",
         f"median {spd['through_the_signer']['ms_p50']} ms; {spd['through_the_signer_with_journal_flush']['ms_p50']} ms with a full journal flush; {spd['harness_key_in_process']['ms_p50']} ms for a harness key in process (one caller, synthetic)",
         hw, "`make custody`", link["custody"]),
        ("Review page: reading, approving and revoking (SIMULATED regions, throwaway keys)", "every frozen case, broken setups caught",
         f"{sum(c['as_expected'] for c in rvw['cases'])}/{len(rvw['cases'])} as expected; {sum(c['caught'] for c in rvw['broken'])}/{len(rvw['broken'])} broken setups caught", "any", "`make review`", link["review"]),
        ("Revocations from the page, in all 12 regions (simulated delays)", "every one within 2 s, 0 allowed afterwards",
         f"{rtm['revocations']} revocations, slowest {fmt(rtm['to_all_regions_ms']['max'])} ms; {rtm['allowed_after_effective']} of {fmt(rtm['tried_after_effective'])} later actions allowed", hw, "`make review`", link["review"]),
        ("Proof size", "at most 32 x ceil(log2 n) B a layer", f"{eco['proof_size']['max_path_bytes']} B worst case in the frozen run", "any", "`make numbers`", link["economics"]),
        ("Unit economics match the SPEC table", "every row", f"{len(eco['rows'])} rows, {len(amended)} amended by decision 0001", "any", "`make numbers`", link["economics"]),
        ("Revocation visible in all 12 regions", "p99 at most 2 s", f"p99 {fmt(base['visibility_ms']['p99'])} ms (baseline, simulated delays)", hw, "`make revocation`", link["revocation"]),
        ("Allows after a revocation's effective time", "0", f"{viol} across baseline, partition and forged records", "any", "`make revocation`", link["revocation"]),
        ("Crash: lost, doubled or over-limit decisions", "0", f"{cr['lost_answers']} lost, {cr['allowed_twice']} doubled, {len(cr['limits_exceeded'])} over a limit in {cr['lives']} kill -9 lives (200, and one to finish the work)", hw, "`make crash`", link["crash"]),
        ("Single proof verification", "p99 at most 1 ms", f"p99 {pv['p99_ms']} ms{'' if pv['p99_ms'] <= 1 else ' (not met on this run)'}", hw, "`make bench`", link["bench"]),
        ("Decision latency, sustained load, one node", "p99 at most 5 ms, p99.9 at most 20 ms",
         f"p99 {bd['p99_ms']} ms, p99.9 {bd['p999_ms']} ms at {fmt(bd['offered_per_s'])}/s offered, {blab}: the worst of {len(lr['runs'])} runs, {lr['runs_meeting_both']} of which met both targets{'' if lat_ok else ' (counted as not met, see docs/benchmarks.md)'}{old}",
         hw, "`make bench BENCH_ARGS=\"--only latency\"`", link["bench-latency-runs"]),
        ("Durable commit (decision plus full flush)", "published, no target (decision 0006)",
         f"p99 {worst_commit['p99_ms']} ms at {fmt(worst_commit['offered_per_s'])}/s offered, {blab}{old}", hw, "`make bench BENCH_ARGS=\"--only commit\"`", link["bench-commit"]),
        ("Durable decisions per node", "measured and published", f"{fmt(th['node_per_s'])}/s ({blab}); the 50,000/s design assumption would need {th['nodes_for_50000_per_s']} such nodes (arithmetic, not measured){old}",
         hw, "`make bench`", link["bench"]),
        *adapter_rows(r, link, "kalshi", "Kalshi", "exchange", "Kalshi demo"),
        *adapter_rows(r, link, "alpaca", "Alpaca", "broker", "Alpaca paper"),
        *adapter_rows(r, link, "options", "Alpaca options", "broker", "Alpaca paper, options", simulated="SIMULATED broker and contracts, not Alpaca"),
        *adapter_rows(r, link, "withdraw", "On-chain withdrawal", "chain", "Base Sepolia withdrawals", simulated="SIMULATED chain, not Base Sepolia",
                      needs="the owner's testnet wallets and approval", live_kind="testnet"),
        *adapter_rows(r, link, "crypto", "Crypto spot", "exchange", "Gemini sandbox", simulated="SIMULATED exchange, not Gemini",
                      needs="the owner's sandbox account and approval"),
        *adapter_rows(r, link, "cards", "Card authorization", "issuer", "Increase sandbox cards", simulated="SIMULATED issuer, not Increase",
                      needs="the owner's sandbox card and approval"),
        *adapter_rows(r, link, "x402", "x402", "chain", "Base Sepolia through the public x402 facilitator",
                      simulated="SIMULATED facilitator and chain, not x402.org or Base Sepolia",
                      needs="the owner's testnet wallet and approval", live_kind="testnet"),
        *adapter_rows(r, link, "increase", "Increase ACH", "bank", "Increase sandbox",
                      simulated="SIMULATED bank, not Increase"),
        ("`make verify` on a clean clone", "at most 10 minutes on a GitHub standard runner", "not met: 58 min 24 s, one step after another at full size (2026-12-26, commit `850626b`)", "GitHub runner, 2 cores", "`make verify`", ""),
    ]
    out = [BEGIN, "",
           f"Reference run: commit `{m['commit']}`, {m['date']}. Every number below is from a local harness on synthetic load, not production; "
           f"the raw output for each row is committed under `results/`. Tests: **{m['tests']} tests**.", "",
           "| Measure | Target | Measured | Hardware | Command | Raw output |", "|---|---|---|---|---|---|"]
    for row in rows:
        out.append("| " + " | ".join(row) + " |")
    out += ["", END]
    return "\n".join(out)


def readme_checks(results: Path) -> list[str]:
    problems = []
    readme = (ROOT / "README.md").read_text() if (ROOT / "README.md").exists() else ""
    if BEGIN not in readme or END not in readme:
        return ["README.md has no results block"]
    block = BEGIN + readme.split(BEGIN, 1)[1].split(END, 1)[0] + END
    if block != render(results):
        problems.append("README results block differs from what results/ renders (run tools/numbers.py --refresh after make verify)")
    claimed = [int(x.replace(",", "")) for x in re.findall(r"\*\*([\d,]+) tests\*\*", readme)]
    live = pytest_count()
    if not claimed:
        problems.append("README states no test count")
    for c in claimed:
        if c != live:
            problems.append(f"README says {c} tests, pytest collects {live}")
    for i, line in enumerate(readme.splitlines(), 1):
        if re.search(r"\d[\d,]*\s*/s\b", line) and not re.search(r"synthetic|seed", line):
            problems.append(f"README line {i} quotes a rate without saying it is synthetic (G13)")
    return problems


# ---------------------------------------------------------------- fresh-run drift

def fresh_checks(results: Path) -> list[str]:
    problems = []
    for name, fields in EXACT.items():
        ref, cur = load(results / f"{name}.json"), load(ROOT / SOURCES[name][0])
        for f in fields:
            if ref.get(f) != cur.get(f):
                problems.append(f"{name}.{f}: reference {json.dumps(ref.get(f))[:80]}, fresh run {json.dumps(cur.get(f))[:80]}")
    rev = load(ROOT / SOURCES["revocation"][0])
    for s in rev["scenarios"]:
        if s["violations"]:
            problems.append(f"revocation {s['scenario']}: {s['violations']} allows after the effective time")
    base = next(s for s in rev["scenarios"] if s["scenario"] == "baseline")
    if base["visibility_ms"]["p99"] > load(ROOT / "frozen" / "policy.json")["targets"]["revocation_visible_p99_ms"]:
        problems.append("revocation baseline p99 over target")
    cr = load(ROOT / SOURCES["crash"][0])
    for f in ("lost_answers", "allowed_twice", "nonces_reused", "replay_divergence"):
        if cr[f]:
            problems.append(f"crash {f} = {cr[f]}")
    if cr["limits_exceeded"] or cr["problems"]:
        problems.append("crash limits exceeded or problems reported")
    return problems


# ---------------------------------------------------------------- refresh

def scrub(text: str) -> str:
    return text.replace(str(ROOT), ".").replace(str(Path.home()), "~")


def refresh(results: Path, eco_report: dict[str, Any]) -> None:
    # Read the commit before writing anything: rewriting results/ (tracked) would otherwise mark the tree dirty itself.
    # results/ and README.md are this function's own outputs, so changes to them do not count as uncommitted code.
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no", "--", ".", ":(exclude)results", ":(exclude)README.md"],
                                cwd=ROOT, capture_output=True, text=True).stdout.strip())
    results.mkdir(exist_ok=True)
    for name, (src, _cmd) in SOURCES.items():
        if name == "economics":
            continue
        path = ROOT / src
        if not path.exists():
            raise SystemExit(f"missing {src}: run make verify (and the bench runs) first")
        (results / f"{name}.json").write_text(scrub(path.read_text()))
    (results / "economics.json").write_text(json.dumps(eco_report, indent=2, sort_keys=True) + "\n")
    manifest = {
        "schema": "anumati.results-manifest/0",
        "commit": commit + ("+uncommitted" if dirty else ""),
        "date": datetime.now(UTC).strftime("%Y-%m-%d"),
        "tests": pytest_count(),
        "machine": {"system": f"{platform.system()} {platform.release()}", "machine": platform.machine(), "python": platform.python_version(),
                    "cores": os.cpu_count()},
        "sources": {name: {"build_report": src, "command": cmd, "in_make_verify": name in IN_VERIFY,
                           "produced_utc": datetime.fromtimestamp((ROOT / src).stat().st_mtime, UTC).strftime("%Y-%m-%dT%H:%MZ")}
                    for name, (src, cmd) in SOURCES.items()},
        "note": "Reference outputs from the machine above; each source records when it was produced (the bench and custody runs are not part of make verify and keep their own dates). Deterministic fields are re-checked against a fresh run by tools/numbers.py --fresh; timing fields are checked against their targets.",
    }
    (results / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    readme_path = ROOT / "README.md"
    readme = readme_path.read_text()
    if BEGIN not in readme:
        raise SystemExit("README.md has no results block to rewrite")
    head, rest = readme.split(BEGIN, 1)
    readme_path.write_text(head + render(results) + rest.split(END, 1)[1])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="The number gate.")
    ap.add_argument("--fresh", action="store_true", help="also compare fresh build reports with the committed references")
    ap.add_argument("--refresh", action="store_true", help="copy build reports into results/ and rewrite the README block")
    args = ap.parse_args(argv)
    results = ROOT / "results"

    eco = economics()
    sizes = proof_sizes()
    report = {"schema": "anumati.numbers-report/0", **eco, "proof_size": sizes}
    (ROOT / "build" / "numbers").mkdir(parents=True, exist_ok=True)
    (ROOT / "build" / "numbers" / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for row in eco["rows"]:
        note = f"  (amended: {row['amended_by']})" if "amended_by" in row else ""
        print(f"{row['row']}: table {fmt(row['table'])}, table working {fmt(row['table_working'])}, as built {fmt(row['built'])}{note}")
    print(f"proof size: {sizes['proofs']} proofs, worst {sizes['max_path_hashes']} hashes = {sizes['max_path_bytes']} B, every layer within ceil(log2 n)"
          if not sizes["problems"] else f"proof size problems: {sizes['problems'][:3]}")

    if args.refresh:
        refresh(results, report)
        print("results/ and the README block refreshed")

    problems = eco["problems"] + sizes["problems"] + readme_checks(results)
    if args.fresh:
        for name, fields in EXACT.items():
            print(f"compared exactly with results/{name}.json: {', '.join(fields)}")
        print("checked against its limit, not compared: allows after a revocation, baseline revocation p99, the crash counts that must be zero")
        problems += fresh_checks(results)
    for p in problems:
        print(f"FAIL {p}")
    print("PASS" if not problems else f"FAIL ({len(problems)})")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
