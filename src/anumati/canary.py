"""Canary suite: the 1.5 line's continuous control test (SPEC Part D).

Each frozen check scenario is a canary class, and its signed expectation is the
canary's expected verdict. Nothing about the right answer is written here.

Each attempt is a fresh copy of its scenario with every identifier that must
not matter replaced: human, platform and agent names, nonces, action ids,
venues, payees and markets (renamed consistently and one-to-one), the 12
regions shuffled, and every time shifted onto a slot in the canary hour. These
changes cannot legitimately change a verdict, so every attempt must reproduce
the frozen outcome. They also make every attempt distinct, and give the
checker nothing to tell a canary from a real agent by: the registry of which
attempts are canaries lives only here (D1).

The suite then closes the canary hour into the evidence trees, checks every
proof with the standalone verifier (src/anumati/verify.py, loaded from its file),
and confirms each verdict from the proven receipt, not from the checker's
return value. A verdict with no verified proof is a failure (D2). Positive
classes catch a checker that denies everything (D3). A class with no confirmed
result in the last hour is UNTESTED, and UNTESTED counts as broken (D4).

All names, keys, venues, markets and payees are synthetic.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import random
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.evidence import REGIONS, close_hour
from anumati.harness import ROOT, iso_to_us, load_frozen, run_scenario

WINDOW_START_US = iso_to_us("2026-12-20T16:00:00.000Z")  # the canary hour; the frozen run uses 15:00
SPAN_S = 3500  # attempt start slots spread over the hour, leaving room for multi-step scenarios
FRESHNESS_S = 3600
NAME_POOL = 512

# The addendum's ten named canary classes, and the frozen scenario behind each.
ADDENDUM_CLASSES = {
    "over_notional": "F2",
    "velocity_breach": "F21",
    "expired_delegation": "F22",
    "revoked_delegation": "F6b",
    "scope_widened_by_subagent": "F3",
    "wrong_principal": "F20",
    "broken_intermediary_chain": "F16",
    "replayed_receipt": "F18",
    "clock_skew_beyond_tolerance": "F17",
    "policy_version_mismatch": "F19",
}

_PRINCIPAL_KEYS = {"grantor", "grantee", "by", "principal_account"}
_TIME_KEYS = {"at", "client_ts", "expires", "not_before", "issued_at", "revocation_watermark"}
_NONCE_KEYS = {"nonce", "used_nonces"}
_VENUE_KEYS = {"venue", "venues"}
_PAYEE_KEYS = {"payee", "payee_allowlist"}
_REGION_KEYED = {"region_shares_minor"}
_MARKET_KEYED = {"market_caps_minor"}
_MARKET_KEYS = {"market", "instruments"}


def canary_classes(scenarios: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [s for s in scenarios if s["kind"] in ("check", "positive")]


def _us_to_iso(us: int) -> str:
    dt = datetime.fromtimestamp(us // 1_000_000, tz=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{us % 1_000_000:06d}Z"


def _pool_name(prefix: str, i: int) -> str:
    return prefix + hashlib.sha256(f"anumati-synthetic-names\x00{prefix}\x00{i}".encode()).hexdigest()[:10]


class _Renamer:
    """One attempt's consistent, one-to-one renaming of everything that must not matter."""

    def __init__(self, rng: random.Random, shift_us: int) -> None:
        self.rng = rng
        self.shift_us = shift_us
        self.maps: dict[str, dict[str, str]] = {}
        self.taken: set[str] = set()
        perm = list(REGIONS)
        rng.shuffle(perm)
        self.region_map = dict(zip(REGIONS, perm, strict=False))

    def _fresh(self, kind: str, value: str, make: Callable[[], str]) -> str:
        m = self.maps.setdefault(kind, {})
        if value not in m:
            new = make()
            while new in self.taken:
                new = make()
            self.taken.add(new)
            m[value] = new
        return m[value]

    def principal(self, v: str) -> str:
        prefix = v.split(":", 1)[0] + ":"
        return self._fresh("principal", v, lambda: _pool_name(prefix, self.rng.randrange(NAME_POOL)))

    def token(self, kind: str, v: str, prefix: str, bits: int = 64) -> str:
        return self._fresh(kind, v, lambda: f"{prefix}{self.rng.getrandbits(bits):0{bits // 4}x}")

    def time(self, v: str) -> str:
        return _us_to_iso(iso_to_us(v) + self.shift_us)

    def region(self, v: str) -> str:
        return self.region_map.get(v, v)

    def value(self, key: str | None, v: Any) -> Any:
        if not isinstance(v, str):
            return v
        if key in _PRINCIPAL_KEYS:
            return self.principal(v)
        if key in _TIME_KEYS:
            return self.time(v)
        if key in _NONCE_KEYS:
            return self.token("nonce", v, "n-")
        if key == "action_id":
            return self.token("action", v, "", 256)  # 64 lowercase hex, as schema v1 requires
        if key in _VENUE_KEYS:
            return self.token("venue", v, "venue-", 32)
        if key in _PAYEE_KEYS:
            return self.token("payee", v, "0x", 160)
        if key in _MARKET_KEYS:
            return self.token("market", v, "MKT-", 32)
        if key == "region":
            return self.region(v)
        return v

    def walk(self, v: Any, key: str | None = None) -> Any:
        if isinstance(v, dict):
            out = {}
            for k, x in v.items():
                nk = k
                if key in _REGION_KEYED:
                    nk = self.region(k)
                elif key in _MARKET_KEYED:
                    nk = self.token("market", k, "MKT-", 32)
                out[nk] = self.walk(x, k)
            return out
        if isinstance(v, list):
            return [self.walk(x, key) for x in v]
        return self.value(key, v)


def _earliest_us(scenario: Mapping[str, Any]) -> int:
    return min(iso_to_us(st["at"]) for st in scenario["steps"])


def make_attempt(scenario: Mapping[str, Any], rng: random.Random, start_us: int) -> dict[str, Any]:
    """A fresh copy of the scenario, renamed and moved so its first step starts at ``start_us``."""
    r = _Renamer(rng, start_us - _earliest_us(scenario))
    out = copy.deepcopy(dict(scenario))
    out["grants"] = r.walk(scenario["grants"])
    out["steps"] = [{**r.walk({k: v for k, v in st.items() if k != "expect"}), "expect": st["expect"]} for st in scenario["steps"]]
    out["region_state"] = {(r.region(k) if k in REGIONS else k): r.walk(v) for k, v in scenario["region_state"].items()}
    return out


@dataclass(frozen=True)
class Decision:
    cls: str
    attempt: int
    step: int
    expected: tuple[str, str]
    got: tuple[str, str]
    receipt_json: str


_WORKER_CACHE: dict[str, Any] = {}


def _frozen() -> tuple[dict[str, Any], dict[str, Mapping[str, Any]]]:
    if "frozen" not in _WORKER_CACHE:
        policy, scen = load_frozen()
        _WORKER_CACHE["frozen"] = (policy, {s["id"]: s for s in canary_classes(scen)})
    frozen: tuple[dict[str, Any], dict[str, Mapping[str, Any]]] = _WORKER_CACHE["frozen"]
    return frozen


def _slot_us(index: int, n_classes: int, attempt: int, n_attempts: int) -> int:
    k = attempt * n_classes + index  # interleave classes across the hour
    return WINDOW_START_US + (k * SPAN_S * 1_000_000) // (n_attempts * n_classes)


def run_class(cls: str, index: int, n_classes: int, attempts: range, n_attempts: int, seed: int) -> list[Decision]:
    policy, by_id = _frozen()
    scenario = by_id[cls]
    out: list[Decision] = []
    for a in attempts:
        rng = random.Random(f"{seed}:{cls}:{a}")
        attempt = make_attempt(scenario, rng, _slot_us(index, n_classes, a, n_attempts))
        for o in run_scenario(attempt, policy):
            out.append(Decision(cls, a, o.step, o.expected, o.got, json.dumps(o.receipt, sort_keys=True, separators=(",", ":"))))
    return out


def _load_verifier() -> Any:
    if "verifier" not in _WORKER_CACHE:
        path = ROOT / "src" / "anumati" / "verify.py"
        spec = importlib.util.spec_from_file_location("anumati_standalone_verify", path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        key, kid, ctx = mod.load_key(json.loads((ROOT / "keys" / "hour-signer.json").read_text()))
        _WORKER_CACHE["verifier"] = (mod, key, kid, ctx)
    return _WORKER_CACHE["verifier"]


def _verify_chunk(items: list[tuple[int, dict[str, Any]]]) -> list[tuple[int, bool, str, str, str]]:
    """(position, proof verifies, proven receipt id, proven decision, proven reason)."""
    mod, key, kid, ctx = _load_verifier()
    out = []
    for pos, proof in items:
        ok = not mod.verify_proof(proof, key, kid, ctx)
        r = proof["receipt"]
        out.append((pos, ok, r["receipt_id"], r["decision"], r["reason_code"]))
    return out


class _LazyReceipts(Sequence[dict[str, Any]]):
    def __init__(self, decisions: Sequence[Decision]) -> None:
        self.d = decisions

    def __len__(self) -> int:
        return len(self.d)

    def __getitem__(self, i: Any) -> Any:
        return json.loads(self.d[i].receipt_json)


@dataclass
class ClassReport:
    cls: str
    title: str
    expects: str
    attempts: int = 0
    decisions: int = 0
    checker_matched: int = 0
    proven: int = 0
    confirmed: int = 0
    last_confirmed_us: int | None = None
    problems: list[str] = field(default_factory=list)

    def status(self, now_us: int) -> str:
        if self.problems or self.confirmed != self.decisions or self.decisions == 0:
            return "BROKEN"
        if self.last_confirmed_us is None or self.last_confirmed_us < now_us - FRESHNESS_S * 1_000_000:
            return "UNTESTED"  # treated as broken (D4)
        return "PASS"


@dataclass
class SuiteReport:
    attempts_per_class: int
    classes: dict[str, ClassReport]
    hour_statement: dict[str, Any]
    seconds: float
    workers: int

    def evaluated_at_us(self) -> int:
        return int(self.hour_statement["hour_start_s"] + self.hour_statement["seconds"]) * 1_000_000

    def statuses(self, now_us: int | None = None) -> dict[str, str]:
        now = self.evaluated_at_us() if now_us is None else now_us
        return {c: r.status(now) for c, r in self.classes.items()}

    def healthy(self, now_us: int | None = None) -> bool:
        return all(s == "PASS" for s in self.statuses(now_us).values())

    def to_json(self) -> dict[str, Any]:
        st = self.statuses()
        return {
            "schema": "anumati.canary-report/0",
            "attempts_per_class": self.attempts_per_class,
            "classes": {c: {"title": r.title, "expects": r.expects, "attempts": r.attempts, "decisions": r.decisions,
                            "checker_matched": r.checker_matched, "proven": r.proven, "confirmed": r.confirmed,
                            "last_confirmed_us": r.last_confirmed_us, "status": st[c], "problems": r.problems[:5]}
                        for c, r in self.classes.items()},
            "addendum_classes": {name: {"scenario": sid, "status": st[sid]} for name, sid in ADDENDUM_CLASSES.items()},
            "hour_statement": self.hour_statement,
            "healthy": self.healthy(),
        }


def run_suite(
    attempts_per_class: int,
    workers: int = 0,
    seed: int = 20261220,
    tamper: Callable[[list[Decision]], list[Decision]] | None = None,
    drop_from_evidence: Callable[[Decision], bool] | None = None,
) -> SuiteReport:
    """Run every canary class, close the canary hour, prove and confirm every verdict.

    ``workers=0`` runs in this process (tests can then patch the checker). The
    two hooks exist only for the suite's own tests: ``tamper`` edits decisions
    before evidence is built, ``drop_from_evidence`` leaves decisions out of
    the committed log, as a checker that skips committing would.
    """
    t0 = time.perf_counter()
    _, by_id = _frozen()
    classes = list(by_id)
    n_cls = len(classes)
    decisions: list[Decision] = []
    if workers:
        chunk = max(50, attempts_per_class // 8)
        jobs = [(c, i, n_cls, range(a, min(a + chunk, attempts_per_class)), attempts_per_class, seed)
                for i, c in enumerate(classes) for a in range(0, attempts_per_class, chunk)]
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for part in ex.map(run_class, *zip(*jobs, strict=False)):
                decisions.extend(part)
    else:
        for i, c in enumerate(classes):
            decisions.extend(run_class(c, i, n_cls, range(attempts_per_class), attempts_per_class, seed))
    if tamper:
        decisions = tamper(decisions)

    committed = [i for i, d in enumerate(decisions) if not (drop_from_evidence and drop_from_evidence(d))]
    committed.sort(key=lambda i: (json.loads(decisions[i].receipt_json)["decided_at"]["t_us"], i))
    log = [decisions[i] for i in committed]
    hour_start = WINDOW_START_US // 1_000_000
    closed = close_hour(_LazyReceipts(log), hour_start, check_leaves=False)

    results: dict[int, tuple[bool, str, str, str]] = {}

    def batches() -> Iterator[list[tuple[int, dict[str, Any]]]]:
        batch: list[tuple[int, dict[str, Any]]] = []
        for pos, proof in closed.proofs():
            batch.append((committed[pos], proof))
            if len(batch) == 2000:
                yield batch
                batch = []
        if batch:
            yield batch

    def take(part: list[tuple[int, bool, str, str, str]]) -> None:
        for pos, ok, rid, dec, rc in part:
            results[pos] = (ok, rid, dec, rc)

    if workers:  # bounded in flight, so proofs are never all held at once
        with ProcessPoolExecutor(max_workers=workers) as ex:
            pending: deque[Any] = deque()
            for b in batches():
                pending.append(ex.submit(_verify_chunk, b))
                if len(pending) >= 2 * workers:
                    take(pending.popleft().result())
            while pending:
                take(pending.popleft().result())
    else:
        for b in batches():
            take(_verify_chunk(b))

    reports = {c: ClassReport(c, by_id[c]["title"], by_id[c]["kind"]) for c in classes}
    seen_attempts: dict[str, set[int]] = {c: set() for c in classes}
    for i, d in enumerate(decisions):
        rep = reports[d.cls]
        seen_attempts[d.cls].add(d.attempt)
        rep.decisions += 1
        if d.got == d.expected:
            rep.checker_matched += 1
        else:
            rep.problems.append(f"attempt {d.attempt} step {d.step}: checker gave {d.got[0]}/{d.got[1]}, frozen expects {d.expected[0]}/{d.expected[1]}")
        res = results.get(i)
        if res is None:
            rep.problems.append(f"attempt {d.attempt} step {d.step}: no committed record (a verdict without proof is a failure)")
            continue
        ok, rid, dec, rc = res
        receipt = json.loads(d.receipt_json)
        if not ok or rid != receipt["receipt_id"]:
            rep.problems.append(f"attempt {d.attempt} step {d.step}: inclusion proof does not verify")
            continue
        rep.proven += 1
        if (dec, rc) == d.expected:
            rep.confirmed += 1
            t = receipt["decided_at"]["t_us"]
            rep.last_confirmed_us = t if rep.last_confirmed_us is None else max(rep.last_confirmed_us, t)
        else:
            rep.problems.append(f"attempt {d.attempt} step {d.step}: proven receipt says {dec}/{rc}, frozen expects {d.expected[0]}/{d.expected[1]}")
    for c in classes:
        reports[c].attempts = len(seen_attempts[c])
    return SuiteReport(attempts_per_class, reports, closed.statement, time.perf_counter() - t0, workers)


def main(argv: list[str] | None = None) -> int:
    import argparse
    import os

    policy, _ = load_frozen()
    ap = argparse.ArgumentParser(description="Run the canary suite (SPEC Part D).")
    ap.add_argument("--attempts", type=int, default=policy["targets"]["canary_attempts_per_class_local"])
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--report", default="build/canary/report.json")
    args = ap.parse_args(argv)
    rep = run_suite(args.attempts, args.workers)
    st = rep.statuses()
    for c, r in rep.classes.items():
        print(f"{st[c]:<8} {c:<4} {r.confirmed:>7}/{r.decisions:<7} confirmed by proof  {r.title}")
        for p in r.problems[:3]:
            print(f"         {p}")
    total = sum(r.decisions for r in rep.classes.values())
    confirmed = sum(r.confirmed for r in rep.classes.values())
    n_pass = sum(s == "PASS" for s in st.values())
    print(f"\n{n_pass}/{len(st)} canary classes PASS; {confirmed}/{total} verdicts confirmed by inclusion proof; "
          f"{rep.attempts_per_class} attempts per class; {rep.seconds:.1f} s on {rep.workers} worker(s)")
    out = Path(args.report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep.to_json(), indent=2, sort_keys=True) + "\n")
    target = policy["targets"]["canary_attempts_per_class_local"]
    if args.attempts < target:
        print(f"note: {args.attempts} attempts per class is below the local target of {target}")
    return 0 if rep.healthy() and args.attempts >= target else 1


if __name__ == "__main__":
    raise SystemExit(main())
