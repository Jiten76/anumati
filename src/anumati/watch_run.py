"""The settlement watcher harness (M10, decision 0014): real decisions and proofs, a simulated chain, and every way we know to blind a watcher.

Run: PYTHONPATH=src python3 -m anumati.watch_run [--weaken ignore-reorgs|trust-empty-answers|no-deadline|start-at-newest]

1. The x402 gateway decides 6 payments, one payment whose settlement is lost (the
   spare), and one denied payment, through the real check and durable log. Their
   one-minute proofs reach the watcher when each minute closes.
2. Every case in expectations/watch.json: the alerts must be exactly the ones
   written there, inside the time written there.
3. 300 random schedules mixing payments, theft, reorganizations and endpoint
   faults, compared with the simulated chain's own final state.

A kill is simulated in-process, just before the state is saved. ``--weaken``
switches one safeguard off; the run must then fail. Report: build/watch/report.json
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import random
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from anumati import evidence as E
from anumati.adapters import evm
from anumati.adapters import x402 as x
from anumati.adapters.base import SimClock
from anumati.adapters.x402_run import AGENT, AMOUNT, HUMAN
from anumati.adapters.x402_sim import SIM_PAYEE, SIM_PAYER_KEY
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.harness import load_frozen
from anumati.watch import WEAKEN, StateError, Watcher, load_pinned
from anumati.watch_sim import BLOCK_MS, START_BLOCK, Chain

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build" / "watch"
EXP = json.loads((ROOT / "expectations" / "watch.json").read_text())
PERIOD: int = EXP["settings"]["signing_period_s"]
EVERY_S: int = EXP["simulated_chain"]["read_every_s"]
T0 = 1_797_865_200  # 2026-12-21T15:00:00Z
REGION = "r01"
ALLOWED_AT = (5, 17, 29, 41, 53, 65)
SPARE_AT, DENIED_AT = 35, 37
SETTLE_S = 2
END_S = 240
SEED = 20261224
THIEF = "0x" + hashlib.sha256(b"anumati.watch-thief/0").hexdigest()[:40]
FRIEND = "0x" + hashlib.sha256(b"anumati.watch-friend/0").hexdigest()[:40]


class Killed(BaseException):
    pass


# ---------------------------------------------------------------- the real side: decisions and proofs

class Settled:
    """Stands in for the facilitator: accepts every signed payment and keeps its authorization."""

    def __init__(self) -> None:
        self.auths: list[dict[str, str]] = []

    def request(self, method: str, path: str, query: Any = None, body: Any = None) -> tuple[int, Any]:
        if path.endswith("/settle"):
            self.auths.append(body["paymentPayload"]["payload"]["authorization"])
        return 200, {"isValid": True, "success": True}


class World:
    """One gateway run: which receipts exist, what each authorizes, and when its proof is published."""

    def __init__(self, work: Path) -> None:
        self.payer = evm.KeySigner(SIM_PAYER_KEY)
        self.wallet = self.payer.address.lower()
        policy_doc, _ = load_frozen()
        policy = Policy.from_frozen(policy_doc)
        clock = SimClock(T0 * 1_000_000, step_us=1_000)
        reg = Registry()
        reg.add_key(HUMAN, harness_private_key(HUMAN).public_key())
        grant = reg.add(sign_grant({
            "grantor": HUMAN, "grantee": AGENT, "parent": None, "rails": ["wallet_spend"],
            "scope": {"wallet_spend": {"assets": ["USDC"], "payee_allowlist": [SIM_PAYEE], "venues": [x.VENUE]}},
            "limits": {"notional_cap_minor": 20 * AMOUNT, "per_action_cap_minor": AMOUNT, "velocity": {"max_actions": 20, "per_seconds": 3_600}},
            "region_shares_minor": {REGION: 20 * AMOUNT}, "nonce": "watch-main", "not_before_us": (T0 - 60) * 1_000_000, "expires_us": (T0 + 3_600) * 1_000_000,
        }, harness_private_key(HUMAN)))
        state = RegionState(region=REGION, policy_versions={policy.version}, revocation_watermark_us=T0 * 1_000_000)
        log, _ = DecisionLog.open(work / "gateway.log", state, reg, level="none")
        sink = Settled()
        gw = x.X402Gateway(sink, clock, log, state, reg, policy, policy_doc, self.payer)
        receipts, self.allowed, self.spare, self.denied = [], [], "", ""
        for at in sorted((*ALLOWED_AT, SPARE_AT, DENIED_AT)):
            clock.t = (T0 + at) * 1_000_000
            got = gw.submit(x.usdc_requirement(SIM_PAYEE, AMOUNT * (2 if at == DENIED_AT else 1)), by=AGENT, grant=grant, idempotency_key=f"watch-{at}", principal_account=HUMAN)
            assert got.receipt is not None and got.forwarded == (at != DENIED_AT)
            receipts.append(got.receipt)
            nonce = got.receipt["action"]["action_id"]
            if at == DENIED_AT:
                self.denied = nonce
            elif at == SPARE_AT:
                self.spare = nonce
            else:
                self.allowed.append((at + SETTLE_S, nonce))
        log.close()
        assert [a["nonce"][2:] for a in sink.auths] == [r["action"]["action_id"] for r in receipts if r["decision"] == "allow"]
        closed = E.close_periods(receipts, T0, 120, PERIOD)
        self.proofs = [(p["statement"]["start_s"] + PERIOD + 1, p) for _, p in closed.proofs()]


class Feed:
    """The proofs published by now, each delivered once per watcher start."""

    def __init__(self, proofs: list[tuple[int, Any]], chain: Chain) -> None:
        self.waiting, self.chain = list(proofs), chain

    def __call__(self) -> list[Any]:
        now = self.chain.now_ms // 1000
        out = [p for at, p in self.waiting if at <= now]
        self.waiting = [(at, p) for at, p in self.waiting if at > now]
        return out


class ChainClock:
    source = "simulated"

    def __init__(self, chain: Chain) -> None:
        self.chain = chain

    def now_us(self) -> int:
        return self.chain.now_ms * 1000

    def sleep_us(self, us: int) -> None:
        return None


# ---------------------------------------------------------------- one watched run

class Run:
    def __init__(self, world: World, work: Path, weaken: str | None) -> None:
        self.world, self.weaken = world, weaken
        self.chain = Chain(world.wallet, T0)
        self.proofs = list(world.proofs)
        self.key = load_pinned(PERIOD)
        self.path = work / "state.json"
        self.up = True
        self.at: list[tuple[float, Callable[[], None]]] = []
        self.w = self._start(Watcher.begin)

    def _start(self, how: Callable[..., Watcher]) -> Watcher:
        return how(self.chain, ChainClock(self.chain), self.world.wallet, self.path, Feed(self.proofs, self.chain), self.key, PERIOD, self.weaken, durable=False)

    def restart(self) -> None:
        self.w, self.up = self._start(Watcher.resume), True

    def on(self, s: float, do: Callable[[], None]) -> None:
        self.at.append((s, do))

    def pay(self, s: float, nonce: str, label: str | None = None, to: str = SIM_PAYEE, value: int = AMOUNT) -> None:
        self.on(s, lambda: void(self.chain.add(label or f"pay-{nonce}", self.chain.payment(nonce, to, value))))

    def honest(self) -> Run:
        for s, nonce in self.world.allowed:
            self.pay(s, nonce)
        return self

    def go(self, end_s: int = END_S) -> dict[str, Any]:
        ticks = {float(s): None for s in range(EVERY_S, end_s + 1, EVERY_S)}
        todo = sorted(self.at, key=lambda t: t[0])
        for s in sorted({*ticks, *(t for t, _ in todo)}):
            self.chain.now_ms = (T0 * 1000) + int(s * 1000)
            while todo and todo[0][0] <= s:
                todo.pop(0)[1]()
            if s in ticks and self.up and not self.w.state["stopped"]:
                try:
                    self.w.read()
                except Killed:
                    self.up = False
        return self.w.report()


def void(_: Any) -> None:
    return None


def block_at(s: float) -> int:
    return START_BLOCK + int(s * 1000) // BLOCK_MS


def alert_facts(rep: dict[str, Any]) -> tuple[list[str], list[float]]:
    al = rep["alerts"].values()
    return sorted(a["kind"] for a in al), [a["raised_at_us"] / 1e6 - a["block_time_s"] for a in al if a["block_time_s"] is not None]


# ---------------------------------------------------------------- the planted cases

def plant(r: Run, name: str) -> None:
    c, w = r.chain, r.world

    def steal(s: float, label: str = "theft", value: int = 7_777, block: Callable[[], int] | None = None) -> None:
        r.on(s, lambda: void(c.add(label, [c.transfer(THIEF, value)], block() if block else None)))

    def later(d: dict[str, int | None], shift: int = 0) -> Callable[[str], int | None]:
        by_hash = {"0x" + hashlib.sha256(f"sim-tx/{k}".encode()).hexdigest(): v for k, v in d.items()}
        return lambda h: by_hash[h] if h in by_hash else c.txs[h]["block"] + shift

    if name == "plain_transfer":
        steal(20.5)
    elif name == "second_transfer_inside_an_allowed_payment":
        at, nonce = w.allowed[1]
        r.at.pop(1)
        r.on(at, lambda: void(c.add(f"pay-{nonce}", [*c.payment(nonce, SIM_PAYEE, AMOUNT), c.transfer(THIEF, 5_000)])))
    elif name == "approval_then_pulled_by_the_spender":
        r.on(20.5, lambda: void(c.add("approve", [c.approval(THIEF, 2**256 - 1)])))
        steal(31, "pull")
    elif name == "authorization_cancelled_with_the_key":
        r.on(20.5, lambda: void(c.add("cancel", [c.cancellation("ab" * 32)])))
    elif name == "payment_naming_no_receipt":
        r.pay(20.5, "cd" * 32, to=THIEF)
    elif name == "payment_with_a_forged_proof":
        fake = copy.deepcopy(next(p for _, p in w.proofs if p["receipt"]["action"]["action_id"] == w.spare))
        fake["receipt"]["action"]["action_id"] = "cd" * 32
        r.proofs.append((T0 + 61, fake))
        r.w.feed = Feed(r.proofs, c)
        r.pay(20.5, "cd" * 32, to=THIEF)
    elif name == "payment_naming_a_denied_receipt":
        r.pay(40.5, w.denied, value=2 * AMOUNT)
    elif name == "payment_larger_than_its_receipt":
        r.pay(40.5, w.spare, value=AMOUNT + 1)
    elif name == "payment_to_someone_else":
        r.pay(40.5, w.spare, to=THIEF)
    elif name == "receipt_used_after_its_signature_expired":
        r.pay(SPARE_AT + 70, w.spare)
    elif name == "unauthorized_transfer_reorged_away":
        steal(20.5)
        r.on(24.5, lambda: c.reorg(block_at(20), later({"theft": None})))
    elif name == "unauthorized_transfer_only_in_the_replacement_blocks":
        r.on(24.5, lambda: c.reorg(block_at(20), later({})))
        steal(24.5, block=lambda: block_at(23))
    elif name == "endpoint_leaves_out_a_transfer":
        steal(20.5)
        r.on(20.5, lambda: setattr(c, "leave_out", lambda h: 7_777 in [int(d, 16) for _, d in c.txs[h]["logs"] if d != "0x"]))
    elif name == "endpoint_leaves_out_a_transfer_for_one_read":
        steal(20.5)
        r.on(20.5, lambda: setattr(c, "leave_out", lambda h: True))
        r.on(22.5, lambda: setattr(c, "leave_out", lambda h: False))
    elif name == "endpoint_is_behind_then_catches_up":
        r.on(20, lambda: setattr(c, "lag_ms", 9_000))
        steal(21.5)
        r.on(45, lambda: setattr(c, "lag_ms", 0))
    elif name == "endpoint_down_for_90_seconds":
        r.on(80.5, lambda: setattr(c, "down", True))
        r.on(170.5, lambda: setattr(c, "down", False))
    elif name == "killed_before_saving_then_restarted":
        steal(20.5)

        def kill() -> None:
            def dead() -> None:
                raise Killed
            r.w.save = dead  # type: ignore[method-assign]
        r.on(21, kill)
        r.on(30.5, r.restart)
    elif name == "transfer_while_the_watcher_was_down":
        r.on(20.5, lambda: setattr(r, "up", False))
        steal(24.5)
        r.on(40.5, r.restart)
    elif name == "finalized_block_replaced":
        r.on(170.5, lambda: c.reorg(block_at(10), later({})))
    elif name == "allowed_payment_reorged_into_a_later_block":
        r.on(20.5, lambda: c.reorg(block_at(18), later({}, shift=9)))
    elif name == "allowed_payment_reorged_away_for_good":
        r.on(20.5, lambda: c.reorg(block_at(18), later({f"pay-{w.allowed[1][1]}": None})))
    elif name == "chain_replaced_in_the_middle_of_a_read":
        fired: list[int] = []

        def swap(method: str) -> None:
            if method == "eth_getLogs" and not fired:
                fired.append(1)
                c.reorg(block_at(18), later({}, shift=3))
        r.on(20, lambda: setattr(c, "during_read", swap))
    elif name == "money_received":
        r.on(20.5, lambda: void(c.add("deposit", [c.transfer(w.wallet, 123_456, frm=FRIEND)])))
    elif name == "endpoint_hides_the_transfer_and_the_balance_change":
        steal(20.5)
        theft = "0x" + hashlib.sha256(b"sim-tx/theft").hexdigest()
        c.hide_fully = lambda h: h == theft
    else:
        raise ValueError(name)


def planted(world: World, work: Path, weaken: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {}

    def one(name: str, want: dict[str, Any], alerts: list[str]) -> None:
        with tempfile.TemporaryDirectory(dir=work) as d:
            r = Run(world, Path(d), weaken).honest()
            if name != "honest":
                plant(r, name)
            rep = r.go()
        kinds, delays = alert_facts(rep)
        ok = kinds == sorted(alerts) and rep["stopped"] == want.get("stops", False)
        ok &= all(dl <= want["within_s"] for dl in delays) if "within_s" in want else True
        ok &= all(a["status"] == want["status"] for a in rep["alerts"].values()) if "status" in want else True
        ok &= len(rep["settled"]) == want["settled"] if "settled" in want else True
        out[name] = {"pass": ok, "alerts": kinds, "slowest_s": round(max(delays), 1) if delays else None, "settled": len(rep["settled"])}

    one("honest", EXP["honest"], [])
    for name, want in EXP["planted"].items():
        one(name, want, want["alerts"])
    for name, want in EXP["must_stay_quiet"].items():
        one(name, want, [])
    for name in EXP["known_limit_not_caught"]:
        one(name, {}, [])
        out[name]["known_limit"] = True
    return out


def refusals(world: World, work: Path) -> dict[str, Any]:
    out = {}
    for name in EXP["refuses_to_start"]:
        with tempfile.TemporaryDirectory(dir=work) as d:
            r = Run(world, Path(d), None)
            if name == "state_missing":
                r.path = Path(d) / "elsewhere.json"
            elif name == "state_damaged":
                r.path.write_text(r.path.read_text().replace('\\"stopped\\":false', '\\"stopped\\":true '))
            elif name == "wrong_chain":
                r.chain.chain_id = 8453
            elif name == "state_of_another_wallet":
                r.world = copy.copy(world)
                r.world.wallet = THIEF
            try:
                r.restart()
                out[name] = {"pass": False, "reason": "started"}
            except StateError as e:
                out[name] = {"pass": True, "reason": str(e).replace(d, "<dir>")}
    return out


# ---------------------------------------------------------------- random schedules

def random_schedule(world: World, work: Path, seed: int, weaken: str | None) -> dict[str, Any]:
    """Faults stop at 100 s so that everything can finalize; the oracle is the chain's own final state."""
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory(dir=work) as d:
        r = Run(world, Path(d), weaken).honest()
        c = r.chain
        bad: dict[str, set[str]] = {}  # tx -> the alert kinds it must raise
        allowed_tx = {"0x" + hashlib.sha256(f"sim-tx/pay-{n}".encode()).hexdigest(): (s, n) for s, n in world.allowed}
        injected: set[str] = set()

        def theft(i: int, how: str) -> None:
            nonce = hashlib.sha256(f"{seed}/{i}".encode()).hexdigest()
            logs, kinds = {
                "plain": ([c.transfer(THIEF, rng.randint(1, 50_000))], {"transfer_without_authorization"}),
                "approval": ([c.approval(THIEF, rng.randint(1, 10**9))], {"approval_outside_gateway"}),
                "cancel": ([c.cancellation(nonce)], {"cancellation_outside_gateway"}),
                "no_receipt": (c.payment(nonce, THIEF, AMOUNT), {"no_proven_allow"}),
                "denied": (c.payment(world.denied, SIM_PAYEE, 2 * AMOUNT), {"denied_receipt"}),
                "larger": (c.payment(world.spare, SIM_PAYEE, AMOUNT + rng.randint(1, 999)), {"differs_from_receipt"}),
                "extra": ([*c.payment(nonce, THIEF, AMOUNT), c.transfer(THIEF, 3)], {"no_proven_allow", "transfer_without_authorization"}),
            }[how]
            bad[c.add(f"bad-{seed}-{i}", logs)] = kinds

        def reorg() -> None:
            head = c.head()
            first = max(START_BLOCK - 5, head - rng.randint(1, 150))
            fate = {h: rng.random() for h in sorted(c.txs)}
            c.reorg(first, lambda h: None if fate[h] < 0.25 else min(head, c.txs[h]["block"] + rng.randint(-5, 10)))

        hows = ["plain", "approval", "cancel", "no_receipt", "denied", "larger", "extra"]
        for i, how in enumerate(rng.sample(hows, rng.randint(0, 4))):
            r.on(rng.uniform(40, 98), lambda i=i, how=how: theft(i, how))  # type: ignore[misc]
        for _ in range(rng.randint(0, 4)):
            r.on(rng.uniform(3, 100), reorg)
        for what, value in (("lag_ms", rng.randint(1_000, 20_000)), ("down", True), ("leave_out", None)):
            if rng.random() < 0.5:
                at, length = rng.uniform(5, 60), rng.uniform(2, 40)
                injected.add(what)
                salt = rng.random()
                setting = value if what != "leave_out" else (lambda h, salt=salt: random.Random(f"{h}{salt}").random() < 0.6)
                clear: Any = {"lag_ms": 0, "down": False}.get(what, lambda h: False)
                r.on(at, lambda what=what, setting=setting: setattr(c, what, setting))  # type: ignore[misc]
                r.on(at + length, lambda what=what, clear=clear: setattr(c, what, clear))  # type: ignore[misc]
        if rng.random() < 0.5:
            at = rng.uniform(5, 60)
            r.on(at, lambda: setattr(r, "up", False))

            def back() -> None:
                if c.down:
                    r.on(0, back)
                else:
                    r.restart()
            r.on(100.5 if injected else at + rng.uniform(1, 40), back)
        rep = r.go(280)
    raised = {(a["tx"], a["kind"]) for a in rep["alerts"].values() if a["tx"]}
    still = {(a["tx"], a["kind"]) for a in rep["alerts"].values() if a["tx"] and a["status"] == "open"}
    must = {(h, k) for h, ks in bad.items() if h in c.txs for k in ks}
    may = {(h, k) for h, ks in bad.items() for k in ks}
    ops = {a["kind"] for a in rep["alerts"].values() if not a["tx"]}
    ops_ok = (not ops or bool(injected)) and "finality_violated" not in ops
    want_settled = sorted(n for h, (s, n) in allowed_tx.items() if h in c.txs)
    return {"missed": len(must - still), "false": len(raised - may) + (not ops_ok), "wrong_settled": int(rep["settled"] != want_settled),
            "thefts": len(bad), "reorgs": len(c.forks), "faults": len(injected)}


def schedules(world: World, work: Path, weaken: str | None, count: int) -> dict[str, Any]:
    total: Counter[str] = Counter()
    failing = []
    for i in range(count):
        got = random_schedule(world, work, SEED + i, weaken)
        total.update(got)
        if got["missed"] or got["false"] or got["wrong_settled"]:
            failing.append(SEED + i)
    return {"count": count, "missed": total["missed"], "false_alerts": total["false"], "wrong_settled": total["wrong_settled"],
            "thefts": total["thefts"], "reorgs": total["reorgs"], "endpoint_faults": total["faults"], "failing_seeds": failing[:10]}


# ---------------------------------------------------------------- the run

def run(weaken: str | None = None, count: int | None = None) -> dict[str, Any]:
    t = time.monotonic()
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        world = World(work)
        cases = planted(world, work, weaken)
        refuse = refusals(world, work)
        sweep = schedules(world, work, weaken, EXP["random_schedules"]["count"] if count is None else count)
    want = EXP["random_schedules"]
    ok = all(c["pass"] for c in (*cases.values(), *refuse.values())) and all(sweep[k] == want[k] for k in ("missed", "false_alerts", "wrong_settled"))
    return {"schema": "anumati.watch-report/0", "label": "real decisions and proofs on a SIMULATED chain, not Base Sepolia", "weaken": weaken, "planted": cases,
            "refusals": refuse, "schedules": sweep, "pass": ok, "seconds": round(time.monotonic() - t, 1)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--weaken", choices=WEAKEN)
    a = ap.parse_args(argv)
    OUT.mkdir(parents=True, exist_ok=True)
    if a.weaken:
        r = run(a.weaken, count=40)
        failed = [n for n, c in r["planted"].items() if not c["pass"]]
        print(f"weakened {a.weaken}: {'FAILED as it must' if not r['pass'] else 'PASSED, which is wrong'}; planted cases failing: {failed}; schedules: {r['schedules']}")
        return 0 if r["pass"] else 1
    with ProcessPoolExecutor(max_workers=3) as pool:  # five separate runs with nothing in common
        full, weak = pool.submit(run), [pool.submit(run, w, 40) for w in WEAKEN]
        r, broken = full.result(), [f.result() for f in weak]
    for n, c in r["planted"].items():
        note = " (known limit: not caught)" if c.get("known_limit") else ""
        print(f"  {'ok  ' if c['pass'] else 'FAIL'} {n}: {c['alerts'] or 'no alert'}{note}, slowest {c['slowest_s']} s, {c['settled']} settled")
    for n, c in r["refusals"].items():
        print(f"  {'ok  ' if c['pass'] else 'FAIL'} refuses {n}: {c['reason']}")
    print(f"random schedules: {r['schedules']}")
    r["weakened"] = {}
    for w, b in zip(WEAKEN, broken, strict=True):
        r["weakened"][w] = {"pass": b["pass"], "planted_cases_failing": [n for n, c in b["planted"].items() if not c["pass"]], "missed": b["schedules"]["missed"],
                            "false_alerts": b["schedules"]["false_alerts"], "wrong_settled": b["schedules"]["wrong_settled"]}
        print(f"weakened {w}: {'PASSED, which is wrong' if b['pass'] else 'fails as it must'} {r['weakened'][w]}")
    r["pass"] = r["pass"] and not any(b["pass"] for b in r["weakened"].values())
    (OUT / "report.json").write_text(json.dumps(r, indent=2) + "\n")
    print(f"{r['label']}; {r['seconds']} s")
    print("PASS" if r["pass"] else "FAIL")
    return 0 if r["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
