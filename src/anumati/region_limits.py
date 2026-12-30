"""A grant's limits across twelve regions that never talk to each other (decision 0024).

Each family is one generated chain of one to three grants, split over regions at
random; some have a second agent under the last grant's parent. Every holder
spends, in every region, in random order (cards: purchases, and increases of them), until every region denies the smallest payment under the last grant, even
after its time window has passed, or the family's actions run out. Amounts are chosen to land on the limits: often exactly
what the oracle says is left, often one unit more.

Two judges, neither of which calls ``check()`` or ``scope.region_part``:

* **Totals**, over all regions together: money, payments in any window, money in
  one market and money at one card merchant in any window, for every grant in the
  chain, against the limits as written; and each card authorization with its increases. This one knows nothing about regions.
* **Parts**, from the text of decision 0024 in exact fractions: an action that has
  room in every part, and was denied, was denied for nothing.

The regions are SIMULATED (one ``RegionState`` each, no shared state), and all
people, agents and merchants are synthetic. Signatures are real, and are checked
once for each grant and region set-up rather than at every action, to keep the
run short: this run is about limits, and every other harness checks signatures.

``--weaken`` runs one checker that is broken on purpose; the plain run also runs
the six frozen ones and one added after a review, and fails if the totals miss one.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from fractions import Fraction
from pathlib import Path
from typing import Any
from unittest import mock

from anumati import check as C
from anumati.check import Policy, RegionState, check, record
from anumati.codes import ReasonCode
from anumati.grants import Grant, Registry, harness_private_key, sign_grant, signature_ok
from anumati.harness import ROOT, iso_to_us, load_anyway, load_frozen
from anumati.ids import synthetic_action_id

EXPECTED = json.loads((ROOT / "expectations" / "region-limits.json").read_text())
REGIONS = [f"r{i:02d}" for i in range(1, 13)]
SEED = 20261224
T0 = iso_to_us("2026-12-24T17:00:00.000Z")
S = 1_000_000
MAX_ACTIONS = 60
KINDS = ("equity", "event", "card")
OVER = ("total", "payment count", "market", "merchant")
SCOPES: dict[str, dict[str, Any]] = {
    "equity": {"order": {"instrument_classes": ["us_equity"], "sides": ["buy"], "venues": ["sim"]}},
    "event": {"order": {"instrument_classes": ["event_contract"], "sides": ["buy"], "venues": ["sim"], "market_caps_minor": {}}},
    "card": {"card": {"venues": ["sim"], "currencies": ["USD"], "merchant_categories": ["5942"], "any_merchant_categories": ["5942"],
                      "payee_allowlist": [], "merchant_countries": ["US"]}},
}
Body = dict[str, Any]


# ---------------------------------------------------------------- the broken checkers

_REAL = C.over_region_part


def _only_share(g: Grant, action: Any, now_us: int, region: str, spend: C.SpendIndex) -> str | None:
    """The whole of the region test as it was at milestone 15."""
    share = g.body["region_shares_minor"].get(region, 0)
    return "share" if spend.spent.get(g.grant_hash, 0) + action["amount_minor"] > share else None


def _leaf_only(g: Grant, action: Any, now_us: int, region: str, spend: C.SpendIndex) -> str | None:
    return (_REAL if g.grant_hash == action["grant"] else _only_share)(g, action, now_us, region, spend)


def _no_merchant(g: Grant, action: Any, now_us: int, region: str, spend: C.SpendIndex) -> str | None:
    return _REAL(g, {**action, "rail": "not a card"} if action["rail"] == "card" else action, now_us, region, spend)


def _goods_top_only(g: Grant, action: Any, now_us: int, region: str, spend: C.SpendIndex) -> str | None:
    """Splits market and merchant limits for the human's own grant only."""
    plain = {**action, "rail": "not a card", "instrument_class": "", "market": None} if g.parent is not None else action
    return _REAL(g, plain, now_us, region, spend)


def _round_up(limit: int, body: Any, region: str) -> int:
    total = sum(body["region_shares_minor"].values())
    return -(-limit * body["region_shares_minor"].get(region, 0) // total) if total > 0 else 0


BROKEN: dict[str, tuple[str, Callable[..., Any]]] = {
    "R-B1": ("over_region_part", _only_share),
    "R-B2": ("shares_sound", lambda b: all(s >= 0 for s in b["region_shares_minor"].values())),
    "R-B3": ("region_part", _round_up),
    "R-B4": ("shares_sound", lambda b: sum(b["region_shares_minor"].values()) <= b["limits"]["notional_cap_minor"]),
    "R-B5": ("over_region_part", _leaf_only),
    "R-B6": ("over_region_part", _no_merchant),
    "R-B7": ("over_region_part", _goods_top_only),
}
ADDED = {"R-B7": "market and merchant limits are split in the human's grant only (not in the frozen list: added after a review)"}


# ---------------------------------------------------------------- generated grants

def _split(r: random.Random, cap: int, regions: list[str]) -> dict[str, int]:
    """Shares that add up to at most ``cap``: even, uneven, or leaving some of it out."""
    if r.random() < 0.4:
        return dict.fromkeys(regions, cap // len(regions))
    cuts = sorted(r.randint(0, cap) for _ in range(len(regions) - 1))
    parts = [b - a for a, b in zip([0, *cuts], [*cuts, cap], strict=True)]
    return {x: p if r.random() < 0.85 else p // 2 for x, p in zip(regions, parts, strict=True)}


def make_bodies(r: random.Random, kind: str) -> tuple[list[Body], str]:
    """One to three grants, each narrower than the last. The second value says what is wrong with the shares, if anything."""
    regions = r.sample(REGIONS, r.choice([1, 2, 2, 3, 4, 6, 12]))
    cap = r.choice([24, 60, 120, 600, 1200]) * r.choice([1, 5, 10])
    limits = {"notional_cap_minor": cap, "per_action_cap_minor": max(1, cap // r.choice([1, 2, 4])),
              "velocity": {"max_actions": r.choice([2, 3, 4, 5, 6, 12, 24, 40]), "per_seconds": r.choice([5, 30, 600])}}
    scope = json.loads(json.dumps(SCOPES[kind]))
    if kind == "event":
        scope["order"]["market_caps_minor"] = {m: max(1, cap // r.choice([1, 2, 3, 6])) for m in ("RAIN", "SNOW")}
    rail = "card" if kind == "card" else "order"
    top = {"rails": [rail], "scope": scope, "limits": limits, "region_shares_minor": _split(r, cap, regions)}
    bodies = [top]
    for _ in range(r.choice(EXPECTED["partition_run"]["chain_lengths"]) - 1):
        p = bodies[-1]
        c = json.loads(json.dumps(p))
        if r.random() < 0.5:  # its own share of the parent's regions, often one home region
            keep = r.sample(sorted(p["region_shares_minor"]), r.randint(1, len(p["region_shares_minor"])))
            c["region_shares_minor"] = {x: p["region_shares_minor"][x] for x in keep}
        if r.random() < 0.4:
            c["limits"]["velocity"]["max_actions"] = r.randint(1, p["limits"]["velocity"]["max_actions"])
        if r.random() < 0.4:
            c["limits"]["per_action_cap_minor"] = r.randint(1, p["limits"]["per_action_cap_minor"])
        if kind == "event" and r.random() < 0.5:
            caps = c["scope"]["order"]["market_caps_minor"]
            c["scope"]["order"]["market_caps_minor"] = {m: r.randint(1, v) for m, v in caps.items()}
        if r.random() < 0.3:
            c["limits"]["notional_cap_minor"] = max(1, sum(c["region_shares_minor"].values()))
        bodies.append(c)
    fault = ""
    if r.random() < 0.15:
        b = r.choice(bodies)
        shares, cap = b["region_shares_minor"], b["limits"]["notional_cap_minor"]
        if r.random() < 0.5 and len(shares) < 12:
            fault = "negative"  # the sum still fits: only the sign gives it away
            for x in shares:
                shares[x] = cap if b is top else shares[x]
            shares[r.choice([x for x in REGIONS if x not in shares])] = -max(1, sum(shares.values()) - cap // 2)
        else:
            fault = "over"
            if b is top:
                for x in shares:
                    shares[x] = cap
            b["limits"]["notional_cap_minor"] = max(0, min(cap, sum(shares.values()) - 1))
            b["limits"]["per_action_cap_minor"] = min(b["limits"]["per_action_cap_minor"], max(1, b["limits"]["notional_cap_minor"]))
    return bodies, fault


# ---------------------------------------------------------------- the two judges

class Tally:
    """What was allowed under one grant: everywhere, and region by region. (time, region, amount, market or merchant)"""

    def __init__(self, body: Body, kind: str) -> None:
        self.b, self.kind, self.allowed = body, kind, []  # type: ignore[var-annotated]
        self.authorizations: Counter[str] = Counter()  # card: a first authorization -> its total with increases
        shares = body["region_shares_minor"]
        self.total_share = int(sum(shares.values()))
        self.sound = min(shares.values()) >= 0 and self.total_share <= body["limits"]["notional_cap_minor"]

    def sums(self, now: int, what: str, region: str | None) -> dict[str, int]:
        since = now - self.b["limits"]["velocity"]["per_seconds"] * S
        mine = [a for a in self.allowed if region is None or a[1] == region]
        out = {"total": sum(a[2] for a in mine), "payment count": sum(a[0] > since for a in mine)}
        if self.kind == "event":
            out["market"] = sum(a[2] for a in mine if a[3] == what)
        if self.kind == "card":
            out["merchant"] = sum(a[2] for a in mine if a[3] == what and a[0] > since)
        return out

    def written(self, what: str) -> dict[str, int]:
        lim = self.b["limits"]
        out = {"total": lim["notional_cap_minor"], "payment count": lim["velocity"]["max_actions"]}
        if self.kind == "event":
            out["market"] = self.b["scope"]["order"]["market_caps_minor"][what]
        if self.kind == "card":
            out["merchant"] = lim["per_action_cap_minor"]
        return out

    def part(self, limit: int, region: str) -> int:
        share = int(self.b["region_shares_minor"].get(region, 0))
        return math.floor(Fraction(limit * share, self.total_share)) if self.total_share > 0 else 0

    def room(self, now: int, what: str, region: str, first: str | None = None) -> int:
        """The largest amount this grant has room for here and now, by the text of decision 0024. 0: none."""
        if not self.sound:
            return 0
        used, lim = self.sums(now, what, region), self.written(what)
        if used["payment count"] >= self.part(lim["payment count"], region):
            return 0
        left = [self.b["limits"]["per_action_cap_minor"], self.b["region_shares_minor"].get(region, 0) - used["total"]]
        left += [self.part(lim[k], region) - used[k] for k in ("market", "merchant") if k in lim]
        if first is not None:  # an increase: the authorization with its increases stays inside the per-payment cap
            left.append(self.b["limits"]["per_action_cap_minor"] - self.authorizations[first])
        return int(max(0, min(left)))


# ---------------------------------------------------------------- one family

DOC, _ = load_frozen()
POLICY = Policy.from_frozen(DOC)


def run_family(i: int, seed: int) -> Counter[str]:
    r = random.Random(f"{seed}:{i}")
    kind = r.choice(KINDS)
    bodies, fault = make_bodies(r, kind)
    who = ["human:h", *(f"agent:a{n}" for n in range(len(bodies)))]
    plan = [(who[n], who[n + 1], b, n - 1) for n, b in enumerate(bodies)]  # grantor, grantee, body, position of the grant above
    if len(bodies) > 1 and r.random() < 0.4:  # a second agent under the last grant's parent
        plan.append((who[-2], "agent:twin", bodies[-1], len(bodies) - 2))
    reg = Registry()
    chains: list[list[str]] = []  # for each grant, itself and every grant above it, the human's first
    tallies: dict[str, Tally] = {}
    for n, (grantor, grantee, b, up) in enumerate(plan):
        key, above_it = harness_private_key(grantor), chains[up] if up >= 0 else []
        g = load_anyway(reg, {"grantor": grantor, "grantee": grantee, "parent": above_it[-1] if above_it else None, **b, "nonce": f"rl-{i}-{n}",
                        "not_before_us": T0 - S, "expires_us": T0 + 86_400 * S}, key)
        reg.add_key(grantor, key.public_key())
        if not signature_ok(g, reg.keys[grantor]):
            raise SystemExit("a generated grant does not verify")
        chains.append([*above_it, g.grant_hash])
        tallies[chains[-1][-1]] = Tally(b, kind)
    states = {x: RegionState(x, {POLICY.version}, T0) for x in REGIONS}
    out: Counter[str] = Counter({"families": 1, f"hops_{len(bodies)}": 1, f"kind_{kind}": 1, "twins": len(plan) - len(bodies)})
    if fault:
        out[f"shares_{fault}"] += 1
    used = [x for x in REGIONS if bodies[0]["region_shares_minor"].get(x, 0)] or REGIONS[:1]
    several = sum(v > 0 for v in bodies[0]["region_shares_minor"].values()) > 1
    now, goods = T0, {"event": ["RAIN", "SNOW"], "card": ["shop-1", "shop-2"]}.get(kind, [""])
    opened: dict[tuple[int, str], list[tuple[str, str]]] = {}  # card: (holder, region) -> allowed first authorizations and their merchants

    def action(n: int | str, holder: int, amount: int, what: str, at: int, first: str | None = None) -> dict[str, Any]:
        a: dict[str, Any] = {"action_id": synthetic_action_id(f"rl-{i}-{n}"), "by": plan[holder][1], "grant": chains[holder][-1], "principal_account": "human:h",
                             "rail": "card" if kind == "card" else "order", "venue": "sim", "amount_minor": amount, "currency": "USD",
                             "client_ts_us": at, "policy_version": POLICY.version}
        if kind == "card":
            a |= {"payee": what, "merchant_category": "5942", "merchant_country": "US", "authorization_kind": "increment" if first else "initial"}
            return a | ({"original_action_id": first} if first else {})
        return a | {"side": "buy", "quantity": 1, "instrument_class": "event_contract" if kind == "event" else "us_equity"} | ({"market": what} if what else {})

    def spent_out() -> bool:
        later = now + 601 * S  # past the longest window, so only what is used up for good still denies
        for state in states.values():
            state.revocation_watermark_us = later
        return not any(check(action(f"probe-{x}-{w}", len(bodies) - 1, 1, w, later), later, states[x], reg, POLICY).allowed for x in REGIONS for w in goods)

    for n in range(MAX_ACTIONS):
        if n % 10 == 9 and spent_out():
            out["spent_out"] += 1
            break
        now += r.choice([0, 1, S, 2 * S, 7 * S])
        region = r.choice(REGIONS) if r.random() < 0.05 else r.choice(used)
        holder = len(plan) - 1 - (r.random() < 0.5 and len(plan) > len(bodies)) if r.random() < 0.7 else r.randrange(len(plan))
        above = [tallies[h] for h in chains[holder]]
        what, first = r.choice(goods), None
        if opened.get((holder, region)) and r.random() < 0.35:
            first, what = r.choice(opened[(holder, region)])
        room = min(t.room(now, what, region, first) for t in above)
        pick = r.random()
        amount = max(1, room if pick < 0.45 else room + 1 if pick < 0.6 else r.randint(1, max(1, room)) if pick < 0.85 else 1)
        if any(not t.sound for t in above) and pick < 0.7:  # nothing should pass, so try for a lot, not for the 0 that is left
            amount = min(t.b["limits"]["per_action_cap_minor"] for t in above)
        a = action(n, holder, amount, what, now, first)
        states[region].revocation_watermark_us = now  # the authority is heard, and its clock is right
        res = check(a, now, states[region], reg, POLICY)
        record(res, a, now, states[region])
        out["actions"] += 1
        if not res.allowed:
            out[f"deny_{res.reason.value}"] += 1
            if room >= amount:
                out["denied_though_every_part_had_room"] += 1
            if room == 0 and res.reason not in (ReasonCode.REGION_SHARE_EXHAUSTED, ReasonCode.VELOCITY, ReasonCode.OVER_MARKET_CAP, ReasonCode.OVER_NOTIONAL,
                                                ReasonCode.ANCESTOR_CAP_EXHAUSTED, ReasonCode.SCOPE_WIDENED):
                out["unexpected_reason"] += 1
            continue
        out["allow"] += 1
        out["increases"] += first is not None
        if room < amount:
            out["allowed_without_room"] += 1
        if kind == "card" and first is None:
            opened.setdefault((holder, region), []).append((a["action_id"], what))
        for t in above:
            t.allowed.append((now, region, amount, what))
            t.authorizations[first or a["action_id"]] += amount
            if not t.sound:
                out["allowed_under_a_grant_whose_shares_exceed_its_limit"] += 1
            out["over_authorization"] += kind == "card" and t.authorizations[first or a["action_id"]] > t.b["limits"]["per_action_cap_minor"]
            out["over_payment"] += amount > t.b["limits"]["per_action_cap_minor"]
            have, most = t.sums(now, what, None), t.written(what)
            for k in have:
                out[f"over_{k}"] += have[k] > most[k]
                out[f"exact_{k}"] += have[k] == most[k] and several and len({x[1] for x in t.allowed}) > 1
    return +out


def run_range(start: int, stop: int, seed: int, weaken: str | None) -> Counter[str]:
    # each signature was checked when its grant was made: see the module docstring
    patches = [mock.patch.object(C, "signature_ok", lambda g, k: k is not None)]
    if weaken:
        patches.append(mock.patch.object(C, *BROKEN[weaken]))
    out: Counter[str] = Counter()
    for p in patches:
        p.start()
    try:
        for i in range(start, stop):
            out.update(run_family(i, seed))
    finally:
        for p in patches:
            p.stop()
    return out


def run(families: int, seed: int = SEED, weaken: str | None = None, pool: ProcessPoolExecutor | None = None) -> Counter[str]:
    if pool is None:
        return run_range(0, families, seed, weaken)
    step = max(50, families // 64)
    out: Counter[str] = Counter()
    for part in [pool.submit(run_range, a, min(a + step, families), seed, weaken) for a in range(0, families, step)]:
        out.update(part.result())
    return out


# ---------------------------------------------------------------- what must hold

def measures(c: Counter[str]) -> dict[str, Any]:
    return {
        "over_the_total_limit": c["over_total"],
        "over_the_payment_count_in_any_window": c["over_payment count"],
        "over_a_market_limit": c["over_market"],
        "over_a_merchant_total_in_any_window": c["over_merchant"],
        "allowed_under_a_grant_whose_shares_exceed_its_limit": c["allowed_under_a_grant_whose_shares_exceed_its_limit"],
        "denied_though_every_part_had_room": c["denied_though_every_part_had_room"],
        "limits_reached_exactly_at_least_once": [k for k in OVER if c[f"exact_{k}"]],
    }


def exceeded(c: Counter[str]) -> dict[str, int]:
    """Limits broken across the regions together, by the judge that knows nothing about regions."""
    return {k: c[f"over_{k}"] for k in OVER if c[f"over_{k}"]}


def judge(c: Counter[str]) -> list[str]:
    want = EXPECTED["partition_run"]
    bad = [f"{k}: {v}, expected {want[k]}" for k, v in measures(c).items() if v != want[k]]
    if c["over_authorization"] or c["over_payment"]:
        bad.append(f"{c['over_authorization']} card authorizations and {c['over_payment']} single payments over the per-payment cap")
    if c["allowed_without_room"] or c["unexpected_reason"]:
        bad.append(f"{c['allowed_without_room']} allowed without room, {c['unexpected_reason']} denied for a reason that is not about limits")
    if not (c["spent_out"] and c["twins"] and c["increases"] and c["allow"] and c["shares_over"] and c["shares_negative"]):
        bad.append("the run did not cover what it is for")
    return bad


def cards() -> list[dict[str, Any]]:
    """R01 to R04 of the expectations: one merchant's total, over two regions."""
    def fresh(shares: dict[str, int]) -> Callable[[str, int, str], str]:
        reg, key = Registry(), harness_private_key("human:h")
        reg.add_key("human:h", key.public_key())
        h = reg.add(sign_grant({"grantor": "human:h", "grantee": "agent:a0", "parent": None, "rails": ["card"], "scope": SCOPES["card"], "nonce": "rl-card",
                                "limits": {"notional_cap_minor": 100_000, "per_action_cap_minor": 10_000, "velocity": {"max_actions": 20, "per_seconds": 3600}},
                                "region_shares_minor": shares, "not_before_us": T0 - S, "expires_us": T0 + 3600 * S}, key))
        states = {x: RegionState(x, {POLICY.version}, T0) for x in REGIONS}
        n = iter(range(1000))

        def buy(region: str, amount: int, shop: str) -> str:
            a = {"action_id": synthetic_action_id(f"rl-card-{next(n)}"), "by": "agent:a0", "grant": h, "principal_account": "human:h", "rail": "card", "venue": "sim",
                 "amount_minor": amount, "currency": "USD", "client_ts_us": T0, "policy_version": POLICY.version, "payee": shop, "merchant_category": "5942",
                 "merchant_country": "US", "authorization_kind": "initial"}
            res = check(a, T0, states[region], reg, POLICY)
            record(res, a, T0, states[region])
            return f"{res.decision.value} {res.reason.value}"
        return buy

    half = fresh({"r01": 50_000, "r02": 50_000})
    got = {"R01": [half(x, 5_000, "shop-1") for x in ("r01", "r02")], "R02": [half(x, 1, "shop-1") for x in ("r01", "r02")],
           "R03": [half(x, 5_000, "shop-2") for x in ("r01", "r02")], "R04": [fresh({"r01": 100_000})("r01", 10_000, "shop-1")]}
    return [{"id": e["id"], "what": e["what"], "got": got[e["id"]], "as_expected": got[e["id"]] == e["expect"]} for e in EXPECTED["cards"]]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--families", type=int, default=EXPECTED["partition_run"]["grants_generated"])
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--weaken", choices=sorted(BROKEN))
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--report", default="build/region-limits/report.json")
    args = ap.parse_args(argv)
    began = time.time()
    with ProcessPoolExecutor(args.workers) as pool:
        if args.weaken:
            c = run(args.families, args.seed, args.weaken, pool)
            print(f"{args.weaken}: {measures(c)}")
            return 1 if exceeded(c) else 0
        c = run(args.families, args.seed, None, pool)
        broken = [{"id": k, "what": what, "families": (f := min(args.families, 2_000)), "exceeded": (e := exceeded(run(f, args.seed, k, pool))), "caught": bool(e)}
                  for k, what in (EXPECTED["broken_checkers_must_be_caught"] | ADDED).items()]
    shop = cards()
    problems = judge(c) + [f"{x['id']}: {x['got']}" for x in shop if not x["as_expected"]] + [f"{b['id']} was not caught: {b['what']}" for b in broken if not b["caught"]]
    if args.families < EXPECTED["partition_run"]["grants_generated"]:
        problems.append("fewer families than the frozen number")
    report = {"label": EXPECTED["label"], "seed": args.seed, "regions": len(REGIONS), "families": c["families"], "measures": measures(c), "stats": dict(sorted(c.items())),
              "cards": shop, "broken": broken, "pass": not problems, "problems": problems, "seconds": round(time.time() - began, 1)}
    out = Path(args.report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1) + "\n")
    print(f"{c['families']:,} grant chains over {len(REGIONS)} SIMULATED regions, {c['actions']:,} actions, {c['allow']:,} allowed, {c['spent_out']:,} chains spent out")
    for k, v in measures(c).items():
        print(f"  {k.replace('_', ' ')}: {v}")
    print(f"card merchant cases: {sum(x['as_expected'] for x in shop)}/{len(shop)}")
    for b in broken:
        print(f"  {'caught' if b['caught'] else 'MISSED'} {b['id']} {b['what']}: {b['exceeded']}")
    print(("PASS" if not problems else "FAIL\n  " + "\n  ".join(problems)) + f"  ({report['seconds']} s)")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
