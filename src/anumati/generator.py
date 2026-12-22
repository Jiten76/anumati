"""Legitimate-traffic generator and the false-deny run (synthetic, seeded, replayable).

Run: PYTHONPATH=src python3 -m anumati.generator [--seed 2026] [--weaken deny-all|skew-1us|slo-1us]

What it emits (SPEC "The synthetic generator"): agents, delegations and actions
shaped like an equity market open overlapping a crypto volatility spike, over 40
simulated seconds. Equity orders ramp to a 50,000/s peak in simulated time at the
open, wallet spend spikes a few seconds later, event-contract orders and ACH run
underneath. Subagents are spawned in bursts. Traffic is skewed across the twelve
regions, each grant decided only in its home region. Region revocation feeds lag
by a published amount, one region's feed stalls for as long as fail-closed allows,
and a revocation storm revokes thousands of grants that have finished trading.

Every action in the corpus is legitimate by construction. The generator plans
each grant's actions first and then sizes the grant to fit them, so it never
needs the checker to decide what is allowed. About 15% of families are **edge**
families, sized so the traffic sits exactly on every limit the checker enforces:

* notional caps, ancestor caps, region shares and event-market caps spent to the
  last minor unit;
* velocity windows filled to exactly ``max_actions``;
* a per-action cap equal to the largest action;
* a first action at exactly ``not_before`` and a last action one microsecond
  before ``expires``;
* a client timestamp exactly the declared skew tolerance away from the region clock;
* a revocation issued so that it takes effect one microsecond after the family's
  last action (decision 0002: allowed);
* in the stalled region, an action at exactly ``watermark + T``.

The addendum measure is: false denies on the legitimate corpus, exactly 0. Any deny
is a bug in the checker or the generator. The run also checks that every allow is
proven (its inclusion proof verifies with the standalone verifier) and that the
simulated rail executed nothing without a proven allow receipt.

``--weaken`` moves one boundary by a microsecond and the run must then fail:
``skew-1us`` tightens the skew tolerance, ``slo-1us`` shortens T (stale view and
revoked both move), ``deny-all`` replaces the checker's answer with a deny (SPEC F12).

Synthetic: every number this produces is labeled "synthetic, generator seed N".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.canonical import canonical_bytes
from anumati.check import CheckResult, Policy, RegionState, check, record
from anumati.codes import Decision, ReasonCode
from anumati.evidence import REGIONS, close_hour
from anumati.grants import Grant, Registry, harness_private_key, sign_grant
from anumati.harness import ROOT, _receipt_body, load_frozen
from anumati.ids import derive_action_id
from anumati.receipt import seal

SCHEMA = "anumati.legit-corpus/0"
DEFAULT_SEED = 2026
START_US = int(datetime(2026, 12, 21, 14, 29, 50, tzinfo=UTC).timestamp()) * 1_000_000
DURATION_S = 40
SLOT_US = 1_000
VELOCITY_WINDOW_S = 120  # longer than the run: every action of a grant counts against it
EDGE_SHARE = 0.15
WEAKEN = ("deny-all", "skew-1us", "slo-1us")

# Rates in actions per simulated second, piecewise linear over simulated
# milliseconds: (t0_ms, t1_ms, rate at t0, rate at t1). Integers, so the profile
# itself goes into the corpus header under the canonical encoding.
PROFILE: dict[str, list[tuple[int, int, int, int]]] = {
    "equity": [(0, 10_000, 300, 300), (10_000, 10_250, 300, 50_000), (10_250, 10_500, 50_000, 50_000),
               (10_500, 11_000, 50_000, 1_000), (11_000, 40_000, 1_000, 400)],
    "wallet": [(0, 14_000, 100, 100), (14_000, 17_000, 100, 6_000), (17_000, 20_000, 6_000, 300), (20_000, 40_000, 300, 100)],
    "event": [(0, 40_000, 200, 200)],
    "ach": [(0, 40_000, 50, 50)],
}
PER_ACTION_CAP = {"equity": 10_000, "event": 10_000, "wallet": 5_000, "ach": 50_000}
RAIL_OF = {"equity": "order", "event": "order", "wallet": "wallet_spend", "ach": "ach"}
MARKETS = ("MKT-A", "MKT-B")
SCOPES: dict[str, dict[str, Any]] = {
    "equity": {"order": {"instrument_classes": ["us_equity"], "sides": ["buy", "sell"], "venues": ["sim"]}},
    "event": {"order": {"instrument_classes": ["event_contract"], "sides": ["buy", "sell"], "venues": ["sim"]}},
    "wallet": {"wallet_spend": {"assets": ["USDC"], "payee_allowlist": ["0xpayee01", "0xpayee02"], "venues": ["x402-sim"]}},
    "ach": {"ach": {"directions": ["debit", "credit"], "counterparty_classes": ["own_linked_account"], "venues": ["ach-sim"]}},
}
# Skewed traffic: region weights and feed lag (ms). Lag plus jitter stays under T.
REGION_WEIGHTS = (24, 14, 11, 9, 8, 7, 6, 6, 5, 4, 3, 3)
REGION_LAG_MS = (30, 45, 60, 80, 100, 130, 160, 200, 260, 330, 420, 600)
LAG_JITTER_MS = 300
STALL_REGION = "r07"
STALL_AT_MS = 20_000

EDGE_TAGS = ("exact_notional", "exact_ancestor_cap", "exact_region_share", "exact_market_cap", "exact_velocity",
             "exact_per_action_cap", "exact_not_before", "expires_in_1us", "exact_skew", "revoked_inside_slo",
             "watermark_at_t")


# ---------------------------------------------------------------- generation

@dataclass
class Slot:
    t_us: int
    kind: str
    leaf: int = -1  # index into Plan.leaves
    n: int = -1     # position in the corpus, set at the end
    amount: int = 0
    market: str | None = None
    skew_us: int = 0
    tags: list[str] = field(default_factory=list)


@dataclass
class Leaf:
    family: int
    principal: str
    budget: int
    slots: list[int] = field(default_factory=list)


@dataclass
class Family:
    kind: str
    human: str
    agent: str
    home: str
    edge: bool
    burst: bool
    leaves: list[int] = field(default_factory=list)
    t0_us: int = 0


@dataclass
class Plan:
    seed: int
    slots: list[Slot] = field(default_factory=list)
    leaves: list[Leaf] = field(default_factory=list)
    families: list[Family] = field(default_factory=list)


def _rate(kind: str, t_ms: int) -> float:
    for t0, t1, r0, r1 in PROFILE[kind]:
        if t0 <= t_ms < t1:
            return r0 + (r1 - r0) * (t_ms - t0) / (t1 - t0)
    return 0.0


def _arrivals(rng: random.Random) -> list[Slot]:
    out: list[Slot] = []
    for kind in PROFILE:  # fixed order: the corpus must not depend on anything but the seed
        acc = 0.0
        for s in range(DURATION_S * 1_000_000 // SLOT_US):
            acc += _rate(kind, s * SLOT_US // 1000) * SLOT_US / 1_000_000
            k = int(acc)
            acc -= k
            for _ in range(k):
                out.append(Slot(START_US + s * SLOT_US + rng.randrange(SLOT_US), kind))
    out.sort(key=lambda x: (x.t_us, x.kind))
    return out


def _new_family(plan: Plan, rng: random.Random, kind: str, t_us: int) -> Family:
    i = len(plan.families)
    fam = Family(kind=kind, human=f"human:g{plan.seed}-{i}", agent=f"agent:g{plan.seed}-{i}",
                 home=rng.choices(REGIONS, weights=REGION_WEIGHTS)[0], edge=rng.random() < EDGE_SHARE,
                 burst=rng.random() < 0.4, t0_us=t_us)
    n_leaves = rng.randint(2, 8) if fam.burst else 1
    for j in range(n_leaves):
        principal = f"{fam.agent}-sub{j}" if fam.burst else fam.agent
        fam.leaves.append(len(plan.leaves))
        plan.leaves.append(Leaf(i, principal, rng.randint(3, 12)))
    plan.families.append(fam)
    return fam


def plan_traffic(seed: int) -> Plan:
    rng = random.Random(seed)
    plan = Plan(seed)
    plan.slots = _arrivals(rng)
    current: dict[str, Family | None] = dict.fromkeys(PROFILE)
    for si, slot in enumerate(plan.slots):
        fam = current[slot.kind]
        open_leaves = [li for li in fam.leaves if len(plan.leaves[li].slots) < plan.leaves[li].budget] if fam else []
        if not open_leaves:
            fam = current[slot.kind] = _new_family(plan, rng, slot.kind, slot.t_us)
            open_leaves = list(fam.leaves)
        li = min(open_leaves, key=lambda x: len(plan.leaves[x].slots))  # round robin, so a burst trades together
        slot.leaf = li
        plan.leaves[li].slots.append(si)
    # A family that did not fill before the run ended keeps what it has.
    for leaf in plan.leaves:
        leaf.budget = len(leaf.slots)
    return plan


def _grant_body(grantor: str, grantee: str, parent: str | None, kind: str, home: str, nonce: str, *, notional: int,
                per_action: int, velocity: int, market_caps: dict[str, int] | None, not_before: int, expires: int) -> dict[str, Any]:
    scope = json.loads(json.dumps(SCOPES[kind]))
    if market_caps is not None:
        scope["order"]["market_caps_minor"] = dict(market_caps)
    return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": [RAIL_OF[kind]], "scope": scope,
            "limits": {"notional_cap_minor": notional, "per_action_cap_minor": per_action,
                       "velocity": {"max_actions": velocity, "per_seconds": VELOCITY_WINDOW_S}},
            "region_shares_minor": {home: notional}, "not_before_us": not_before, "expires_us": expires, "nonce": nonce}


def _watermarks(plan: Plan, rng: random.Random, tol_us: int, slo_us: int) -> tuple[dict[int, int], dict[str, Any]]:
    """Per action, the watermark its home region holds when deciding it. Monotone per region."""
    lag = dict(zip(REGIONS, REGION_LAG_MS, strict=False))
    by_region: dict[str, list[int]] = defaultdict(list)
    for si, s in enumerate(plan.slots):
        by_region[plan.families[plan.leaves[s.leaf].family].home].append(si)
    marks: dict[int, int] = {}
    stall_start = START_US + STALL_AT_MS * 1000
    frozen_at: int | None = None
    stall_end = 0
    for region in REGIONS:
        w = -1
        for si in by_region[region]:
            t = plan.slots[si].t_us
            if region == STALL_REGION and t >= stall_start and frozen_at is None:
                frozen_at = w  # the feed stops: the watermark holds while now catches up to it plus T
                stall_end = frozen_at + slo_us
            if region == STALL_REGION and frozen_at is not None and t <= stall_end:
                marks[si] = frozen_at
                continue
            w = max(w, t - (lag[region] + rng.randrange(LAG_JITTER_MS)) * 1000)
            marks[si] = w
    assert frozen_at is not None
    return marks, {"region": STALL_REGION, "frozen_watermark_us": frozen_at, "stall_ends_us": stall_end}


def build_corpus(seed: int = DEFAULT_SEED) -> bytes:
    """The whole corpus as canonical JSON lines. Same seed, same bytes."""
    policy_doc, _ = load_frozen()
    tol_us = policy_doc["skew_tolerance_ms"] * 1000
    slo_us = policy_doc["revocation_slo_ms"] * 1000
    plan = plan_traffic(seed)
    rng = random.Random(f"{seed}:shape")
    marks, stall = _watermarks(plan, random.Random(f"{seed}:lag"), tol_us, slo_us)

    # The stalled region gets one action at exactly watermark + T, from its own family.
    fam = _new_family(plan, rng, "equity", stall["stall_ends_us"])
    fam.home, fam.edge, fam.burst = STALL_REGION, True, False
    del plan.leaves[fam.leaves[0] + 1:]
    fam.leaves = fam.leaves[:1]
    plan.leaves[fam.leaves[0]].principal = fam.agent  # a direct grant: the agent acts itself
    edge_slot = Slot(stall["stall_ends_us"], "equity", leaf=fam.leaves[0], tags=["watermark_at_t"])
    plan.slots.append(edge_slot)
    plan.leaves[fam.leaves[0]].slots.append(len(plan.slots) - 1)
    plan.leaves[fam.leaves[0]].budget = 1
    marks[len(plan.slots) - 1] = stall["frozen_watermark_us"]

    # Amounts, markets and skew per action.
    for s in plan.slots:
        s.amount = rng.randrange(100, PER_ACTION_CAP[s.kind] + 1)
        if s.kind == "event":
            s.market = rng.choice(MARKETS)
        s.skew_us = rng.randrange(-200_000, 200_001)

    grants: list[tuple[str, Grant]] = []  # (home region, grant)
    revocations: list[tuple[int, str]] = []
    leaf_grant: dict[int, str] = {}
    root_of_family: dict[int, str] = {}
    window_nb, window_exp = START_US - 3_600_000_000, START_US + 86_400_000_000
    for fi, fam in enumerate(plan.families):
        leaves = [plan.leaves[li] for li in fam.leaves if plan.leaves[li].slots]
        if not leaves:
            continue
        P = PER_ACTION_CAP[fam.kind]

        def spend(lv: Leaf) -> int:
            return sum(plan.slots[si].amount for si in lv.slots)

        def market_spend(lv: Leaf) -> dict[str, int]:
            out = dict.fromkeys(MARKETS, 0)
            for si in lv.slots:
                out[plan.slots[si].market] += plan.slots[si].amount  # type: ignore[index]
            return out

        if fam.edge:
            for lv in leaves:
                first, last = plan.slots[lv.slots[0]], plan.slots[lv.slots[-1]]
                first.tags += ["exact_notional", "exact_region_share", "exact_velocity", "exact_per_action_cap"]
                if fam.kind == "event":
                    first.tags.append("exact_market_cap")
                if fam.burst:
                    first.tags.append("exact_ancestor_cap")
                    if first.t_us == fam.t0_us:  # the burst's spawn time is the grant's not_before
                        first.tags.append("exact_not_before")
                last.tags.append("expires_in_1us")
                mid = plan.slots[lv.slots[len(lv.slots) // 2]]
                mid.skew_us = tol_us if rng.random() < 0.5 else -tol_us
                mid.tags.append("exact_skew")

        # Leaf grants (for a direct family the leaf is the root grant itself).
        def leaf_limits(lv: Leaf) -> dict[str, Any]:
            amounts = [plan.slots[si].amount for si in lv.slots]
            last_t = plan.slots[lv.slots[-1]].t_us
            exact = fam.edge
            caps = None
            if fam.kind == "event":
                caps = market_spend(lv) if exact else dict.fromkeys(MARKETS, spend(lv) + P)
            return {"notional": spend(lv) if exact else spend(lv) + P, "per_action": max(amounts) if exact else P,
                    "velocity": len(lv.slots) if exact else len(lv.slots) + 3, "market_caps": caps,
                    "expires": last_t + 1 if exact else window_exp}

        hk = harness_private_key(fam.human)
        if not fam.burst:
            lv = leaves[0]
            lim = leaf_limits(lv)
            nb = window_nb
            body = _grant_body(fam.human, fam.agent, None, fam.kind, fam.home, f"g{seed}-{fi}-0", notional=lim["notional"],
                               per_action=lim["per_action"], velocity=lim["velocity"], market_caps=lim["market_caps"],
                               not_before=nb, expires=lim["expires"])
            g = sign_grant(body, hk)
            grants.append((fam.home, g))
            leaf_grant[fam.leaves[0]] = root_of_family[fi] = g.grant_hash
        else:
            lims = [leaf_limits(lv) for lv in leaves]
            if fam.edge:  # the parent is spent to the unit by its children together
                notional = sum(spend(lv) for lv in leaves)
                velocity = sum(len(lv.slots) for lv in leaves)
                caps = None
                if fam.kind == "event":
                    caps = {m: sum(market_spend(lv)[m] for lv in leaves) for m in MARKETS}
            else:
                notional = sum(lim["notional"] for lim in lims)
                velocity = sum(lim["velocity"] for lim in lims) + 5
                caps = dict.fromkeys(MARKETS, notional) if fam.kind == "event" else None
            root = sign_grant(_grant_body(fam.human, fam.agent, None, fam.kind, fam.home, f"g{seed}-{fi}-0", notional=notional,
                                          per_action=P, velocity=velocity, market_caps=caps, not_before=window_nb,
                                          expires=window_exp), hk)
            grants.append((fam.home, root))
            root_of_family[fi] = root.grant_hash
            ak = harness_private_key(fam.agent)
            spawn = fam.t0_us  # the burst: every subagent is granted at the family's first action
            for j, (li, lv, lim) in enumerate(zip([li for li in fam.leaves if plan.leaves[li].slots], leaves, lims, strict=False)):
                child = sign_grant(_grant_body(fam.agent, lv.principal, root.grant_hash, fam.kind, fam.home, f"g{seed}-{fi}-{j + 1}",
                                               notional=lim["notional"], per_action=lim["per_action"], velocity=lim["velocity"],
                                               market_caps=lim["market_caps"], not_before=spawn, expires=lim["expires"]), ak)
                grants.append((fam.home, child))
                leaf_grant[li] = child.grant_hash

        last_t = max(plan.slots[si].t_us for lv in leaves for si in lv.slots)
        if fam.edge and last_t < START_US + (DURATION_S - 1) * 1_000_000:
            revocations.append((last_t - policy_doc["revocation_slo_ms"] * 1000 + 1, root_of_family[fi]))
            plan.slots[max((si for lv in leaves for si in lv.slots), key=lambda si: plan.slots[si].t_us)].tags.append("revoked_inside_slo")

    # The storm: thousands of finished families revoked within two seconds.
    storm_t0 = START_US + 16_000_000
    finished = [fi for fi, fam in enumerate(plan.families) if not fam.edge and fi in root_of_family
                and max(plan.slots[si].t_us for li in fam.leaves for si in plan.leaves[li].slots) < storm_t0]
    for k, fi in enumerate(finished):
        revocations.append((storm_t0 + (k * 2_000_000) // max(len(finished), 1), root_of_family[fi]))
    revocations.sort()

    # The corpus, in time order.
    order = sorted(range(len(plan.slots)), key=lambda si: (plan.slots[si].t_us, si))
    lines: list[bytes] = []
    header = {"schema": SCHEMA, "seed": seed, "label": f"synthetic, generator seed {seed}", "start_us": START_US,
              "duration_s": DURATION_S, "profile": {k: [list(seg) for seg in v] for k, v in PROFILE.items()}, "region_weights": dict(zip(REGIONS, REGION_WEIGHTS, strict=False)),
              "region_lag_ms": dict(zip(REGIONS, REGION_LAG_MS, strict=False)), "lag_jitter_ms": LAG_JITTER_MS, "stall": stall,
              "policy_version": policy_doc["policy_version"], "actions": len(order), "grants": len(grants),
              "revocations": len(revocations), "families": len(root_of_family), "edge_share_percent": round(EDGE_SHARE * 100)}
    lines.append(canonical_bytes(header))
    for home, g in grants:
        lines.append(canonical_bytes({"type": "grant", "home": home, "body": dict(g.body), "sig": g.signature.hex()}))
    for issued, gh in revocations:
        lines.append(canonical_bytes({"type": "revoke", "issued_us": issued, "grant": gh}))
    for n, si in enumerate(order):
        s = plan.slots[si]
        fam = plan.families[plan.leaves[s.leaf].family]
        lv = plan.leaves[s.leaf]
        a: dict[str, Any] = {"action_id": derive_action_id(lv.principal, f"g{seed}-k{n}"), "by": lv.principal,
                             "grant": leaf_grant[s.leaf], "principal_account": fam.human, "rail": RAIL_OF[s.kind],
                             "amount_minor": s.amount, "policy_version": policy_doc["policy_version"],
                             "client_ts_us": s.t_us + s.skew_us}
        if s.kind in ("equity", "event"):
            a.update(venue="sim", side=rng.choice(["buy", "sell"]), quantity=1, currency="USD",
                     instrument_class="us_equity" if s.kind == "equity" else "event_contract")
            if s.kind == "event":
                a["market"] = s.market
        elif s.kind == "wallet":
            a.update(venue="x402-sim", currency="USDC", payee=rng.choice(["0xpayee01", "0xpayee02"]))
        else:
            a.update(venue="ach-sim", currency="USD", direction=rng.choice(["debit", "credit"]), payee_class="own_linked_account")
        lines.append(canonical_bytes({"type": "action", "t_us": s.t_us, "region": fam.home, "watermark_us": marks[si],
                                      "kind": s.kind, "tags": sorted(s.tags), "action": a}))
    return b"\n".join(lines) + b"\n"


# ---------------------------------------------------------------- deciding

def _policy(policy_doc: dict[str, Any], weaken: str | None) -> Policy:
    p = Policy.from_frozen(policy_doc)
    if weaken == "skew-1us":
        p = replace(p, skew_tolerance_us=p.skew_tolerance_us - 1)
    if weaken == "slo-1us":
        p = replace(p, revocation_slo_us=p.revocation_slo_us - 1)
    return p


def decide_region(corpus_path: str, region: str, weaken: str | None) -> list[str]:
    """Decide one region's actions in time order with the real check(). Returns sealed receipts as JSON."""
    policy_doc, _ = load_frozen()
    policy = _policy(policy_doc, weaken)
    reg = Registry()
    revocations: list[tuple[int, str]] = []
    actions: list[dict[str, Any]] = []
    with open(corpus_path, "rb") as f:
        next(f)
        for line in f:
            ev = json.loads(line)
            if ev["type"] == "grant" and ev["home"] == region:
                body = ev["body"]
                for p in (body["grantor"], body["grantee"]):
                    if p not in reg.keys:
                        reg.add_key(p, harness_private_key(p).public_key())
                reg.add(Grant(body=body, signature=bytes.fromhex(ev["sig"])))
            elif ev["type"] == "revoke":
                revocations.append((ev["issued_us"], ev["grant"]))
            elif ev["type"] == "action" and ev["region"] == region:
                actions.append(ev)
    state = RegionState(region=region, policy_versions={policy_doc["policy_version"]}, revocation_watermark_us=-1)
    out: list[str] = []
    ri = 0
    for ev in actions:
        now = ev["t_us"]
        state.revocation_watermark_us = ev["watermark_us"]
        while ri < len(revocations) and revocations[ri][0] <= state.revocation_watermark_us:
            state.revocations[revocations[ri][1]] = revocations[ri][0]
            ri += 1
        a = ev["action"]
        res = check(a, now, state, reg, policy)
        if weaken == "deny-all":
            res = CheckResult(Decision.DENY, ReasonCode.OVER_NOTIONAL, res.chain, "weakened: checker patched to deny")
        receipt = seal(_receipt_body(a, res, now, state, policy_doc))
        record(res, a, now, state)
        out.append(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return out


def tightness(events: list[dict[str, Any]]) -> list[str]:
    """Check every edge tag against the grant bodies, by arithmetic, without check().

    An action tagged ``exact_notional`` must belong to a leaf grant whose notional
    cap equals the sum of every action under it, and so on for each tag. This is
    what makes "sits exactly on the limit" a checked statement, not a label.
    """
    bodies: dict[str, dict[str, Any]] = {}
    for e in events:
        if e["type"] == "grant":
            g = Grant(body=e["body"], signature=b"")
            bodies[g.grant_hash] = e["body"]
    acts = [e for e in events if e["type"] == "action"]
    under: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in acts:
        h: str | None = e["action"]["grant"]
        while h is not None:
            under[h].append(e)
            h = bodies[h]["parent"]
    revoked = {e["grant"]: e["issued_us"] for e in events if e["type"] == "revoke"}
    policy_doc, _ = load_frozen()
    tol, slo = policy_doc["skew_tolerance_ms"] * 1000, policy_doc["revocation_slo_ms"] * 1000
    problems: list[str] = []

    def spent(h: str) -> int:
        return sum(x["action"]["amount_minor"] for x in under[h])

    for e in acts:
        leaf = e["action"]["grant"]
        b = bodies[leaf]
        parent = b["parent"]
        root = leaf if parent is None else parent
        for tag in e["tags"]:
            checks: dict[str, Callable[[], bool]] = {
                "exact_notional": lambda: b["limits"]["notional_cap_minor"] == spent(leaf),
                "exact_region_share": lambda: b["region_shares_minor"][e["region"]] == spent(leaf),
                "exact_velocity": lambda: b["limits"]["velocity"]["max_actions"] == len(under[leaf]),
                "exact_per_action_cap": lambda: b["limits"]["per_action_cap_minor"] == max(x["action"]["amount_minor"] for x in under[leaf]),
                "exact_market_cap": lambda: all(cap == sum(x["action"]["amount_minor"] for x in under[leaf] if x["action"].get("market") == m)
                                                for m, cap in b["scope"]["order"]["market_caps_minor"].items()),
                "exact_ancestor_cap": lambda: parent is not None and bodies[parent]["limits"]["notional_cap_minor"] == spent(parent),
                "exact_not_before": lambda: b["not_before_us"] == e["t_us"],
                "expires_in_1us": lambda: b["expires_us"] == e["t_us"] + 1,
                "exact_skew": lambda: abs(e["action"]["client_ts_us"] - e["t_us"]) == tol,
                "revoked_inside_slo": lambda: revoked.get(root) is not None and revoked[root] + slo == e["t_us"] + 1,
                "watermark_at_t": lambda: e["watermark_us"] == e["t_us"] - slo,
            }
            ok = checks[tag]()
            if not ok:
                problems.append(f"{tag} does not hold for action {e['action']['action_id'][:12]}")
    return problems


class _Lazy(Sequence):  # type: ignore[type-arg]
    def __init__(self, items: list[str]) -> None:
        self.items = items

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, i: Any) -> Any:
        return json.loads(self.items[i])


def run(seed: int = DEFAULT_SEED, weaken: str | None = None, out_dir: Path | None = None, workers: int | None = None,
        verify_proofs: bool = True) -> dict[str, Any]:
    out_dir = out_dir or ROOT / "build" / "legit"
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    corpus = build_corpus(seed)
    corpus_path = out_dir / "corpus.jsonl"
    corpus_path.write_bytes(corpus)
    t_gen = time.monotonic() - t0

    events = [json.loads(x) for x in corpus.splitlines()[1:]]
    header = json.loads(corpus.split(b"\n", 1)[0])
    action_events = [e for e in events if e["type"] == "action"]
    tags: Counter[str] = Counter(t for e in action_events for t in e["tags"])
    per_region: Counter[str] = Counter(e["region"] for e in action_events)
    buckets: Counter[int] = Counter((e["t_us"] - START_US) // 10_000 for e in action_events)

    tight_problems = tightness(events)

    workers = workers if workers is not None else min(len(REGIONS), os.cpu_count() or 1)
    t1 = time.monotonic()
    by_region: dict[str, list[str]] = {}
    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for region, rs in zip(REGIONS, ex.map(decide_region, [str(corpus_path)] * 12, REGIONS, [weaken] * 12), strict=False):
                by_region[region] = rs
    else:
        for region in REGIONS:
            by_region[region] = decide_region(str(corpus_path), region, weaken)
    t_decide = time.monotonic() - t1

    receipts = [r for region in REGIONS for r in by_region[region]]
    receipts.sort(key=lambda r: (json.loads(r)["decided_at"]["t_us"]))  # stable: keeps each region's order
    decisions = [json.loads(r) for r in receipts]
    denies = [d for d in decisions if d["decision"] != "allow"]
    deny_reasons = Counter(d["reason_code"] for d in denies)

    # The simulated rail executes only what the gateway forwards: allows.
    rail_log = [d["action"]["action_id"] for d in decisions if d["decision"] == "allow"]

    proven_allow: set[str] = set()
    proofs_failed = 0
    t2 = time.monotonic()
    if verify_proofs:
        from anumati.canary import _verify_chunk  # the standalone verifier, loaded from its file
        hour_start = START_US // 1_000_000 - (START_US // 1_000_000) % 3600
        closed = close_hour(_Lazy(receipts), hour_start, check_leaves=False)

        def batches() -> Iterator[list[tuple[int, dict[str, Any]]]]:
            b: list[tuple[int, dict[str, Any]]] = []
            for pos, proof in closed.proofs():
                b.append((pos, proof))
                if len(b) == 2000:
                    yield b
                    b = []
            if b:
                yield b

        parts: list[list[tuple[int, bool, str, str, str]]] = []
        if workers > 1:  # bounded in flight, so the proofs are never all held at once
            with ProcessPoolExecutor(max_workers=workers) as ex:
                pending: deque[Any] = deque()
                for b in batches():
                    pending.append(ex.submit(_verify_chunk, b))
                    if len(pending) >= 2 * workers:
                        parts.append(pending.popleft().result())
                while pending:
                    parts.append(pending.popleft().result())
        else:
            parts = [_verify_chunk(b) for b in batches()]
        for part in parts:
            for _pos, ok, _rid, _dec, _rc in part:
                if not ok:
                    proofs_failed += 1
        # Map proven receipts back to action ids.
        ok_ids = {rid for part in parts for _p, ok, rid, dec, _rc in part if ok and dec == "allow"}
        proven_allow = {d["action"]["action_id"] for d in decisions if d["receipt_id"] in ok_ids}
    t_proofs = time.monotonic() - t2
    executed_without_proven_allow = sum(1 for aid in rail_log if aid not in proven_allow) if verify_proofs else None

    missing_tags = [t for t in EDGE_TAGS if tags[t] == 0]
    receipts_digest = hashlib.sha256("\n".join(json.loads(r)["receipt_id"] for r in receipts).encode()).hexdigest()
    ok = (not denies and not missing_tags and not tight_problems and proofs_failed == 0 and (executed_without_proven_allow == 0 if verify_proofs else True)
          and len(decisions) == len(action_events))
    report = {
        "schema": "anumati.legit-report/0",
        "label": header["label"],
        "seed": seed,
        "weaken": weaken,
        "corpus_sha256": hashlib.sha256(corpus).hexdigest(),
        "corpus_bytes": len(corpus),
        "receipts_digest": receipts_digest,
        "actions": len(action_events),
        "grants": header["grants"],
        "families": header["families"],
        "revocations": header["revocations"],
        "peak_simulated_rate_per_s": max(buckets.values()) * 100,
        "peak_bucket_ms": 10,
        "per_region": dict(sorted(per_region.items())),
        "edge_tags": {t: tags[t] for t in EDGE_TAGS},
        "edge_actions": sum(1 for e in action_events if e["tags"]),
        "missing_edge_tags": missing_tags,
        "edge_tags_not_exact": len(tight_problems),
        "first_edge_problems": tight_problems[:5],
        "allows": len(decisions) - len(denies),
        "false_denies": len(denies),
        "false_deny_reasons": dict(sorted(deny_reasons.items())),
        "first_false_denies": [{"action_id": d["action"]["action_id"], "reason": d["reason_code"], "region": d["region"]} for d in denies[:5]],
        "proofs_verified": len(receipts) - proofs_failed if verify_proofs else None,
        "proofs_failed": proofs_failed if verify_proofs else None,
        "rail_executed": len(rail_log),
        "executed_without_proven_allow": executed_without_proven_allow,
        "seconds": {"generate": round(t_gen, 2), "decide": round(t_decide, 2), "proofs": round(t_proofs, 2)},
        "pass": ok,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--weaken", choices=WEAKEN)
    ap.add_argument("--workers", type=int)
    ap.add_argument("--report", default=str(ROOT / "build" / "legit" / "report.json"))
    args = ap.parse_args(argv)
    rep = run(args.seed, args.weaken, workers=args.workers)
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    print(f"{rep['label']}: {rep['actions']:,} actions, {rep['grants']:,} grants, {rep['revocations']:,} revocations, "
          f"peak {rep['peak_simulated_rate_per_s']:,}/s simulated (10 ms buckets)")
    print(f"edge actions {rep['edge_actions']:,}: " + ", ".join(f"{k} {v:,}" for k, v in rep["edge_tags"].items()))
    print(f"allows {rep['allows']:,}; false denies {rep['false_denies']:,} {rep['false_deny_reasons'] or ''}")
    print(f"proofs verified {rep['proofs_verified']:,}, failed {rep['proofs_failed']}; "
          f"rail executed {rep['rail_executed']:,}, without a proven allow {rep['executed_without_proven_allow']}")
    print(f"corpus sha256 {rep['corpus_sha256']}; receipts digest {rep['receipts_digest']}")
    print(f"edge tags checked against the grant bodies: {sum(rep['edge_tags'].values()):,}, not exact {rep['edge_tags_not_exact']}")
    if rep["missing_edge_tags"]:
        print(f"note: edge classes never generated: {rep['missing_edge_tags']}")
    print(f"seconds {rep['seconds']}")
    print("PASS" if rep["pass"] else "FAIL")
    return 0 if rep["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
