"""Attenuation properties over generated delegation chains (SPEC A2, A7; addendum target 100,000 chains).

Run: PYTHONPATH=src python3 tools/attenuation.py [--chains N] [--workers W]

Each chain is a human root grant followed by 0 to 5 more hops (an optional
platform intermediary, then agents). Most hops are random narrowings of their
parent; about 30% of chains carry exactly one deliberate widening at a random
hop, drawn from fourteen kinds. Each chain gets one random action, decided by the
real checker against fresh region state.

Properties:

P1  No amplification. If the checker allows, every hop's grant, the human's
    root included, admits the action on its own (independent oracle below).
P2  Widenings are refused. A chain carrying a widening is denied scope_widened.
P3  The field rule is sound. For every parent/child hop that the checker's
    field rule (anumati.scope.widenings) accepts, a semantic oracle finds no
    action, time, region, total spend or action count the child allows that
    the parent does not. Checked for every adjacent hop and for leaf vs root.
P4  No false denials. A chain with no widening is allowed exactly when every
    hop admits the action; when it is denied, the reason is never one of the
    chain-structure reasons.

The oracles here are written from the SPEC text, not from the checker: this file
does not import anumati.check internals or anumati.scope for any verdict. The
field rule is only called as the thing under test in P3.

Conservative cases (the field rule flags a widening the semantic oracle cannot
turn into an extra action, such as a shorter velocity window whose cadence still
fits the parent's count) are counted and reported, not hidden. The SPEC chooses
the field-by-field rule (A2, A7), so these are denials by design.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from anumati.check import Policy, RegionState, check
from anumati.codes import Decision, ReasonCode
from anumati.grants import Registry, harness_private_key
from anumati.harness import iso_to_us, load_anyway, load_frozen
from anumati.ids import synthetic_action_id
from anumati.scope import widenings  # the field rule: system under test in P3 only

NOW = iso_to_us("2026-12-20T17:00:00.000Z")
S = 1_000_000
REGIONS = [f"r{i:02d}" for i in range(1, 13)]
LISTS = {
    "order": {"venues": ["venue-a", "venue-b", "venue-c", "venue-d"], "instrument_classes": ["us_equity", "event_contract"], "sides": ["buy", "sell"]},
    "wallet_spend": {"venues": ["venue-w1", "venue-w2"], "assets": ["USDC", "EURC"], "payee_allowlist": ["0xp1", "0xp2", "0xp3", "0xp4"]},
    "ach": {"venues": ["venue-ach"], "directions": ["debit", "credit"], "counterparty_classes": ["own_linked_account", "third_party"]},
}
MARKETS = ["MKT-1", "MKT-2", "MKT-3"]
PAYEES = ["acct-1", "acct-2", "acct-3"]
MAY_BE_MISSING = {"order": ("instruments", MARKETS), "ach": ("payee_allowlist", PAYEES)}  # decision 0025: without the list, any is allowed
WINDOWS = [1, 60, 600, 3600, 86400]
STRUCTURE_REASONS = {ReasonCode.SCOPE_WIDENED, ReasonCode.CHAIN_BROKEN, ReasonCode.BAD_SIGNATURE, ReasonCode.NON_HUMAN_ROOT,
                     ReasonCode.MISSING_DELEGATION, ReasonCode.WRONG_PRINCIPAL, ReasonCode.REPLAYED, ReasonCode.CLOCK_SKEW,
                     ReasonCode.POLICY_VERSION_MISMATCH, ReasonCode.STALE_REVOCATION_VIEW, ReasonCode.REVOKED}
MUTATIONS = ["add_rail", "add_list_value", "raise_per_action", "raise_notional", "raise_max_actions", "shorten_window",
             "raise_region_share", "add_region", "add_market_cap", "raise_market_cap", "earlier_start", "later_end", "drop_list", "change_currency"]


# ---------------------------------------------------------------- generator

def _subset(r: random.Random, xs: list[str], nonempty: bool = True) -> list[str]:
    out = [x for x in xs if r.random() < 0.6]
    if nonempty and not out:
        out = [r.choice(xs)]
    return sorted(out)


def _fit(r: random.Random, g: dict[str, Any]) -> dict[str, Any]:
    """Shares scaled down to fit the grant's own limit, but for about 3% left as they fell: decision 0024 denies those."""
    shares, cap = g["region_shares_minor"], g["limits"]["notional_cap_minor"]
    total = sum(shares.values())
    if total > cap and r.random() < 0.97:
        g["region_shares_minor"] = {k: v * cap // total for k, v in shares.items()}
    return g


def _tidy(sc: dict[str, Any]) -> dict[str, Any]:
    """Market caps only beside event contracts: anywhere else signing refuses them (decision 0025)."""
    if "event_contract" not in sc.get("instrument_classes", []):
        sc.pop("market_caps_minor", None)
    return sc


def _paid_in(g: dict[str, Any], rail: str) -> list[str]:
    """What orders and bank transfers are counted in, from the text of decision 0025: US dollars unless the grant says otherwise."""
    return g["scope"].get(rail, {}).get("currencies", ["USD"])


def root_grant(r: random.Random) -> dict[str, Any]:
    # one currency under one limit (decision 0025): a wallet grant in one asset, or orders and bank transfers in one currency
    rails = ["wallet_spend"] if r.random() < 0.3 else _subset(r, ["order", "ach"])
    unit = "USD" if r.random() < 0.7 else "EUR"
    scope: dict[str, Any] = {}
    for rail in rails:
        sc = {k: _subset(r, v) for k, v in LISTS[rail].items() if r.random() < 0.95}
        if rail == "order" and r.random() < 0.7:
            sc["market_caps_minor"] = {m: r.randint(1, 20_000) for m in _subset(r, MARKETS)}
        if sc.get("assets"):
            sc["assets"] = sc["assets"][:1]
        if rail in MAY_BE_MISSING:
            key, values = MAY_BE_MISSING[rail]
            if r.random() < 0.4:
                sc[key] = _subset(r, values)
            if unit != "USD" or r.random() < 0.3:
                sc["currencies"] = [unit]
        scope[rail] = _tidy(sc)
    for rail in LISTS:
        if rail not in rails and r.random() < 0.2:  # scope for a rail not granted (as in F29): grants nothing
            scope[rail] = {k: _subset(r, v) for k, v in LISTS[rail].items()} | ({"currencies": [unit]} if rail in MAY_BE_MISSING else {})
    nb = NOW - r.randint(0, 7200) * S if r.random() < 0.9 else NOW + r.randint(1, 600) * S
    ex = NOW + r.randint(1, 7200) * S if r.random() < 0.9 else NOW - r.randint(0, 600) * S
    return _fit(r, {
        "rails": rails,
        "scope": scope,
        "limits": {"notional_cap_minor": r.randint(1, 50_000), "per_action_cap_minor": r.randint(1, 20_000),
                   "velocity": {"max_actions": r.choice([0] + list(range(1, 31))) if r.random() < 0.05 else r.randint(1, 30), "per_seconds": r.choice(WINDOWS)}},
        "region_shares_minor": {reg: r.randint(0, 50_000) for reg in r.sample(REGIONS, r.randint(1, 5))},
        "not_before_us": nb,
        "expires_us": ex,
    })


def narrow(r: random.Random, p: dict[str, Any]) -> dict[str, Any]:
    """A field-by-field narrowing of ``p`` (each field kept, shrunk or dropped)."""
    keep = lambda: r.random() < 0.6  # noqa: E731  often keep a field as is
    shrink = lambda v: r.randint(v * 3 // 4, v)  # noqa: E731  shrink, but stay usable
    rails = list(p["rails"]) if keep() else [x for x in p["rails"] if r.random() < 0.85]
    scope: dict[str, Any] = {}
    for rail in sorted(p["scope"]):
        if rail not in rails and r.random() < 0.5:
            continue  # a dropped rail's scope may stay behind; it grants nothing without the rail
        psc = p["scope"][rail]
        sc: dict[str, Any] = {}
        for k, v in psc.items():
            if k == "market_caps_minor":
                # decision 0005: caps are the markets the agent may trade; dropping one narrows
                sc[k] = {m: (c if keep() else shrink(c)) for m, c in v.items() if r.random() < 0.85}
            elif k == "currencies":
                sc[k] = list(v)
            elif r.random() < 0.97 or k in MAY_BE_MISSING.get(rail, ()):
                sc[k] = list(v) if keep() or len(v) < 2 else [x for x in v if r.random() < 0.8] or [v[0]]
        if rail in MAY_BE_MISSING and sc:
            key, values = MAY_BE_MISSING[rail]
            if key not in sc and r.random() < 0.15:
                sc[key] = _subset(r, values)  # a list the parent does not have narrows
            if _paid_in(p, rail) == ["USD"] and r.random() < 0.2:
                sc.pop("currencies", None) if "currencies" in sc else sc.update(currencies=["USD"])  # says the same thing
        scope[rail] = _tidy(sc)
    pl = p["limits"]
    shares = {reg: (v if keep() else shrink(v)) for reg, v in p["region_shares_minor"].items() if r.random() < 0.95}
    return _fit(r, {
        "rails": sorted(rails),
        "scope": scope,
        "limits": {"notional_cap_minor": pl["notional_cap_minor"] if keep() else shrink(pl["notional_cap_minor"]),
                   "per_action_cap_minor": pl["per_action_cap_minor"] if keep() else shrink(pl["per_action_cap_minor"]),
                   "velocity": {"max_actions": pl["velocity"]["max_actions"] if keep() else shrink(pl["velocity"]["max_actions"]),
                                "per_seconds": pl["velocity"]["per_seconds"] if keep() else r.choice([w for w in WINDOWS if w >= pl["velocity"]["per_seconds"]])}},
        "region_shares_minor": shares,
        "not_before_us": p["not_before_us"] + (0 if keep() else r.randint(0, 600) * S),
        "expires_us": p["expires_us"] - (0 if keep() else r.randint(0, 600) * S),
    })


def widen(r: random.Random, c: dict[str, Any], p: dict[str, Any]) -> str | None:
    """Apply one widening to child ``c`` relative to parent ``p``. Returns its kind, or None if none applies."""
    kinds = list(MUTATIONS)
    r.shuffle(kinds)
    for kind in kinds:
        if kind == "add_rail":
            extra = [x for x in MAY_BE_MISSING if x not in p["rails"]] if "wallet_spend" not in p["rails"] and p["rails"] else []
            if extra:
                rail = r.choice(extra)
                c["rails"] = sorted(set(c["rails"]) | {rail})
                left = p["scope"].get(rail)
                if left and r.random() < 0.5:
                    c["scope"][rail] = copy.deepcopy(left)  # only the rails check can see this one
                else:
                    c["scope"][rail] = {k: _subset(r, v) for k, v in LISTS[rail].items()}
                c["scope"][rail]["currencies"] = _paid_in(p, p["rails"][0])
                return kind
        elif kind == "add_list_value":
            held = lambda rail: p["scope"].get(rail, {})  # noqa: E731
            opts = [(rail, k, x) for rail in c["rails"] for k, v in LISTS[rail].items() for x in v if x not in held(rail).get(k, [])]
            opts += [(rail, k, x) for rail in c["rails"] if rail in MAY_BE_MISSING for k, v in [MAY_BE_MISSING[rail]] if k in held(rail) for x in v if x not in held(rail)[k]]
            if opts:
                rail, k, x = r.choice(opts)
                c["scope"].setdefault(rail, {}).setdefault(k, [])
                c["scope"][rail][k] = [x] if k == "assets" else sorted(set(c["scope"][rail][k]) | {x})  # another asset, never two under one limit
                if rail in MAY_BE_MISSING and _paid_in(p, rail) != ["USD"]:
                    c["scope"][rail]["currencies"] = _paid_in(p, rail)
                return kind
        elif kind == "raise_per_action":
            c["limits"]["per_action_cap_minor"] = p["limits"]["per_action_cap_minor"] + r.randint(1, 5000)
            return kind
        elif kind == "raise_notional":
            c["limits"]["notional_cap_minor"] = p["limits"]["notional_cap_minor"] + r.randint(1, 5000)
            return kind
        elif kind == "raise_max_actions":
            c["limits"]["velocity"]["max_actions"] = p["limits"]["velocity"]["max_actions"] + r.randint(1, 5)
            return kind
        elif kind == "shorten_window":
            shorter = [w for w in WINDOWS if w < p["limits"]["velocity"]["per_seconds"]]
            if shorter:
                c["limits"]["velocity"]["per_seconds"] = r.choice(shorter)
                return kind
        elif kind == "raise_region_share":
            if p["region_shares_minor"]:
                reg = r.choice(sorted(p["region_shares_minor"]))
                c["region_shares_minor"][reg] = p["region_shares_minor"][reg] + r.randint(1, 5000)
                return kind
        elif kind == "add_region":
            extra = [x for x in REGIONS if x not in p["region_shares_minor"]]
            if extra:
                c["region_shares_minor"][r.choice(extra)] = r.randint(1, 5000)
                return kind
        elif kind == "add_market_cap":  # a market the parent does not let the agent trade
            if "order" in c["rails"] and "event_contract" in c["scope"].get("order", {}).get("instrument_classes", []):
                pcaps = p["scope"].get("order", {}).get("market_caps_minor", {})
                extra = [m for m in MARKETS if m not in pcaps]
                if extra:
                    c["scope"].setdefault("order", {}).setdefault("market_caps_minor", {})[r.choice(extra)] = r.randint(1, 20_000)
                    return kind
        elif kind == "raise_market_cap":
            if "order" in c["rails"] and "event_contract" in c["scope"].get("order", {}).get("instrument_classes", []):
                pcaps = p["scope"].get("order", {}).get("market_caps_minor", {})
                if pcaps:
                    m = r.choice(sorted(pcaps))
                    c["scope"].setdefault("order", {}).setdefault("market_caps_minor", {})[m] = pcaps[m] + r.randint(1, 5000)
                    return kind
        elif kind == "earlier_start":
            c["not_before_us"] = p["not_before_us"] - r.randint(1, 3600) * S
            return kind
        elif kind == "later_end":
            c["expires_us"] = p["expires_us"] + r.randint(1, 3600) * S
            return kind
        elif kind == "drop_list":
            opts = [(rail, MAY_BE_MISSING[rail][0]) for rail in c["rails"] if rail in MAY_BE_MISSING and MAY_BE_MISSING[rail][0] in p["scope"].get(rail, {}) and len(c["scope"].get(rail, {})) > 1]
            if opts:
                rail, k = r.choice(opts)
                c["scope"][rail].pop(k, None)
                return kind
        elif kind == "change_currency":
            paid = [rail for rail in c["rails"] if rail in MAY_BE_MISSING and c["scope"].get(rail)]
            if paid:
                other = "EUR" if _paid_in(p, paid[0]) == ["USD"] else "USD"
                for rail in paid:
                    c["scope"][rail]["currencies"] = [other]
                return kind
    return None


def make_chain(r: random.Random) -> tuple[list[dict[str, Any]], list[str], int | None, str | None]:
    """(grant bodies root first, principals, widened hop index, widening kind)."""
    depth = r.randint(1, 6)
    bodies = [root_grant(r)]
    for _ in range(depth - 1):
        bodies.append(narrow(r, bodies[-1]))
    hop, kind = None, None
    if depth > 1 and r.random() < 0.3:
        hop = r.randint(1, depth - 1)
        kind = widen(r, bodies[hop], bodies[hop - 1])
        if kind is None:
            hop = None
    principals = ["human:h"]
    for i in range(1, depth + 1):
        principals.append("platform:p" if i == 1 and depth > 1 and r.random() < 0.3 else f"agent:a{i}")
    return bodies, principals, hop, kind


def make_action(r: random.Random, leaf: dict[str, Any]) -> tuple[dict[str, Any], str]:
    from_leaf = r.random() < 0.7 and leaf["rails"]
    rail = r.choice(leaf["rails"]) if from_leaf else r.choice(list(LISTS))
    sc = leaf["scope"].get(rail, {}) if from_leaf else {}
    pick = lambda k: r.choice(sc[k]) if sc.get(k) and r.random() < 0.85 else r.choice(LISTS[rail][k])  # noqa: E731
    a: dict[str, Any] = {"rail": rail, "venue": pick("venues"), "currency": "USD"}
    if rail in MAY_BE_MISSING:
        a["currency"] = _paid_in(leaf, rail)[0] if r.random() < 0.9 else r.choice(["USD", "EUR"])
    if rail == "order":
        a["instrument_class"], a["side"], a["quantity"] = pick("instrument_classes"), pick("sides"), 1
        if r.random() < 0.6:
            caps = sc.get("market_caps_minor", {})
            a["market"] = r.choice(sorted(caps)) if caps and r.random() < 0.7 else r.choice(sc.get("instruments") or MARKETS)
    elif rail == "wallet_spend":
        a["currency"], a["payee"] = pick("assets"), pick("payee_allowlist")
    else:
        a["direction"], a["payee_class"] = pick("directions"), pick("counterparty_classes")
        if r.random() < 0.8:
            a["payee"] = r.choice(sc.get("payee_allowlist") or PAYEES) if r.random() < 0.8 else r.choice(PAYEES)
    lim = max(1, min(leaf["limits"]["per_action_cap_minor"], leaf["limits"]["notional_cap_minor"]))
    a["amount_minor"] = r.randint(1, lim) if r.random() < 0.75 else r.randint(1, lim * 2 + 10)
    regs = [k for k, v in leaf["region_shares_minor"].items() if v > 0]
    region = r.choice(regs) if regs and r.random() < 0.85 else r.choice(REGIONS)
    return a, region


# ---------------------------------------------------------------- oracles (from the SPEC text)

def _part(limit: int, g: dict[str, Any], region: str) -> int:
    """Decision 0024, from its text: the region's part of a limit, by its share of the money, rounded down."""
    total = sum(g["region_shares_minor"].values())
    return limit * g["region_shares_minor"].get(region, 0) // total if total else 0


def admits(g: dict[str, Any], a: dict[str, Any], region: str, t: int) -> bool:
    """Does this one grant, alone and with nothing spent yet, allow this action at time t in this region?"""
    if not as_written(g, a, region, t):
        return False
    if sum(g["region_shares_minor"].values()) > g["limits"]["notional_cap_minor"]:
        return False
    if _part(g["limits"]["velocity"]["max_actions"], g, region) < 1:
        return False
    event = a["rail"] == "order" and a.get("instrument_class") == "event_contract"
    return not event or a["amount_minor"] <= _part(g["scope"]["order"]["market_caps_minor"][a["market"]], g, region)


def as_written(g: dict[str, Any], a: dict[str, Any], region: str, t: int) -> bool:
    """The same, reading each limit as the grant states it, before it is divided between regions.

    P3 compares grants this way: narrowing is about what a grant claims. How a claim
    is divided is applied to every hop at decision time, and P1 and P4 test that.
    """
    if not g["not_before_us"] <= t < g["expires_us"]:
        return False
    if a["rail"] not in g["rails"]:
        return False
    sc = g["scope"].get(a["rail"], {})
    granted = lambda k, v: v in sc.get(k, [])  # noqa: E731  a missing list grants nothing
    if not granted("venues", a["venue"]):
        return False
    if a["rail"] == "order" and not (granted("instrument_classes", a.get("instrument_class")) and granted("sides", a.get("side"))):
        return False
    if a["rail"] == "order" and "instruments" in sc and a.get("market") not in sc["instruments"]:
        return False  # decision 0025: a list, when there is one, is the whole list
    if a["rail"] == "ach" and "payee_allowlist" in sc and a.get("payee") not in sc["payee_allowlist"]:
        return False
    if a["rail"] in MAY_BE_MISSING and a["currency"] not in _paid_in(g, a["rail"]):
        return False
    if a["rail"] == "order" and a.get("instrument_class") == "event_contract" and a.get("market") not in sc.get("market_caps_minor", {}):
        return False  # A6: an event-contract order names a market this grant caps
    if a["rail"] == "wallet_spend" and not (granted("assets", a["currency"]) and granted("payee_allowlist", a.get("payee"))):
        return False
    if a["rail"] == "ach" and not (granted("directions", a.get("direction")) and granted("counterparty_classes", a.get("payee_class"))):
        return False
    amt = a["amount_minor"]
    lim = g["limits"]
    if amt > lim["per_action_cap_minor"] or amt > lim["notional_cap_minor"] or amt > g["region_shares_minor"].get(region, 0):
        return False
    if lim["velocity"]["max_actions"] < 1:
        return False
    event = a["rail"] == "order" and a.get("instrument_class") == "event_contract"
    cap = sc.get("market_caps_minor", {}).get(a.get("market")) if event else None  # caps are for event contracts (A6)
    return cap is None or amt <= cap


def _contexts(g: dict[str, Any]) -> list[tuple[str, tuple[str, ...], str | None]]:
    """Every (rail, list values, market or bank payee) the grant could admit. For orders and bank transfers the last value is the currency."""
    out = []
    for rail in g["rails"]:
        sc = g["scope"].get(rail, {})
        keys = list(LISTS[rail])
        vals = [sc.get(k, []) for k in keys] + ([_paid_in(g, rail)] if rail in MAY_BE_MISSING else [])
        if any(not v for v in vals):
            continue
        combos: list[tuple[str, ...]] = [()]
        for v in vals:
            combos = [c + (x,) for c in combos for x in v]
        markets: list[str | None] = [None]
        if rail in MAY_BE_MISSING:
            key, values = MAY_BE_MISSING[rail]
            markets = list(sc[key]) if key in sc else [None, *values, "other"]
        out += [(rail, c, m) for c in combos for m in markets]
    return out


def _action(rail: str, combo: tuple[str, ...], market: str | None, amount: int) -> dict[str, Any]:
    a: dict[str, Any] = {"currency": "USD"} | dict(zip(["venue", *list(LISTS[rail])[1:], "currency"], combo, strict=False))
    a["rail"], a["amount_minor"] = rail, amount
    if rail == "order":
        a["instrument_class"], a["side"] = a.pop("instrument_classes"), a.pop("sides")
        if market is not None:
            a["market"] = market
    elif rail == "wallet_spend":
        a["currency"], a["payee"] = a.pop("assets"), a.pop("payee_allowlist")
    else:
        a["direction"], a["payee_class"] = a.pop("directions"), a.pop("counterparty_classes")
        if market is not None:
            a["payee"] = market
    return a


def _cap(g: dict[str, Any], rail: str, combo: tuple[str, ...], market: str | None) -> int | None:
    """The market cap that binds, if any: event-contract orders only (A6). An event
    contract in a market this grant does not cap, or naming no market, may not trade: 0."""
    if rail != "order" or combo[1] != "event_contract":
        return None
    if market is None:
        return 0
    return g["scope"].get(rail, {}).get("market_caps_minor", {}).get(market, 0)


def _max_single(g: dict[str, Any], rail: str, combo: tuple[str, ...], market: str | None, region: str) -> int:
    lim = g["limits"]
    m = min(lim["per_action_cap_minor"], lim["notional_cap_minor"], g["region_shares_minor"].get(region, 0))
    cap = _cap(g, rail, combo, market)
    return m if cap is None else min(m, cap)


def _total(g: dict[str, Any], rail: str, combo: tuple[str, ...], market: str | None, regions: list[str]) -> int:
    t = min(g["limits"]["notional_cap_minor"], sum(g["region_shares_minor"].get(x, 0) for x in regions))
    cap = _cap(g, rail, combo, market)
    return t if cap is None else min(t, cap)


def _count_in(window_s: int, max_actions: int, per_seconds: int, horizon_s: int) -> int:
    """Most actions a velocity rule allows inside any span of ``window_s`` (greedy bursts), within its validity."""
    span = min(window_s, horizon_s)
    if max_actions < 1 or span <= 0:
        return 0
    bursts, t = 0, 0
    while t < span * S:
        bursts += 1
        t += per_seconds * S + 1  # the next burst must clear the strict (t - per_seconds, t] window
    return bursts * max_actions


def semantic_witness(c: dict[str, Any], p: dict[str, Any]) -> str | None:
    """Something the child allows that the parent does not, or None. Fresh state; spend and counts compared as capacities."""
    ctxs = _contexts(c)
    if not ctxs or c["limits"]["velocity"]["max_actions"] < 1 or c["not_before_us"] >= c["expires_us"]:
        return None  # the child allows nothing at all
    regions = [x for x, v in c["region_shares_minor"].items() if v > 0]
    if not regions:
        return None
    times = sorted({c["not_before_us"], c["expires_us"] - 1, min(max(NOW, c["not_before_us"]), c["expires_us"] - 1)})
    all_regions = sorted(set(c["region_shares_minor"]) | set(p["region_shares_minor"]))
    for rail, combo, market in ctxs:
        for region in regions:
            amt = _max_single(c, rail, combo, market, region)
            if amt < 1:
                continue
            for t in times:
                a = _action(rail, combo, market, amt)
                if as_written(c, a, region, t) and not as_written(p, a, region, t):
                    return f"single action {rail} {combo} {market} {region} amount {amt} at t={t}"
            if _total(c, rail, combo, market, [region]) > _total(p, rail, combo, market, [region]):
                return f"total spend {rail} {market} in {region}"
        if _total(c, rail, combo, market, all_regions) > _total(p, rail, combo, market, all_regions):
            return f"total spend {rail} {market} across regions"
    cv, pv = c["limits"]["velocity"], p["limits"]["velocity"]
    horizon = (min(c["expires_us"], p["expires_us"]) - max(c["not_before_us"], p["not_before_us"])) // S
    cmax = min(_count_in(pv["per_seconds"], cv["max_actions"], cv["per_seconds"], horizon), _total(c, ctxs[0][0], ctxs[0][1], None, all_regions))
    pmax = min(pv["max_actions"], _total(p, ctxs[0][0], ctxs[0][1], None, all_regions))
    if horizon > 0 and cmax > pmax and any(as_written(p, _action(r_, cb, m, 1), reg, max(c["not_before_us"], p["not_before_us"])) for r_, cb, m in ctxs[:50] for reg in regions):
        return f"action count: {cmax} in {pv['per_seconds']} s against the parent's {pmax}"
    return None


# ---------------------------------------------------------------- one chain through the real checker

POLICY_DOC, _ = load_frozen()
POLICY = Policy.from_frozen(POLICY_DOC)


def run_chain(i: int, seed: int) -> dict[str, Any]:
    r = random.Random(f"{seed}:{i}")
    bodies, principals, hop, kind = make_chain(r)
    reg = Registry()
    parent_hash, unread = None, []
    for n, b in enumerate(bodies):
        grantor, grantee = principals[n], principals[n + 1]
        body = {"grantor": grantor, "grantee": grantee, "parent": parent_hash, **b, "nonce": f"n-{i}-{n}"}
        key = harness_private_key(grantor)
        reg.add_key(grantor, key.public_key())
        g = load_anyway(reg, body, key)
        parent_hash = g.grant_hash
        unread += [p.text for p in g.problems if p.about]
    a, region = make_action(r, bodies[-1])
    action = {"action_id": synthetic_action_id(f"x-{i}"), "by": principals[-1], "grant": parent_hash, "principal_account": "human:h",
              "client_ts_us": NOW, "policy_version": POLICY.version, **a}
    state = RegionState(region=region, policy_versions={POLICY.version}, revocation_watermark_us=NOW)
    res = check(action, NOW, state, reg, POLICY)

    out: dict[str, Any] = {"violations": [f"chain {i}: a generated grant says what nobody enforces: {x}" for x in unread], "stats": Counter()}
    st = out["stats"]
    st[f"depth_{len(bodies)}"] += 1
    st["allow" if res.decision is Decision.ALLOW else "deny"] += 1
    every_hop_admits = all(admits(b, a, region, NOW) for b in bodies)

    # P1: no amplification
    if res.decision is Decision.ALLOW and not every_hop_admits:
        bad = [n for n, b in enumerate(bodies) if not admits(b, a, region, NOW)]
        out["violations"].append(f"P1 chain {i}: allowed, but hop(s) {bad} do not admit the action")

    field_wide = [n for n in range(1, len(bodies)) if widenings(bodies[n], bodies[n - 1])]
    if kind is not None:
        st[f"widened_{kind}"] += 1
        # P2: a widening is refused
        if res.reason is not ReasonCode.SCOPE_WIDENED:
            out["violations"].append(f"P2 chain {i}: {kind} at hop {hop} got {res.decision.value}/{res.reason.value}")
        if hop not in field_wide:
            out["violations"].append(f"P2 chain {i}: {kind} at hop {hop} not seen by the field rule")
        if semantic_witness(bodies[hop], bodies[hop - 1]) is None:
            st[f"conservative_{kind}"] += 1  # flagged, but no extra action exists: a denial by design (A2)

    # P3: the field rule is sound (every accepted hop, and leaf vs root)
    pairs = [(n, n - 1) for n in range(1, len(bodies)) if n not in field_wide]
    if not field_wide and len(bodies) > 1:
        pairs.append((len(bodies) - 1, 0))
    for cn, pn in pairs:
        w = semantic_witness(bodies[cn], bodies[pn])
        st["p3_pairs"] += 1
        if w is not None:
            out["violations"].append(f"P3 chain {i}: field rule accepts hop {cn} over {pn}, but {w}")

    # P4: no false denials, and no structure reason on a clean chain
    if not field_wide:
        st["clean"] += 1
        if every_hop_admits and res.decision is not Decision.ALLOW:
            out["violations"].append(f"P4 chain {i}: every hop admits, but denied {res.reason.value} ({res.detail})")
        if res.decision is Decision.DENY and res.reason in STRUCTURE_REASONS:
            out["violations"].append(f"P4 chain {i}: clean chain denied for {res.reason.value}")
        if every_hop_admits:
            st["clean_allowed"] += 1
    return out


def run_range(start: int, stop: int, seed: int) -> tuple[Counter, list[str]]:
    st: Counter = Counter()
    viol: list[str] = []
    for i in range(start, stop):
        o = run_chain(i, seed)
        st.update(o["stats"])
        viol += o["violations"]
    return st, viol[:50]


def run(chains: int, workers: int, seed: int = 20261220) -> tuple[Counter, list[str]]:
    st: Counter = Counter()
    viol: list[str] = []
    if workers:
        step = max(500, chains // (workers * 8))
        jobs = [(a, min(a + step, chains), seed) for a in range(0, chains, step)]
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for s, v in ex.map(run_range, *zip(*jobs, strict=False)):
                st.update(s)
                viol += v
    else:
        st, viol = run_range(0, chains, seed)
    st["chains"] = chains
    return st, viol


def main() -> int:
    target = POLICY_DOC["targets"]["attenuation_chains"]
    ap = argparse.ArgumentParser()
    ap.add_argument("--chains", type=int, default=target)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--report", default="build/attenuation/report.json")
    args = ap.parse_args()
    t0 = time.perf_counter()
    st, viol = run(args.chains, args.workers)
    dt = time.perf_counter() - t0
    for v in viol[:20]:
        print(v)
    widened = sum(v for k, v in st.items() if k.startswith("widened_"))
    conservative = {k[len("conservative_"):]: v for k, v in sorted(st.items()) if k.startswith("conservative_")}
    print(f"{args.chains} chains ({widened} with a widening, {st['clean']} clean, {st['clean_allowed']} clean and admissible); "
          f"{st['allow']} allowed, {st['deny']} denied; {st['p3_pairs']} hop pairs checked semantically; "
          f"{len(viol)} violations; {dt:.1f} s on {args.workers} worker(s)")
    print("conservative denials by design (flagged, no extra action exists): " + (json.dumps(conservative) if conservative else "none"))
    out = Path(args.report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"schema": "anumati.attenuation-report/0", "chains": args.chains, "violations": viol,
                               "stats": dict(sorted(st.items())), "seconds": round(dt, 1)}, indent=2) + "\n")
    if args.chains < target:
        print(f"note: {args.chains} chains is below the target of {target}")
    return 0 if not viol and args.chains >= target else 1


if __name__ == "__main__":
    sys.exit(main())
