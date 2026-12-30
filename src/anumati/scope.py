"""The narrowing rule: a child grant may only hold less than its parent (SPEC A2, A7).

This is Pramana control PRA.PM.CN02, assessment requirement AR01, applied field
by field: the child's grant set must be a subset of the parent's. Any field
where the child holds more is a widening, and a chain with any widening is
denied ``scope_widened``.

Field rules:

* ``rails``: set subset.
* Scope lists (instrument classes, sides, venues, assets, payee allowlist,
  directions, counterparty classes, merchant categories and countries): set subset. A missing list grants nothing.
* ``market_caps_minor``: the markets an agent may trade in event contracts
  (A6, decision 0005). A child may cap only markets its parent caps, at or
  below the parent's value. Dropping a market narrows; capping a market the
  parent does not cap widens.
* ``instruments`` (orders) and ``payee_allowlist`` (ACH), decision 0025: optional.
  Without one, any is allowed. So a child may add or shorten one, not drop it.
* ``currencies`` (orders and ACH): US dollars when it is missing, so a child of a
  euro grant that leaves it out has widened.
* Money limits (notional cap, per-action cap): at or below the parent's.
* ``per_action_floor_minor`` (decision 0031), optional: a child may add or raise it, not lower or drop it.
* Velocity: ``max_actions`` at or below, ``per_seconds`` at or above (the same
  count over a longer window is stricter).
* Region shares: each region's share at or below the parent's (missing = 0).
* Validity: starts no earlier, ends no later.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from anumati.limits import DOLLARS_UNLESS_SAID, FLOOR, KNOWN, OPTIONAL, currencies, readable

CAP_FIELDS = ("market_caps_minor",)


def widenings(child: Mapping[str, Any], parent: Mapping[str, Any]) -> list[str]:
    """Every field where ``child`` holds more than ``parent``. Empty means it narrows.

    A kind of payment or a rule that nobody enforces, or a value that cannot be read,
    is not compared here: ``limits.grant_problems`` finds it, and ``check()`` denies
    that kind of payment on it, at every hop.
    """
    out: list[str] = []
    if not {r for r in child["rails"] if r in KNOWN} <= set(parent["rails"]):
        out.append("rails")

    for rail in child["rails"]:
        c_scope: Mapping[str, Any] = child["scope"].get(rail, {})
        p_scope: Mapping[str, Any] = parent["scope"].get(rail, {})
        if rail not in KNOWN or not all(isinstance(s, Mapping) and all(k in KNOWN[rail] and readable(k, v) for k, v in s.items()) for s in (c_scope, p_scope)):
            continue
        optional = OPTIONAL.get(rail, ())
        out += [f"scope.{rail}.{key}" for key in optional if key in p_scope and c_scope and key not in c_scope]
        if rail in DOLLARS_UNLESS_SAID:
            c_scope = {**c_scope, "currencies": currencies(rail, c_scope)}
            p_scope = {**p_scope, "currencies": currencies(rail, p_scope)}
        for key, c_val in c_scope.items():
            if key in CAP_FIELDS or (key in optional and p_scope and key not in p_scope):
                continue
            p_val = p_scope.get(key, [])
            if not set(c_val) <= set(p_val):
                out.append(f"scope.{rail}.{key}")
        for key in CAP_FIELDS:
            p_caps: Mapping[str, int] = p_scope.get(key, {})
            c_caps: Mapping[str, int] = c_scope.get(key, {})
            for market, cap in c_caps.items():
                if market not in p_caps or cap > p_caps[market]:
                    out.append(f"scope.{rail}.{key}.{market}")

    cl, pl = child["limits"], parent["limits"]
    for key in ("notional_cap_minor", "per_action_cap_minor"):
        if cl[key] > pl[key]:
            out.append(f"limits.{key}")
    if FLOOR in pl and cl.get(FLOOR, 0) < pl[FLOOR]:
        out.append(f"limits.{FLOOR}")
    if cl["velocity"]["max_actions"] > pl["velocity"]["max_actions"]:
        out.append("limits.velocity.max_actions")
    if cl["velocity"]["per_seconds"] < pl["velocity"]["per_seconds"]:
        out.append("limits.velocity.per_seconds")

    for region, share in child["region_shares_minor"].items():
        if share > parent["region_shares_minor"].get(region, 0):
            out.append(f"region_shares_minor.{region}")

    if child["not_before_us"] < parent["not_before_us"]:
        out.append("not_before_us")
    if child["expires_us"] > parent["expires_us"]:
        out.append("expires_us")
    return out


def shares_sound(body: Mapping[str, Any]) -> bool:
    """Decision 0024: a grant's region shares are whole numbers, none below zero, and together at most its limit."""
    shares = body["region_shares_minor"].values()
    return all(type(s) is int and s >= 0 for s in shares) and sum(shares) <= body["limits"]["notional_cap_minor"]


def region_part(limit: int, body: Mapping[str, Any], region: str) -> int:
    """Decision 0024: a region's part of ``limit``, in proportion to its share of the money.

    Rounded down, so the parts of all regions never add up to more than ``limit``
    and no region needs to know what another was given.
    """
    shares = body["region_shares_minor"]
    total = sum(shares.values())
    return int(limit * shares.get(region, 0) // total) if total > 0 else 0


def effective_scope(body: Mapping[str, Any]) -> dict[str, Any]:
    """What a hop actually grants, as recorded in a receipt's ``scope_evaluated``.

    Once every hop has passed :func:`widenings`, each hop's own grant is already
    within its parent's, so the effective scope at a hop is that hop's grant.
    """
    return {
        "rails": sorted(body["rails"]),
        "scope": body["scope"],
        "limits": body["limits"],
        "region_shares_minor": body["region_shares_minor"],
        "not_before_us": body["not_before_us"],
        "expires_us": body["expires_us"],
    }
