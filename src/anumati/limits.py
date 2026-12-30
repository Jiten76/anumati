"""What a grant may say: every limit in it is one the checker enforces, or the grant is refused (decision 0025).

One test, used in four places so that they cannot disagree: signing
(``grants.sign_grant``), loading (``Registry.add``), the approval page
(``review``) and, as a backstop, ``check()``.

A problem says what it is about. ``check()`` denies only the kind of payment the
problem is about, or every kind when it is about the whole grant. A few problems
are for signing and loading alone (``SIGNING``): the checker already has its own
answer for them, such as ``expired``, and that answer stays.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

FIELDS = frozenset({"grantor", "grantee", "parent", "rails", "scope", "limits", "region_shares_minor", "not_before_us", "expires_us", "nonce"})
REGIONS = tuple(f"r{i:02d}" for i in range(1, 13))
LARGEST = 2**53 - 1  # the largest whole number every JSON reader agrees on; the canonical form refuses more
LATEST_US = LARGEST  # so the last date a grant can hold is in the year 2255
CAPS = "market_caps_minor"
# Every rule check() reads, for each kind of payment. A rule that is not here is a limit nobody enforces.
KNOWN: dict[str, tuple[str, ...]] = {
    "order": ("venues", "instrument_classes", "sides", "instruments", "currencies", CAPS),
    "wallet_spend": ("venues", "assets", "payee_allowlist"),
    "ach": ("venues", "directions", "counterparty_classes", "payee_allowlist", "currencies"),
    "card": ("venues", "currencies", "merchant_categories", "any_merchant_categories", "merchant_countries", "payee_allowlist"),
}
# Every other list grants nothing when it is missing. Without one of these, a grant is not narrowed by it.
OPTIONAL = {"order": ("instruments",), "ach": ("payee_allowlist",)}
DOLLARS_UNLESS_SAID = ("order", "ach")
LIMITS = ("notional_cap_minor", "per_action_cap_minor", "velocity")
FLOOR = "per_action_floor_minor"  # decision 0031, optional: the least one payment may be. Equal to the cap, a payment is exact
SPEED = ("max_actions", "per_seconds")
MEANT = {"symbols": ("instruments",), "payees": ("payee_allowlist",), "currency": ("currencies", "assets")}  # a likely name -> the rule that is enforced
INSTEAD = {
    "daily_cap_minor": "For a daily limit, sign a grant that lasts one day and set notional_cap_minor.",
    "max_amount_minor": "To limit each payment, use per_action_cap_minor.",
}
NUMBER = f"a whole number from 0 to {LARGEST:,}"


class Whole(Enum):
    GRANT = "the whole grant"  # not text, so that no kind of payment can be named the same


ALL = Whole.GRANT
SIGNING = ""


@dataclass(frozen=True)
class Problem:
    about: str | Whole  # a kind of payment, ALL, or SIGNING
    name: str  # the limit or value it is about, as it is written in the grant
    text: str


def whole(v: Any) -> bool:
    """A whole number, zero or more, that every reader agrees on. ``True`` is not a number here."""
    return type(v) is int and 0 <= v <= LARGEST


def names(v: Any) -> bool:
    """A list of different, non-empty names. Text is not a list: part of it would count as a name."""
    return isinstance(v, list) and all(isinstance(x, str) and x for x in v) and len(v) == len(set(v))


def readable(key: str, v: Any) -> bool:
    if key == CAPS:
        return isinstance(v, Mapping) and all(isinstance(m, str) and m and whole(c) for m, c in v.items())
    return names(v)


def currencies(rail: str, scope: Mapping[str, Any]) -> list[str]:
    """What one kind of payment is counted in. Empty rules grant nothing, so they count nothing."""
    if not scope:
        return []
    key, default = ("assets", []) if rail == "wallet_spend" else ("currencies", ["USD"] if rail in DOLLARS_UNLESS_SAID else [])
    return list(scope.get(key, default))


def _not_enforced(where: str, key: Any, known: tuple[str, ...]) -> str:
    use = next((k for k in MEANT.get(str(key), ()) if k in known), None)
    advice = f"Use {use} for that." if use else INSTEAD.get(str(key), "Take it out.")
    return f"It has a limit that the checker does not enforce {where}: {key}. {advice} The checker enforces only {', '.join(known)}."


def _scope(rail: str, rules: Any) -> list[Problem]:
    if rail not in KNOWN:
        return [Problem(rail, rail, f"It names a kind of payment that the checker does not know: {rail}. It knows {', '.join(KNOWN)}.")]
    if not isinstance(rules, Mapping):
        return [Problem(rail, rail, f"Its rules for {rail} cannot be read.")]
    out = []
    for key, v in rules.items():
        if key not in KNOWN[rail]:
            out.append(Problem(rail, str(key), _not_enforced(f"for {rail}", key, KNOWN[rail])))
        elif not readable(key, v):
            need = f"{NUMBER} for each market" if key == CAPS else "a list of different names"
            out.append(Problem(rail, key, f"Its rule {key} for {rail} cannot be read. It must be {need}."))
    if not out and rules.get(CAPS) and "event_contract" not in rules.get("instrument_classes", []):
        out.append(Problem(rail, CAPS, f"It has {CAPS}, limits for single markets. The checker enforces them only for event contracts, which this grant does not cover. "
                                       "Take them out, or use instruments to name what may be traded."))
    if not out and rail == "card" and list_narrows_nothing(rules):
        out.append(Problem(rail, "payee_allowlist", "Its payee_allowlist for card has no effect: every one of its merchant_categories is also in any_merchant_categories, so any merchant could be paid. "
                                                    "Take the payee_allowlist out, or take a category out of any_merchant_categories."))
    return out


def list_narrows_nothing(card: Mapping[str, Any]) -> bool:
    """Decision 0026: payees are named, but every granted category is open to any merchant."""
    granted = set(card.get("merchant_categories", []))
    return bool(card.get("payee_allowlist")) and bool(granted) and granted <= set(card.get("any_merchant_categories", []))


def _money(limits: Any) -> list[Problem]:
    if not isinstance(limits, Mapping):
        return [Problem(ALL, "limits", "Its limits cannot be read.")]
    out = [Problem(ALL, str(k), _not_enforced("for the whole grant", k, (*LIMITS, FLOOR))) for k in limits if k not in (*LIMITS, FLOOR)]
    speed = limits.get("velocity")
    if not isinstance(speed, Mapping):
        out.append(Problem(ALL, "velocity", "Its limits cannot be read: velocity must hold max_actions and per_seconds."))
        speed = dict.fromkeys(SPEED, 1)
    out += [Problem(ALL, str(k), _not_enforced("in velocity", k, SPEED)) for k in speed if k not in SPEED]
    for held, keys in ((limits, LIMITS[:2]), (speed, SPEED)):
        out += [Problem(ALL, k, f"Its limits cannot be read: {k} must be {NUMBER}.") for k in keys if not whole(held.get(k))]
    if FLOOR in limits:
        cap = limits.get("per_action_cap_minor")
        if not whole(limits[FLOOR]):
            out.append(Problem(ALL, FLOOR, f"Its limits cannot be read: {FLOOR} must be {NUMBER}."))
        elif whole(cap) and limits[FLOOR] > cap:
            out.append(Problem(ALL, FLOOR, f"Nothing could be paid: {FLOOR}, the least for one payment, is above per_action_cap_minor, the most."))
    if speed.get("per_seconds") == 0 and whole(speed["per_seconds"]):
        out.append(Problem(ALL, "per_seconds", "Its limits cannot be read: per_seconds is 0, and a payment count over no time limits nothing."))
    return out


def grant_problems(body: Any) -> list[Problem]:
    """Every reason not to sign or load this grant. Empty means every limit in it will be enforced."""
    if not isinstance(body, Mapping) or set(body) != FIELDS:
        if not isinstance(body, Mapping):
            return [Problem(ALL, "fields", "It is not a complete grant.")]
        extra, missing = [str(k) for k in body if k not in FIELDS], sorted(FIELDS - set(body))
        return [Problem(ALL, k, _not_enforced("at the top of a grant", k, ("rails", "scope", "limits", "region_shares_minor", "not_before_us", "expires_us"))) for k in extra] + (
            [Problem(ALL, "fields", f"It is not a complete grant. It lacks {', '.join(missing)}.")] if missing else [])
    out = [Problem(ALL, f, f"Its {f} is missing.") for f in ("grantor", "grantee", "nonce") if not isinstance(body[f], str) or not body[f]]
    if body["parent"] is not None and not isinstance(body["parent"], str):
        out.append(Problem(ALL, "parent", "Its parent cannot be read."))
    out += _money(body["limits"])

    rails, scope = body["rails"], body["scope"]
    if not names(rails) or not isinstance(scope, Mapping):
        return [*out, Problem(ALL, "rails" if not names(rails) else "scope", "It does not name the kinds of payment and their rules properly: rails must be a list of different names, and scope must hold the rules for each.")]
    if not rails:
        out.append(Problem(SIGNING, "rails", "It names no kind of payment."))
    for rail in [*rails, *(str(r) for r in scope if r not in rails)]:
        if rail not in scope or scope[rail] == {}:
            out += _scope(rail, {}) or [Problem(SIGNING, rail, f"It has no rules for {rail}, so nothing of that kind would be allowed.")]
        else:
            out += _scope(rail, scope[rail])
            if rail not in rails:
                out.append(Problem(SIGNING, rail, f"It has rules for {rail} but does not grant it."))
    broken = {p.about for p in out}
    units = sorted({u for r in rails if r in KNOWN and r in scope and r not in broken for u in currencies(r, scope[r])})
    if len(units) > 1:
        out.append(Problem(ALL, " and ".join(units), f"It counts {' and '.join(units)} under one limit, and they are not the same money. Sign one grant for each."))

    shares = body["region_shares_minor"]
    if not isinstance(shares, Mapping) or not all(isinstance(r, str) for r in shares):
        return [*out, Problem(ALL, "region_shares_minor", "Its split between regions cannot be read.")]
    odd = [r for r in shares if r not in REGIONS]
    if odd or not shares or not all(whole(s) for s in shares.values()):
        out.append(Problem(SIGNING, "region_shares_minor", "Its split between regions cannot be read: region_shares_minor must give "
                                                          f"{NUMBER} to each region it names, and only regions r01 to r12{', not ' + ', '.join(odd) if odd else ''}."))
    elif isinstance(body["limits"], Mapping) and type(cap := body["limits"].get("notional_cap_minor")) is int and 0 <= cap < sum(shares.values()):
        out.append(Problem(SIGNING, "region_shares_minor", "Its regions' shares (region_shares_minor) add up to more than its limit, so the checker would deny everything under it."))

    start, end = body["not_before_us"], body["expires_us"]
    if not whole(start) or not whole(end):
        out.append(Problem(ALL, "not_before_us" if not whole(start) else "expires_us", f"Its dates cannot be read: not_before_us and expires_us must each be {NUMBER}."))
    elif not start < end < LATEST_US:
        out.append(Problem(SIGNING, "expires_us", "Its dates cannot be read: expires_us must be after not_before_us."))
    return out
