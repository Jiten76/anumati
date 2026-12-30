"""The inline check at a money-moving boundary (SPEC Part B).

``check`` is a pure function of the action, the region's state, the region's
registry and the policy: same inputs, same decision. It returns allow or deny
with one reason code. It never asks a human and never calls a model (B1, B2).

The tests run in a fixed order, and the first failure decides the reason code.
The order goes from "is this request even well formed for this region" to
"is the chain of authority sound" to "is this action inside that authority":

 1. policy_version_mismatch   the action was evaluated under a policy this region does not hold
 2. clock_skew                the action's own timestamp is too far from the region clock
 3. replayed                  this action id was already decided here
 4. missing_delegation        the named grant is unknown
 5. chain_broken              an ancestor grant is unknown (or the walk loops)
 6. bad_signature             any hop's signature fails under its grantor's key
 7. non_human_root            the chain does not start with a human
 8. scope_not_granted         any hop has a limit nobody enforces, or that cannot be read, about this kind of
                              payment or the whole grant. A backstop: signing and loading refuse
                              such a grant (decision 0025)
    scope_widened             any hop holds more than its parent (PRA.PM.CN02)
 9. chain_broken              a hop was granted by someone other than its parent's grantee
10. wrong_principal           the actor is not the leaf grantee, or the account is not the root human's
11. replayed                  a hop's single-use nonce is already bound to a different grant
12. not_yet_valid / expired   any hop outside its validity window
13. stale_revocation_view /   decision 0002: the region cannot rule out an in-effect revocation,
    revoked                   or knows one is in effect for some hop
14. scope_not_granted         rail, venue, instrument, side, currency, asset or ACH direction not granted;
                              or an event-contract order names no market, or a market some hop
                              does not cap (A6, decision 0005); or a card increase names no
                              allowed first authorization at that merchant
    merchant_category_not_    a card purchase in a category the human did not list
    allowed                   (decision 0020)
15. payee_not_allowed         wallet spend, ACH or card payment to a payee the human did not list
    scope_not_granted         less than the least that some hop allows for one payment (decision 0031)
16. over_notional             this action exceeds the per-action cap; for a card, so does the total at
                              this merchant in the velocity window, or the authorization with its increases
17. over_market_cap           cumulative exposure in an event market would exceed its cap (event contracts only)
18. velocity                  too many actions inside a hop's velocity window
19. ancestor_cap_exhausted /  cumulative spend would exceed an ancestor's / the leaf's notional cap
    over_notional
20. region_share_exhausted    this region's part of a hop's total, count, market or merchant limit would
                              be exceeded, or the hop's shares add up to more than its cap (B4, decision 0024)

Two clocks count for tests 12 and 13: the region's own and the authority's, whose last record is the
watermark. A permission has ended when either says so (decision 0031).

Spend and counts are this region's own view. The region parts (B4) are what keep
every total under its limit when regions cannot talk to each other.
"""

from __future__ import annotations

from bisect import bisect_right, insort
from collections.abc import Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any

from anumati.codes import Decision, Rail, ReasonCode
from anumati.grants import Grant, Registry, signature_ok
from anumati.ids import is_action_id
from anumati.limits import ALL, FLOOR, KNOWN, currencies, whole
from anumati.receipt import action_problems
from anumati.scope import region_part, shares_sound, widenings


@dataclass(frozen=True)
class Policy:
    version: str
    revocation_slo_us: int
    skew_tolerance_us: int
    human_prefix: str
    intermediary_prefix: str
    agent_prefix: str

    @classmethod
    def from_frozen(cls, doc: Mapping[str, Any]) -> Policy:
        return cls(
            version=doc["policy_version"],
            revocation_slo_us=doc["revocation_slo_ms"] * 1000,
            skew_tolerance_us=doc["skew_tolerance_ms"] * 1000,
            human_prefix=doc["human_principal_prefix"],
            intermediary_prefix=doc["intermediary_principal_prefix"],
            agent_prefix=doc["agent_principal_prefix"],
        )


@dataclass(frozen=True)
class SpendEntry:
    chain: tuple[str, ...]  # grant hashes, root first
    at_us: int
    amount_minor: int
    market: str | None
    payee: str | None = None  # card only: the merchant
    hold: str | None = None  # card only: the first authorization's action id (its own, for a first authorization)


@dataclass
class RegionState:
    """One region's view. Every field is local: nothing here needs another region."""

    region: str
    policy_versions: set[str]
    revocation_watermark_us: int
    revocations: dict[str, int] = field(default_factory=dict)  # grant hash -> issued_at_us
    nonce_bindings: dict[tuple[str, str], str] = field(default_factory=dict)  # (the human at the root, nonce) -> grant hash
    decided_action_ids: set[str] = field(default_factory=set)
    ledger: list[SpendEntry] = field(default_factory=list)
    _index: SpendIndex = field(default_factory=lambda: SpendIndex(), repr=False, compare=False)

    def spend(self) -> SpendIndex:
        """The ledger's per-grant totals, brought up to date with any newly appended entries."""
        self._index.sync(self.ledger)
        return self._index


class SpendIndex:
    """Per-grant running totals over an append-only ledger.

    A cache, not state: every number here is a sum or count over ``ledger`` and
    can be rebuilt from it. It answers the three questions check() asks without
    scanning the ledger: total spend under a grant, spend under a grant in one
    market, and how many actions under a grant fall after a given time.
    """

    def __init__(self) -> None:
        self.indexed = 0
        self.spent: dict[str, int] = {}
        self.market_spent: dict[tuple[str, str], int] = {}
        self.times: dict[str, list[int]] = {}
        self.at_merchant: dict[tuple[str, str], list[tuple[int, int]]] = {}  # card: (time, amount) in time order
        self.holds: dict[tuple[str, str], tuple[str, int]] = {}  # card: first authorization -> (merchant, total)

    def sync(self, ledger: list[SpendEntry]) -> None:
        for e in ledger[self.indexed:]:
            for g in set(e.chain):
                self.spent[g] = self.spent.get(g, 0) + e.amount_minor
                if e.market is not None:
                    k = (g, e.market)
                    self.market_spent[k] = self.market_spent.get(k, 0) + e.amount_minor
                insort(self.times.setdefault(g, []), e.at_us)
                if e.payee is not None and e.hold is not None:
                    insort(self.at_merchant.setdefault((g, e.payee), []), (e.at_us, e.amount_minor))
                    self.holds[(g, e.hold)] = (e.payee, self.holds.get((g, e.hold), (e.payee, 0))[1] + e.amount_minor)
        self.indexed = len(ledger)

    def count_after(self, grant_hash: str, since_us: int) -> int:
        ts = self.times.get(grant_hash, [])
        return len(ts) - bisect_right(ts, since_us)

    def merchant_since(self, grant_hash: str, payee: str, since_us: int) -> int:
        """Card: what a grant has already allowed at one merchant after ``since_us``."""
        return sum(a for t, a in self.at_merchant.get((grant_hash, payee), []) if t > since_us)


@dataclass(frozen=True)
class CheckResult:
    decision: Decision
    reason: ReasonCode
    chain: tuple[Grant, ...]
    detail: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW


def _deny(reason: ReasonCode, chain: list[Grant], detail: str) -> CheckResult:
    return CheckResult(Decision.DENY, reason, tuple(chain), detail)


def _card_scope(action: Mapping[str, Any], scope: Mapping[str, Any], chain: list[Grant], state: RegionState) -> CheckResult | None:
    """Decision 0020: category, then merchant, then country, then an increase's first authorization.

    Each list only ever adds permission, so a child whose lists are subsets of its
    parent's (``scope.widenings``) can never buy what the parent could not.
    """
    if action["currency"] not in scope.get("currencies", []):
        return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "currency not granted")
    category = action["merchant_category"]
    if category not in scope.get("merchant_categories", []):
        return _deny(ReasonCode.MERCHANT_CATEGORY_NOT_ALLOWED, chain, f"merchant category {category} not granted")
    if action["payee"] not in scope.get("payee_allowlist", []) and category not in scope.get("any_merchant_categories", []):
        return _deny(ReasonCode.PAYEE_NOT_ALLOWED, chain, "merchant not on the human-signed list")
    if action["merchant_country"] not in scope.get("merchant_countries", []):
        return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"merchant country {action['merchant_country']} not granted")
    if action["authorization_kind"] != "initial":
        first = state.spend().holds.get((chain[-1].grant_hash, str(action.get("original_action_id"))))
        if first is None or first[0] != action["payee"]:
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "no allowed first authorization at this merchant under this grant")
    return None


def unread_limit(chain: list[Grant], rail: Any) -> str | None:
    """Decision 0025: a limit at any hop that nobody enforces, about this kind of payment or the whole grant, or None."""
    return next((f"in the grant to {g.grantee}: {p.text}" for g in chain for p in g.problems if p.about in (ALL, rail)), None)


def over_region_part(g: Grant, action: Mapping[str, Any], now_us: int, region: str, spend: SpendIndex) -> str | None:
    """Decision 0024: what this action would take beyond the region's part of one hop's limits, or None."""
    body, h, rail, amount = g.body, g.grant_hash, action["rail"], action["amount_minor"]
    if not shares_sound(body):
        return "region shares are below zero or add up to more than the cap"
    share = body["region_shares_minor"].get(region, 0)
    if spend.spent.get(h, 0) + amount > share:
        return f"{region} share {share}"
    velocity = body["limits"]["velocity"]
    since = now_us - velocity["per_seconds"] * 1_000_000
    part = region_part(velocity["max_actions"], body, region)
    if spend.count_after(h, since) >= part:
        return f"{region} part of the payment count is {part}"
    market = action.get("market") if action.get("instrument_class") == "event_contract" else None
    cap = body["scope"].get(rail, {}).get("market_caps_minor", {}).get(market) if market is not None else None
    if market is not None and cap is not None:
        part = region_part(cap, body, region)
        if spend.market_spent.get((h, market), 0) + amount > part:
            return f"{region} part of the cap on market {market} is {part}"
    if rail == Rail.CARD:
        part = region_part(body["limits"]["per_action_cap_minor"], body, region)
        if spend.merchant_since(h, action["payee"], since) + amount > part:
            return f"{region} part of the total at this merchant is {part}"
    return None


def spend_entry(action: Mapping[str, Any], chain: tuple[str, ...], at_us: int) -> SpendEntry:
    """The ledger entry for an allowed action."""
    if action.get("rail") != Rail.CARD:
        return SpendEntry(chain=chain, at_us=at_us, amount_minor=action["amount_minor"], market=action.get("market"))
    return SpendEntry(chain=chain, at_us=at_us, amount_minor=action["amount_minor"], market=None, payee=action["payee"],
                      hold=action.get("original_action_id", action["action_id"]))


ENVELOPE = ("by", "grant", "principal_account", "client_ts_us", "policy_version")  # what a call holds beside the receipt's action
NUMBERS = ("amount_minor", "client_ts_us", "quantity")


def refuse_malformed(action: Mapping[str, Any]) -> None:
    """Raise ``ValueError`` for a call that is not a payment at all, so that nothing is decided or recorded.

    ``action_id`` must be 64 lowercase hex (owner decision 2026-12-22): any other cannot be sealed
    under receipt schema v1. ``amount_minor`` must be a whole number, zero or more (decision 0025):
    a negative one would hand back money already spent. For the same reason nothing the caller
    sends is ignored: a field the receipt would not hold, a missing one, or a value of the wrong
    type is refused here, before it can be decided, recorded or stop the region.
    """
    if not is_action_id(action.get("action_id")):
        raise ValueError("action_id must be 64 lowercase hex, derived with anumati.ids.derive_action_id")
    if not whole(action.get("amount_minor")):
        raise ValueError("amount_minor must be a whole number of minor units, not below zero")
    if not whole(action.get("client_ts_us")):
        raise ValueError("client_ts_us must be a whole number of microseconds")
    missing = [f for f in ENVELOPE if f not in action]
    if missing:
        raise ValueError(f"the call lacks {', '.join(missing)}")
    for name, value in action.items():
        if name in NUMBERS:
            if not whole(value):  # a larger one cannot be written into a receipt
                raise ValueError(f"{name} must be a whole number, not below zero and not above 2^53-1")
        elif value is not None and not isinstance(value, str):
            raise ValueError(f"{name} must be text")
        elif isinstance(value, str) and any("\ud800" <= c <= "\udfff" for c in value):  # half a character: JSON can carry it, a file cannot
            raise ValueError(f"{name} is not valid text")
    if action.get("rail") in KNOWN:  # any other kind of payment gets its deny
        problems = action_problems({k: v for k, v in action.items() if k not in ENVELOPE})
        if problems:
            raise ValueError("; ".join(problems))


def not_in_force(chain: list[Grant], now_us: int, state: RegionState, policy: Policy) -> CheckResult | None:
    """The deny if a hop is outside its time or revoked, or if that cannot be known. Also asked about
    a payment that was allowed earlier and may not have left (decision 0029)."""
    # Decision 0031: the authority signed that it is at least this late. A region whose clock
    # is behind that would bring back what has run out or was withdrawn.
    late_us = max(now_us, state.revocation_watermark_us)
    for g in chain:
        if now_us < g.body["not_before_us"]:
            return _deny(ReasonCode.NOT_YET_VALID, chain, f"grant to {g.grantee} not yet valid")
        if late_us >= g.body["expires_us"]:
            return _deny(ReasonCode.EXPIRED, chain, f"grant to {g.grantee} expired")

    # Decision 0002: a revocation takes effect at issued_at + T. Any revocation in
    # effect at now was issued at or before now - T, so the view is complete only
    # if the watermark has reached that point.
    if state.revocation_watermark_us < now_us - policy.revocation_slo_us:
        return _deny(ReasonCode.STALE_REVOCATION_VIEW, chain, "revocation view cannot cover now - T")
    for g in chain:
        issued = state.revocations.get(g.grant_hash)
        if issued is not None and issued + policy.revocation_slo_us <= late_us:
            return _deny(ReasonCode.REVOKED, chain, f"grant to {g.grantee} revoked")
    return None


def check(action: Mapping[str, Any], now_us: int, state: RegionState, registry: Registry, policy: Policy) -> CheckResult:
    """Decide one action. Pure: reads ``state`` and ``registry``, changes neither.

    Raises ``ValueError`` before deciding if the call is malformed (:func:`refuse_malformed`).
    """
    refuse_malformed(action)
    if action["policy_version"] not in state.policy_versions or action["policy_version"] != policy.version:
        return _deny(ReasonCode.POLICY_VERSION_MISMATCH, [], f"policy {action['policy_version']!r} not held")

    if abs(action["client_ts_us"] - now_us) > policy.skew_tolerance_us:
        return _deny(ReasonCode.CLOCK_SKEW, [], f"{abs(action['client_ts_us'] - now_us) // 1000} ms from region clock")

    if action["action_id"] in state.decided_action_ids:
        return _deny(ReasonCode.REPLAYED, [], f"action {action['action_id']!r} already decided")

    leaf = action["grant"]
    if leaf not in registry.grants:
        return _deny(ReasonCode.MISSING_DELEGATION, [], "named grant is unknown")
    chain, complete = registry.chain(leaf)
    if not complete:
        return _deny(ReasonCode.CHAIN_BROKEN, chain, "an ancestor grant is unknown")

    for g in chain:
        if not signature_ok(g, registry.keys.get(g.grantor)):
            return _deny(ReasonCode.BAD_SIGNATURE, chain, f"signature by {g.grantor} does not verify")

    root = chain[0]
    if not root.grantor.startswith(policy.human_prefix):
        return _deny(ReasonCode.NON_HUMAN_ROOT, chain, f"root grantor is {root.grantor}")

    rail = action["rail"]
    unread = unread_limit(chain, rail)
    if unread is not None:
        return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, unread)

    for parent, child in pairwise(chain):
        wide = widenings(child.body, parent.body)
        if wide:
            return _deny(ReasonCode.SCOPE_WIDENED, chain, f"{child.grantee} widened: {', '.join(wide)}")
    for parent, child in pairwise(chain):
        if child.grantor != parent.grantee:
            return _deny(ReasonCode.CHAIN_BROKEN, chain, f"{child.grantor} re-granted authority given to {parent.grantee}")

    if action["by"] != chain[-1].grantee:
        return _deny(ReasonCode.WRONG_PRINCIPAL, chain, f"actor {action['by']} is not the grantee")
    if action["principal_account"] != root.grantor:
        return _deny(ReasonCode.WRONG_PRINCIPAL, chain, "account is not the delegating human's")

    for g in chain:
        bound = state.nonce_bindings.get((root.grantor, g.body["nonce"]))
        if bound is not None and bound != g.grant_hash:
            return _deny(ReasonCode.REPLAYED, chain, f"nonce {g.body['nonce']!r} already bound to another grant")

    out = not_in_force(chain, now_us, state, policy)
    if out is not None:
        return out

    leaf_g = chain[-1]
    if rail not in leaf_g.body["rails"]:
        return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"rail {rail} not granted")
    scope: Mapping[str, Any] = leaf_g.body["scope"].get(rail, {})
    if action["venue"] not in scope.get("venues", []):
        return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"venue {action['venue']} not granted")
    if rail == Rail.ORDER:
        if action.get("instrument_class") not in scope.get("instrument_classes", []):
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "instrument class not granted")
        if action.get("side") not in scope.get("sides", []):
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "side not granted")
        if "instruments" in scope and action.get("market") not in scope["instruments"]:
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"instrument {action.get('market')} not granted")
        if action.get("currency") not in currencies(rail, scope):
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"currency {action.get('currency')} not granted")
        if action.get("instrument_class") == "event_contract":
            # A6 and decision 0005: every event-contract order names a market, and
            # every hop must cap that market; the caps list is the set of markets
            # the agent may trade. A cap only the agent's own grant sets does not count.
            market = action.get("market")
            if market is None:
                return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "event-contract order names no market")
            for g in chain:
                if market not in g.body["scope"].get(rail, {}).get("market_caps_minor", {}):
                    return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"market {market} not capped by the grant to {g.grantee}")
    elif rail == Rail.WALLET_SPEND:
        if action.get("currency") not in currencies(rail, scope):
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "asset not granted")
        if action.get("payee") not in scope.get("payee_allowlist", []):
            return _deny(ReasonCode.PAYEE_NOT_ALLOWED, chain, "payee not on the human-signed allowlist")
    elif rail == Rail.ACH:
        if action.get("direction") not in scope.get("directions", []):
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "ACH direction not granted")
        if action.get("currency") not in currencies(rail, scope):
            return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"currency {action.get('currency')} not granted")
        if action.get("payee_class") not in scope.get("counterparty_classes", []):
            return _deny(ReasonCode.PAYEE_NOT_ALLOWED, chain, "counterparty class not granted")
        if "payee_allowlist" in scope and action.get("payee") not in scope["payee_allowlist"]:
            return _deny(ReasonCode.PAYEE_NOT_ALLOWED, chain, "payee not on the human-signed list")
    elif rail == Rail.CARD:
        denied = _card_scope(action, scope, chain, state)
        if denied is not None:
            return denied
    else:
        return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, f"rail {rail} is not one the checker knows")

    amount = action["amount_minor"]
    if any(amount > g.body["limits"]["per_action_cap_minor"] for g in chain):
        return _deny(ReasonCode.OVER_NOTIONAL, chain, "over the per-action cap")
    if any(amount < g.body["limits"].get(FLOOR, 0) for g in chain):
        return _deny(ReasonCode.SCOPE_NOT_GRANTED, chain, "below the least amount for one payment")

    spend = state.spend()
    if rail == Rail.CARD:
        for g in chain:
            cap = g.body["limits"]["per_action_cap_minor"]
            since = now_us - g.body["limits"]["velocity"]["per_seconds"] * 1_000_000
            if spend.merchant_since(g.grant_hash, action["payee"], since) + amount > cap:
                return _deny(ReasonCode.OVER_NOTIONAL, chain, "purchases at this merchant add up to more than the per-action cap")
            if action["authorization_kind"] == "increment" and spend.holds[(g.grant_hash, action["original_action_id"])][1] + amount > cap:
                return _deny(ReasonCode.OVER_NOTIONAL, chain, "the authorization with its increases is over the per-action cap")
    market = action.get("market") if action.get("instrument_class") == "event_contract" else None  # caps are for event contracts (A6)
    if market is not None:
        for g in chain:
            cap = g.body["scope"].get(rail, {}).get("market_caps_minor", {}).get(market)
            if cap is not None:
                held = spend.market_spent.get((g.grant_hash, market), 0)
                if held + amount > cap:
                    return _deny(ReasonCode.OVER_MARKET_CAP, chain, f"market {market} cap {cap}")

    for g in chain:
        v = g.body["limits"]["velocity"]
        since = now_us - v["per_seconds"] * 1_000_000
        count = spend.count_after(g.grant_hash, since)
        if count >= v["max_actions"]:
            return _deny(ReasonCode.VELOCITY, chain, f"{count} actions in {v['per_seconds']} s")

    for g in chain:
        spent = spend.spent.get(g.grant_hash, 0)
        if spent + amount > g.body["limits"]["notional_cap_minor"]:
            reason = ReasonCode.OVER_NOTIONAL if g is leaf_g else ReasonCode.ANCESTOR_CAP_EXHAUSTED
            return _deny(reason, chain, f"notional cap of grant to {g.grantee}")

    for g in chain:
        over = over_region_part(g, action, now_us, state.region, spend)
        if over is not None:
            return _deny(ReasonCode.REGION_SHARE_EXHAUSTED, chain, f"{over}, in the grant to {g.grantee}")

    return CheckResult(Decision.ALLOW, ReasonCode.OK, tuple(chain))


def record(result: CheckResult, action: Mapping[str, Any], now_us: int, state: RegionState) -> None:
    """Apply a decision to the region's state. Kept apart from ``check`` so check stays pure."""
    state.decided_action_ids.add(action["action_id"])
    if result.allowed:
        for g in result.chain:
            state.nonce_bindings.setdefault((result.chain[0].grantor, g.body["nonce"]), g.grant_hash)
        state.ledger.append(spend_entry(action, tuple(g.grant_hash for g in result.chain), now_us))
