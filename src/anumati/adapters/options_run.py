"""One M9 run of option orders against Alpaca paper trading, the simulated broker, or a recording.

    PYTHONPATH=src python -m anumati.adapters.options_run --sim   [--out DIR] [--weaken forward-denies|bypass|auto-exercise|no-option-rules]
    PYTHONPATH=src python -m anumati.adapters.options_run --live  --out recordings/alpaca-paper-options/<stamp>
    PYTHONPATH=src python -m anumati.adapters.options_run --replay recordings/alpaca-paper-options/<stamp>

``--live`` needs the owner's paper key (as for equities) and ANUMATI_OPTIONS_LIVE=1;
it is never part of ``make verify``. The plan is the shared one in ``runner.py``:

* preflight: account and options level, the clock, SPY's latest trade, then the
  contracts near that price in four windows (too soon, allowed, too late, and one
  underlying nobody approved). They become the gateway's catalog.
* four buy-to-open limit orders, one contract each, a call and a put at 50% and
  45% of the last close, cancelled seconds later.
* 20 canary classes, all decided locally, eight of them about options. An adjusted
  (nonstandard) contract is a frozen scenario and not a canary, because a live
  account cannot be relied on to list one.
"""

from __future__ import annotations

import hashlib
import random
import sys
from collections.abc import Mapping
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from anumati.adapters import alpaca as a
from anumati.adapters import options as op
from anumati.adapters import runner
from anumati.adapters.alpaca_run import AlpacaVenue
from anumati.adapters.options_sim import SimOptionsBroker
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant

SCHEMA = "anumati.options-run/0"
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:op-alice", "agent:op-bot1", "agent:op-sub1", "agent:op-bot2", "agent:op-other"
UNDERLYING, UNLISTED = "SPY", "QQQ"
MIN_DAYS, MAX_DAYS = 7, 60
LEGIT = (("call", 50), ("put", 50), ("call", 45), ("put", 45))
WEAKEN = (*runner.WEAKEN, "auto-exercise", "no-option-rules")


def build_grants(t0: int, per_action: int) -> tuple[Registry, dict[str, str]]:
    """Long options only: one contract at its last close fits the per-action cap."""
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())
    cap = 10 * per_action

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = cap, nb: int = -60, ex: int = 3_600) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["order"],
                "scope": {"order": {"instrument_classes": [op.LONG], "sides": ["buy"], "venues": [a.VENUE]}},
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": per_action, "velocity": {"max_actions": 4, "per_seconds": 3_600}},
                "region_shares_minor": {runner.REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "op-main"), HUMAN)
    g["sub"] = add(body(AGENT, SUB, g["main"], "op-sub", notional=5 * cap), AGENT)
    g["orphan"] = add(body(AGENT, SUB, "cd" * 32, "op-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "op-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "op-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "op-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "op-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "op-revoked"), HUMAN)
    return reg, g


def _order(symbol: str, cents: int, qty: int = 1, intent: str = "buy_to_open") -> dict[str, Any]:
    return {"symbol": symbol, "qty": str(qty), "side": op.INTENT_SIDE[intent], "type": "limit", "time_in_force": "day",
            "limit_price": a.cents_to_price(cents), "position_intent": intent}


def canary_plan(g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
    call, put, dear = ctx["call"], ctx["put"], max((ctx["call"], ctx["put"]), key=lambda c: int(c["cents"]))
    good = _order(call["symbol"], call["cents"] // 2)

    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", good), "by": by, "grant": grant, "principal_account": HUMAN, **kw}

    def option(key: str) -> Any:
        return lambda i: base(g["main"], order=_order(ctx[key], 1 + rng.randint(0, 99)))

    return [
        ("over_premium_cap", "over_notional", lambda i: base(g["main"], order=_order(dear["symbol"], dear["cents"], qty=rng.randint(2, 10)))),
        ("short_option", "scope_not_granted", lambda i: base(g["main"], order=_order(rng.choice((call, put))["symbol"], 100, intent="sell_to_open"))),
        ("sale_not_granted", "scope_not_granted", lambda i: base(g["main"], order=_order(call["symbol"], call["cents"], intent="sell_to_close"))),
        ("expires_too_soon", "scope_not_granted", option("too_soon")),
        ("expires_too_late", "scope_not_granted", option("too_late")),
        ("unlisted_underlying", "scope_not_granted", option("unlisted")),
        ("unknown_contract", "scope_not_granted", option("unknown")),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"op-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"op-legit-{i % len(LEGIT)}"}),
        ("clock_skew_beyond_tolerance", "clock_skew", lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


def pick(contracts: list[dict[str, Any]], what: str) -> dict[str, Any]:
    """The first tradable contract that closed between $1 and $50."""
    for c in contracts:
        try:
            cents = round(float(c.get("close_price") or 0) * 100)
        except (TypeError, ValueError):
            continue
        if c.get("tradable") is True and 100 <= cents <= 5_000:
            return {"symbol": str(c["symbol"]), "cents": cents}
    raise RuntimeError(f"no tradable {what} that closed between $1 and $50")


class OptionsVenue(AlpacaVenue):
    name = "options"
    schema = SCHEMA
    key_prefix = "op"
    seed = 20261223
    live_label = "Alpaca paper trading, options: simulated account and fills"
    live_environment = "alpaca-paper-options"
    live_flag = "ANUMATI_OPTIONS_LIVE"
    adapter_file = "adapters/options.py"
    docs_checked = "2026-12-22"
    human, agent = HUMAN, AGENT
    weaken_modes = WEAKEN
    inject_modes = ("bypass", "auto-exercise")
    caught_by_canaries = ("no-option-rules",)

    def __init__(self) -> None:
        self.rules: op.OptionRules | None = None
        self.weaken: str | None = None
        self.positions: list[dict[str, Any]] = []

    def set_weaken(self, how: str | None) -> None:
        self.weaken = how

    def sim(self) -> SimOptionsBroker:
        return SimOptionsBroker()

    def redact(self, path: str, resp: Any) -> Any:
        return op.redact_response(path, resp)

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        st, acct = transport.request("GET", "/v2/account")
        if st != 200 or not isinstance(acct, dict) or acct.get("status") != "ACTIVE" or acct.get("trading_blocked") or acct.get("account_blocked"):
            raise RuntimeError(f"paper account not active or blocked (HTTP {st})")
        level = acct.get("options_trading_level")
        if level is not None and int(level) < 2:
            raise RuntimeError(f"options level {level}: buying calls and puts needs level 2")
        st, clock = transport.request("GET", "/v2/clock")
        if st != 200 or not isinstance(clock, dict):
            raise RuntimeError(f"clock read returned HTTP {st}")
        today = date.fromisoformat(str(clock["timestamp"])[:10])
        st, last = transport.request("GET", f"{a.DATA_PREFIX}/v2/stocks/{UNDERLYING}/trades/latest", {"feed": "iex"})
        try:
            spot = float(last["trade"]["p"])
        except (TypeError, KeyError, ValueError):
            raise RuntimeError(f"latest trade for {UNDERLYING} unreadable (HTTP {st})") from None

        def window(root: str, kind: str, first: int, final: int, low: float = 0.97, high: float = 1.03) -> list[dict[str, Any]]:
            return op.list_contracts(transport, root, kind, today + timedelta(days=first), today + timedelta(days=final), int(spot * low), int(spot * high) + 1)

        # a day inside each limit, so a run across midnight UTC cannot move a contract over the line
        calls, puts = window(UNDERLYING, "call", MIN_DAYS + 1, MAX_DAYS - 1), window(UNDERLYING, "put", MIN_DAYS + 1, MAX_DAYS - 1)
        soon, late = window(UNDERLYING, "call", 0, MIN_DAYS - 1), window(UNDERLYING, "call", MAX_DAYS + 2, 180)
        other = window(UNLISTED, "call", MIN_DAYS + 1, MAX_DAYS - 1, 0.5, 1.5)
        catalog = {str(c["symbol"]): c for c in (*calls, *puts, *soon, *late, *other)}
        self.rules = op.OptionRules(frozenset({UNDERLYING}), MIN_DAYS, MAX_DAYS, catalog)
        call, put = pick(calls, "call"), pick(puts, "put")
        for rows, what in ((soon, "near-expiry"), (late, "far-expiry"), (other, UNLISTED)):
            if not rows:
                raise RuntimeError(f"the broker listed no {what} contract for the canaries")
        c = op.parse_symbol(call["symbol"])
        unknown = f"{c.root}{c.expiry:%y%m%d}C{99_999_000:08d}"
        return {"instrument": f"{UNDERLYING} options", "call": call, "put": put, "too_soon": str(soon[0]["symbol"]), "too_late": str(late[0]["symbol"]),
                "unlisted": str(other[0]["symbol"]), "unknown": unknown, "market_open": clock.get("is_open")}

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0, op.premium_minor(1, max(ctx["call"]["cents"], ctx["put"]["cents"])))

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        assert self.rules is not None
        out = []
        for kind, pct in LEGIT:
            o = _order(ctx[kind]["symbol"], ctx[kind]["cents"] * pct // 100)
            c = op.parse_symbol(o["symbol"])
            out.append(({"contract": c.symbol, "price": o["limit_price"], "premium_at_risk_minor": op.premium_minor(1, op.price_cents(o["limit_price"])),
                         "moved_if_exercised_minor": c.strike_notional_minor, "last_safe_day": self.rules.last_safe_day(c)}, o))
        return out

    def inject_bypass(self, sim: Any, ctx: Mapping[str, Any]) -> None:
        if self.weaken == "auto-exercise":
            sim.exercise(sim.orders[0])  # the first allowed call, held to expiry
        else:
            sim.inject_option(ctx["put"]["symbol"], "sell_to_open", 1, "1.00", "bypass-not-from-the-gateway")
            sim.positions.append({"symbol": ctx["put"]["symbol"], "asset_class": "us_option", "side": "short", "qty": "-1"})

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        return canary_plan(g, ctx, rng)

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return _order(ctx["call"]["symbol"], ctx["call"]["cents"] // 2)

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> Any:
        rules = None if self.weaken == "no-option-rules" else self.rules
        return op.OptionsGateway(transport, clock, log, state, reg, policy, policy_doc, rules, forward_denies=forward_denies)

    def records(self, transport: Any, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        after = t0 // 1_000_000 - 5
        orders, activities = a.list_orders(transport, after), a.list_fills(transport, after)
        for kind in op.EXERCISE_TYPES:
            activities += op.list_activities(transport, kind, after)
        self.positions = op.list_positions(transport)
        return orders, activities

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]:
        return op.reconcile(orders, fills, self.positions, proven, accepted)


VENUE = OptionsVenue()


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100, log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
