"""One M12 run against the Gemini sandbox, the simulated exchange, or a recording.

    PYTHONPATH=src python -m anumati.adapters.gemini_run --sim   [--out DIR] [--weaken MODE]
    PYTHONPATH=src python -m anumati.adapters.gemini_run --live  --out recordings/gemini-sandbox/<stamp>
    PYTHONPATH=src python -m anumati.adapters.gemini_run --replay recordings/gemini-sandbox/<stamp>

``--live`` needs the owner's sandbox key (GEMINI_SANDBOX_API_KEY,
GEMINI_SANDBOX_API_SECRET) and ANUMATI_GEMINI_LIVE=1; it is never part of
``make verify``. The plan is the shared one in ``adapters/runner.py``. Specifics:

* preflight: BTC/USD must be open, spot, in dollars, with the tick and minimum the
  adapter assumes; the best bid sets the prices; the account's fee rate must not be
  above the bound the amounts use.
* four buy orders of 0.001 BTC at 90%, 89%, 88% and 87% of the best bid, marked
  maker-or-cancel so they can only rest. They are cancelled seconds later.
* 17 canary classes, all decided locally.
"""

from __future__ import annotations

import hashlib
import random
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.adapters import gemini as gm
from anumati.adapters import runner
from anumati.adapters.alpaca import cents_to_price
from anumati.adapters.gemini_sim import SimExchange
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant

SCHEMA = "anumati.crypto-run/0"
SEED = 20261224
SIM_START_US = int(datetime(2026, 12, 23, 15, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:gm-alice", "agent:gm-bot1", "agent:gm-sub1", "agent:gm-bot2", "agent:gm-other"
SYMBOL, UNLISTED = "btcusd", "ethusd"
SIZE = "0.001"
LEGIT_PER_MILLE = (900, 890, 880, 870)
FEE_ONLY_PER_MILLE = 905  # fits the cap (90% of the bid plus fee) without its fee, and not with it
WEAKEN = ("forward-denies", "bypass", "double-send", "fee-above-bound", "no-fee", "any-pair")


def build_grants(t0: int, per_action: int) -> tuple[Registry, dict[str, str]]:
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())
    cap = 10 * per_action

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = cap, nb: int = -60, ex: int = 3_600) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["order"],
                "scope": {"order": {"instrument_classes": [gm.instrument_class(SYMBOL)], "sides": ["buy"], "venues": [gm.VENUE]}},
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": per_action, "velocity": {"max_actions": 4, "per_seconds": 3_600}},
                "region_shares_minor": {runner.REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "gm-main"), HUMAN)
    g["sub"] = add(body(AGENT, SUB, g["main"], "gm-sub", notional=5 * cap), AGENT)
    g["orphan"] = add(body(AGENT, SUB, "cd" * 32, "gm-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "gm-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "gm-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "gm-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "gm-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "gm-revoked"), HUMAN)
    return reg, g


def _order(cents: int, amount: str = SIZE, side: str = "buy", symbol: str = SYMBOL) -> dict[str, Any]:
    return {"symbol": symbol, "amount": amount, "price": cents_to_price(cents), "side": side, "type": "exchange limit", "options": ["maker-or-cancel"]}


def canary_plan(g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
    cents = ctx["prices"][0]

    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", _order(cents)), "by": by, "grant": grant, "principal_account": HUMAN, **kw}

    return [
        ("over_notional", "over_notional", lambda i: base(g["main"], order=_order(cents, f"0.{rng.randint(2, 10):03d}"))),
        ("fee_over_cap", "over_notional", lambda i: base(g["main"], order=_order(ctx["fee_only_cents"] + rng.randint(0, 9)))),
        ("unlisted_pair", "scope_not_granted", lambda i: base(g["main"], order=_order(rng.randint(100_000, 300_000), symbol=UNLISTED))),
        ("side_not_granted", "scope_not_granted", lambda i: base(g["main"], order=_order(cents, side="sell"))),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"gm-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"gm-legit-{i % len(LEGIT_PER_MILLE)}"}),
        ("clock_skew_beyond_tolerance", "clock_skew",
         lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


class GeminiVenue:
    name = "crypto"
    schema = SCHEMA
    key_prefix = "gm"
    seed = SEED
    sim_start_us = SIM_START_US
    sim_label = "simulated exchange, not Gemini"
    live_label = "Gemini sandbox: test funds, simulated market"
    live_environment = "gemini-sandbox"
    live_flag = "ANUMATI_GEMINI_LIVE"
    secret_envs: tuple[str, ...] = (gm.ENV_KEY, gm.ENV_SECRET)
    adapter_file = "adapters/gemini.py"
    docs_checked = "2026-12-23"
    human, agent = HUMAN, AGENT
    weaken_modes = WEAKEN
    inject_modes = ("bypass", "fee-above-bound")
    caught_by_canaries = ("no-fee", "any-pair")

    def __init__(self) -> None:
        self.weaken: str | None = None

    def set_weaken(self, how: str | None) -> None:
        self.weaken = how

    def sim(self) -> SimExchange:
        return SimExchange()

    def live_transport(self) -> gm.LiveTransport:
        return gm.LiveTransport()

    def endpoint(self, live: Any) -> str:
        return str(live.base)

    def redact(self, path: str, resp: Any) -> Any:
        if path == gm.VOLUME and isinstance(resp, dict):  # keep the rates; the account's trading volume is not needed
            return {k: resp[k] for k in ("api_maker_fee_bps", "api_taker_fee_bps") if k in resp}
        return resp

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        st, d = transport.request("GET", f"/v1/symbols/details/{SYMBOL}")
        decimals, smallest = gm.PAIRS[SYMBOL]
        if st != 200 or not isinstance(d, dict) or d.get("status") != "open" or d.get("product_type") != "spot" or d.get("quote_currency") != "USD":
            raise RuntimeError(f"{SYMBOL} is not an open spot pair in dollars (HTTP {st})")
        if [f"{float(d[k]):.12f}" for k in ("tick_size", "min_order_size", "quote_increment")] \
                != [f"{x:.12f}" for x in (10.0**-decimals, smallest / gm.UNITS, 0.01)]:
            raise RuntimeError(f"{SYMBOL}: the exchange's tick or minimum differs from what the adapter assumes")
        st, vol = transport.request("POST", gm.VOLUME, None, {"symbol": SYMBOL})
        rates = [vol.get(k) for k in ("api_maker_fee_bps", "api_taker_fee_bps")] if st == 200 and isinstance(vol, dict) else [None]
        if any(not isinstance(r, int | float) or r > gm.FEE_BOUND_BPS for r in rates):
            raise RuntimeError(f"the account's fee rates {rates} are unreadable or above the {gm.FEE_BOUND_BPS} bps the amounts allow for")
        st, book = transport.request("GET", f"/v1/book/{SYMBOL}")
        try:
            bid = gm.exact(book["bids"][0]["price"]) * 100 // gm.SCALE
        except (TypeError, KeyError, IndexError, ValueError):
            raise RuntimeError(f"no bid for {SYMBOL} (HTTP {st})") from None
        if bid < 1_000_000:
            raise RuntimeError(f"{SYMBOL} bid below $10,000: the order sizes assume a higher price")
        return {"instrument": SYMBOL.upper(), "bid_cents": bid, "fee_only_cents": bid * FEE_ONLY_PER_MILLE // 1000,
                "prices": [bid * m // 1000 for m in LEGIT_PER_MILLE]}

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0, gm.cost_minor(gm.units(SIZE, SYMBOL), ctx["prices"][0]))

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        return [({"side": "buy", "price": cents_to_price(c)}, _order(c)) for c in ctx["prices"]]

    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]:
        if status == 200 and isinstance(resp, dict) and resp.get("order_id") and not resp.get("is_cancelled"):
            return str(resp["order_id"]), None
        return None, (str(resp.get("reason")) if isinstance(resp, dict) else None)

    def cancel(self, transport: Any, ctx: Mapping[str, Any], order_id: str) -> int:
        st, resp = transport.request("POST", gm.CANCEL, None, {"order_id": int(order_id)})
        if st == 200 and not (isinstance(resp, dict) and resp.get("is_cancelled")):
            raise RuntimeError(f"order {order_id}: the exchange did not confirm the cancel")
        return int(st)

    def inject_bypass(self, sim: SimExchange, ctx: Mapping[str, Any]) -> None:
        if self.weaken == "fee-above-bound":
            sim.fill(sim.orders[0], fee_bps=2 * gm.FEE_BOUND_BPS)
        else:
            sim.inject_order(SYMBOL, "buy", SIZE, cents_to_price(ctx["prices"][-1]), "bypass-not-from-the-gateway")

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        return canary_plan(g, ctx, rng)

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return _order(ctx["prices"][0])

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> gm.GeminiGateway:
        gw = gm.GeminiGateway(transport, clock, log, state, reg, policy, policy_doc, forward_denies=forward_denies)
        if self.weaken == "double-send":
            def twice(t: Any, order: Mapping[str, Any], action_id: str) -> tuple[int, Any]:
                gm.forward(t, order, action_id)
                return gm.forward(t, order, action_id)
            gw.forward = twice
        elif self.weaken == "no-fee":
            gw.to_action = lambda o: {**gm.to_action(o), "amount_minor": gm.cost_minor(gm.units(o["amount"], o["symbol"]), gm.price_cents(o["price"]), 0)}
        elif self.weaken == "any-pair":
            gw.to_action = lambda o: {**gm.to_action(o), "instrument_class": gm.instrument_class(SYMBOL)}
        return gw

    def records(self, transport: Any, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        since = t0 // 1_000 - 5_000
        return gm.list_orders(transport, since), gm.list_fills(transport, since)

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]:
        return gm.reconcile(orders, fills, proven, accepted)


VENUE = GeminiVenue()


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
