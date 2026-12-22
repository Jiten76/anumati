"""One M3 run against Alpaca paper trading, the simulated broker, or a recording.

    PYTHONPATH=src python -m anumati.adapters.alpaca_run --sim   [--out DIR] [--weaken forward-denies|bypass]
    PYTHONPATH=src python -m anumati.adapters.alpaca_run --live  --out recordings/alpaca-paper/<stamp>
    PYTHONPATH=src python -m anumati.adapters.alpaca_run --replay recordings/alpaca-paper/<stamp>

``--live`` needs the owner's paper key (ALPACA_PAPER_KEY_ID, ALPACA_PAPER_SECRET_KEY)
and ANUMATI_ALPACA_LIVE=1; it is never part of ``make verify``. The plan is the
shared one in ``adapters/runner.py``. Alpaca specifics:

* preflight: the account must be active and not blocked; the clock is read and
  recorded; the first tradable symbol of SPY, AAPL, MSFT is chosen; its latest
  trade (IEX feed) sets the prices.
* four buy limit orders, one share each, at 90%, 89%, 88% and 87% of the latest
  trade. They rest (or queue while the market is closed) and are cancelled
  seconds later. All four are buys: Alpaca rejects an order opposite an open
  order in the same symbol as a potential wash trade.
* 15 canary classes, all decided locally; the grant is buy-only, so a sell is the
  scope canary.
"""

from __future__ import annotations

import hashlib
import random
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.adapters import alpaca as a
from anumati.adapters import runner
from anumati.adapters.alpaca_sim import SimBroker
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant

SCHEMA = "anumati.alpaca-run/0"
SEED = 20261222
SIM_START_US = int(datetime(2026, 12, 21, 15, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:ap-alice", "agent:ap-bot1", "agent:ap-sub1", "agent:ap-bot2", "agent:ap-other"
CANDIDATES = ("SPY", "AAPL", "MSFT")
LEGIT_PERCENT = (90, 89, 88, 87)


def build_grants(t0: int, last_cents: int) -> tuple[Registry, dict[str, str]]:
    """One share at the last trade fits the per-action cap; ten fit the notional cap."""
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())
    per_action, notional = last_cents, 10 * last_cents

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = notional, velocity: int = 4,
             nb: int = -60, ex: int = 3_600) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["order"],
                "scope": {"order": {"instrument_classes": ["us_equity"], "sides": ["buy"], "venues": [a.VENUE]}},
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": per_action,
                           "velocity": {"max_actions": velocity, "per_seconds": 3_600}},
                "region_shares_minor": {runner.REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "ap-main"), HUMAN)
    g["sub"] = add(body(AGENT, SUB, g["main"], "ap-sub", notional=5 * notional), AGENT)
    g["orphan"] = add(body(AGENT, SUB, "cd" * 32, "ap-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "ap-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "ap-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "ap-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "ap-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "ap-revoked"), HUMAN)
    return reg, g


def _order(symbol: str, price: str, qty: int = 1, side: str = "buy") -> dict[str, Any]:
    return {"symbol": symbol, "qty": str(qty), "side": side, "type": "limit", "time_in_force": "day", "limit_price": price}


def canary_plan(g: Mapping[str, str], symbol: str, price: str, rng: random.Random) -> runner.CanaryPlan:
    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", _order(symbol, price)), "by": by, "grant": grant, "principal_account": HUMAN, **kw}

    return [
        ("over_notional", "over_notional", lambda i: base(g["main"], order=_order(symbol, price, qty=rng.randint(2, 10)))),
        ("side_not_granted", "scope_not_granted", lambda i: base(g["main"], order=_order(symbol, price, side="sell"))),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"ap-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"ap-legit-{i % len(LEGIT_PERCENT)}"}),
        ("clock_skew_beyond_tolerance", "clock_skew",
         lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


class AlpacaVenue:
    name = "alpaca"
    schema = SCHEMA
    key_prefix = "ap"
    seed = SEED
    sim_start_us = SIM_START_US
    sim_label = "simulated broker, not Alpaca"
    live_label = "Alpaca paper trading: simulated account and fills"
    live_environment = "alpaca-paper"
    live_flag = "ANUMATI_ALPACA_LIVE"
    secret_envs: tuple[str, ...] = (a.ENV_KEY_ID, a.ENV_SECRET)
    adapter_file = "adapters/alpaca.py"
    human, agent = HUMAN, AGENT

    def sim(self) -> SimBroker:
        return SimBroker()

    def live_transport(self) -> a.LiveTransport:
        return a.LiveTransport()

    def endpoint(self, live: Any) -> str:
        return f"{live.trading_base} (market data: {live.data_base})"

    def redact(self, path: str, resp: Any) -> Any:
        return a.redact_response(path, resp)

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        st, acct = transport.request("GET", "/v2/account")
        if st != 200 or not isinstance(acct, dict) or acct.get("status") != "ACTIVE" or acct.get("trading_blocked") or acct.get("account_blocked"):
            raise RuntimeError(f"paper account not active or blocked (HTTP {st})")
        st, clock = transport.request("GET", "/v2/clock")
        if st != 200:
            failures.append(f"clock read returned HTTP {st}")
        symbol = None
        for sym in CANDIDATES:
            st, asset = transport.request("GET", f"/v2/assets/{sym}")
            if st == 200 and isinstance(asset, dict) and asset.get("tradable") and asset.get("status") == "active":
                symbol = sym
                break
        if symbol is None:
            raise RuntimeError("none of the candidate symbols is tradable")
        st, last = transport.request("GET", f"{a.DATA_PREFIX}/v2/stocks/{symbol}/trades/latest", {"feed": "iex"})
        try:
            last_cents = round(float(last["trade"]["p"]) * 100)
        except (TypeError, KeyError, ValueError):
            raise RuntimeError(f"latest trade for {symbol} unreadable (HTTP {st})") from None
        if last_cents < 1_000:
            raise RuntimeError(f"{symbol} last trade below $10: the price plan assumes a higher-priced symbol")
        prices = [a.cents_to_price(last_cents * pct // 100) for pct in LEGIT_PERCENT]
        return {"instrument": symbol, "last_cents": last_cents, "prices": prices,
                "market_open": clock.get("is_open") if isinstance(clock, dict) else None}

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0, ctx["last_cents"])

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        return [({"side": "buy", "price": p}, _order(ctx["instrument"], p)) for p in ctx["prices"]]

    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]:
        if status == 200 and isinstance(resp, dict) and resp.get("id"):
            return str(resp["id"]), None
        return None, (f"{resp.get('code')}: {resp.get('message')}" if isinstance(resp, dict) else None)

    def cancel(self, transport: Any, ctx: Mapping[str, Any], order_id: str) -> int:
        st, _ = transport.request("DELETE", f"{a.ORDERS_PATH}/{order_id}")
        return int(st)

    def inject_bypass(self, sim: SimBroker, ctx: Mapping[str, Any]) -> None:
        sim.inject_order(ctx["instrument"], "buy", 1, ctx["prices"][-1], "bypass-not-from-the-gateway")

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        return canary_plan(g, ctx["instrument"], ctx["prices"][0], rng)

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return _order(ctx["instrument"], ctx["prices"][0])

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> a.AlpacaGateway:
        return a.AlpacaGateway(transport, clock, log, state, reg, policy, policy_doc, forward_denies=forward_denies)

    def records(self, transport: Any, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        after = t0 // 1_000_000 - 5
        return a.list_orders(transport, after), a.list_fills(transport, after)

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]:
        return a.reconcile(orders, fills, proven, accepted)


VENUE = AlpacaVenue()
summary = runner.summary


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
