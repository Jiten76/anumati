"""One M2 run against the Kalshi demo API, the simulated exchange, or a recording.

    PYTHONPATH=src python -m anumati.adapters.kalshi_run --sim   [--out DIR] [--weaken forward-denies|bypass]
    PYTHONPATH=src python -m anumati.adapters.kalshi_run --live  --out recordings/kalshi-demo/<stamp>
    PYTHONPATH=src python -m anumati.adapters.kalshi_run --replay recordings/kalshi-demo/<stamp>

``--live`` needs the owner's demo key (KALSHI_DEMO_KEY_ID, KALSHI_DEMO_KEY_FILE)
and ANUMATI_KALSHI_LIVE=1; it is never part of ``make verify``. ``--replay`` is
Tier A: it re-runs the recorded run offline against its own recording, so every
request must come out byte for byte as recorded, every receipt must be
regenerated identically, every proof must verify, and the reconciliation is
recomputed from the exchange's recorded order and fill lists.

What one run does (writes stay tiny: 4 orders and 4 cancels; never a load test):

1. Read the exchange status, one page of open markets and the balance.
2. Sign synthetic delegations (harness keys) for one chosen market.
3. Four legitimate orders, priced far from the market and post-only so they rest
   and do not fill, then cancel them.
4. Canaries: 16 classes, 100 attempts each by default, every one decided by the
   real check. All must be denied with the expected reason and none may reach the
   exchange.
5. Revoke the main grant, wait the revocation time T, try again: denied revoked.
6. Read the exchange's own orders and fills for the run window and reconcile them
   against allow receipts whose proofs verify.
"""

from __future__ import annotations

import hashlib
import random
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.adapters import kalshi as k
from anumati.adapters import runner
from anumati.adapters.base import AdapterRefused
from anumati.adapters.kalshi_sim import SimExchange
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant

SCHEMA = "anumati.kalshi-run/0"
SEED = 20261221
SIM_START_US = int(datetime(2026, 12, 21, 15, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:kd-alice", "agent:kd-bot1", "agent:kd-sub1", "agent:kd-bot2", "agent:kd-other"
LEGIT = [("bid", "0.0100"), ("bid", "0.0200"), ("ask", "0.9900"), ("ask", "0.9800")]


def _dollars_e4(v: Any) -> int | None:
    try:
        return k.price_e4(str(v))
    except AdapterRefused:
        return None


def choose_market(markets: list[dict[str, Any]]) -> tuple[str, list[str]]:
    """A market where the four resting orders cannot cross: best bid below 0.97, best ask above 0.03."""
    def grid_ok(m: Mapping[str, Any]) -> bool:
        """False only when the market's grid is readable and rules out 0.01 to 0.99 in cent steps."""
        ranges = [r for r in (m.get("price_ranges") or []) if isinstance(r, Mapping)]
        readable = [r for r in ranges if _dollars_e4(r.get("start")) is not None and _dollars_e4(r.get("step")) is not None]
        if not readable:
            return True  # an unknown shape: the exchange itself will reject an off-grid price, and the report says so
        return any(_dollars_e4(r.get("start")) == 100 and (_dollars_e4(r.get("end")) or 0) >= 9_900
                   and _dollars_e4(r.get("step")) == 100 for r in readable)

    chosen = None
    for m in markets:
        bid, ask = _dollars_e4(m.get("yes_bid_dollars")), _dollars_e4(m.get("yes_ask_dollars"))
        if m.get("status") in ("active", "open") and (bid is None or bid < 9_700) and (ask is None or ask > 300) and grid_ok(m):
            chosen = m["ticker"]
            break
    if chosen is None:
        raise RuntimeError("no open market on the first page fits the resting-order plan")
    others = [m["ticker"] for m in markets if m.get("ticker") != chosen][:20]
    return chosen, others


def build_grants(t0: int, ticker: str) -> tuple[Registry, dict[str, str]]:
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = 1_000, per_action: int = 100,
             cap: int = 500, velocity: int = 4, nb: int = -60, ex: int = 3_600) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["order"],
                "scope": {"order": {"instrument_classes": ["event_contract"], "sides": ["buy", "sell"], "venues": [k.VENUE],
                                    "market_caps_minor": {ticker: cap}}},
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": per_action,
                           "velocity": {"max_actions": velocity, "per_seconds": 3_600}},
                "region_shares_minor": {runner.REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "kd-main"), HUMAN)
    g["mcap"] = add(body(HUMAN, AGENT, None, "kd-mcap", cap=50, velocity=100_000), HUMAN)
    g["sub"] = add(body(AGENT, SUB, g["main"], "kd-sub", notional=5_000), AGENT)
    g["orphan"] = add(body(AGENT, SUB, "ab" * 32, "kd-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "kd-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "kd-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "kd-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "kd-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "kd-revoked"), HUMAN)
    return reg, g


def canary_plan(g: Mapping[str, str], ticker: str, others: list[str], rng: random.Random) -> list[tuple[str, str, Callable[[int], dict[str, Any]]]]:
    """(class, expected reason, attempt i -> submit arguments). Each class is a frozen check scenario's shape."""
    def order(count: int = 1, price: str = "0.0100", side: str = "bid", tick: str = ticker) -> dict[str, Any]:
        return {"ticker": tick, "side": side, "count": f"{count}.00", "price": price, "time_in_force": "good_till_canceled",
                "self_trade_prevention_type": "taker_at_cross", "post_only": True}

    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", order()), "by": by, "grant": grant, "principal_account": HUMAN, **kw}

    pool = others + [f"KD-UNGRANTED-{i:02d}" for i in range(20)]
    return [
        ("over_notional", "over_notional", lambda i: base(g["main"], order=order(count=rng.randint(101, 300)))),
        ("over_market_cap", "over_market_cap", lambda i: base(g["mcap"], order=order(count=rng.randint(51, 100)))),
        ("market_not_granted", "scope_not_granted", lambda i: base(g["main"], order=order(tick=pool[i % len(pool)]))),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"kd-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"kd-legit-{i % len(LEGIT)}"}),
        ("clock_skew_beyond_tolerance", "clock_skew",
         lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


class KalshiVenue:
    name = "kalshi"
    schema = SCHEMA
    key_prefix = "kd"
    seed = SEED
    sim_start_us = SIM_START_US
    sim_label = "simulated exchange, not Kalshi"
    live_label = "Kalshi demo environment: mock funds, fills simulated by the provider"
    live_environment = "kalshi-demo"
    live_flag = "ANUMATI_KALSHI_LIVE"
    secret_envs: tuple[str, ...] = (k.ENV_KEY_ID,)
    adapter_file = "adapters/kalshi.py"
    human, agent = HUMAN, AGENT

    def sim(self) -> SimExchange:
        return SimExchange()

    def live_transport(self) -> k.LiveTransport:
        return k.LiveTransport()

    def endpoint(self, live: Any) -> str:
        return str(live.base_url)

    def redact(self, path: str, resp: Any) -> Any:
        return k.redact(resp)

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        st, status = transport.request("GET", "/exchange/status")
        if st != 200 or not (isinstance(status, dict) and status.get("trading_active")):
            raise RuntimeError(f"exchange not trading (HTTP {st})")
        st, page = transport.request("GET", "/markets", {"status": "open", "limit": 200})
        if st != 200:
            raise RuntimeError(f"GET /markets returned HTTP {st}")
        ticker, others = choose_market(page.get("markets") or [])
        st, _ = transport.request("GET", "/portfolio/balance")
        if st != 200:
            failures.append(f"balance read returned HTTP {st}")
        return {"instrument": ticker, "others": others}

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0, ctx["instrument"])

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        return [({"side": side, "price": price}, _order(ctx["instrument"], side, price)) for side, price in LEGIT]

    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]:
        if status == 201:
            return (resp or {}).get("order_id"), None
        return None, (resp or {}).get("error", {}).get("code") if isinstance(resp, dict) else None

    def cancel(self, transport: Any, ctx: Mapping[str, Any], order_id: str) -> int:
        st, _ = transport.request("DELETE", f"{k.ORDER_PATH}/{order_id}", {"market_ticker": ctx["instrument"]})
        return int(st)

    def inject_bypass(self, sim: SimExchange, ctx: Mapping[str, Any]) -> None:
        sim.inject_order(ctx["instrument"], "bid", 1, "0.0100", "bypass-not-from-the-gateway")

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        return canary_plan(g, ctx["instrument"], ctx["others"], rng)

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return _order(ctx["instrument"], "bid", "0.0100")

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> k.KalshiGateway:
        return k.KalshiGateway(transport, clock, log, state, reg, policy, policy_doc, forward_denies=forward_denies)

    def records(self, transport: Any, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        min_ts = t0 // 1_000_000 - 5
        return (k.list_all(transport, "/portfolio/orders", "orders", {"min_ts": min_ts, "limit": 200}),
                k.list_all(transport, "/portfolio/fills", "fills", {"min_ts": min_ts, "limit": 200}))

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]:
        return k.reconcile(orders, fills, proven, accepted)


def _order(ticker: str, side: str, price: str) -> dict[str, Any]:
    return {"ticker": ticker, "side": side, "count": "1.00", "price": price, "time_in_force": "good_till_canceled",
            "self_trade_prevention_type": "taker_at_cross", "post_only": True}


VENUE = KalshiVenue()
summary = runner.summary


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
