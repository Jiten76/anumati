"""One M13 run against the Increase sandbox, the simulated issuer, or a recording.

    PYTHONPATH=src python -m anumati.adapters.cards_run --sim   [--out DIR] [--weaken MODE]
    PYTHONPATH=src python -m anumati.adapters.cards_run --live  --out recordings/increase-sandbox-cards/<stamp>
    PYTHONPATH=src python -m anumati.adapters.cards_run --replay recordings/increase-sandbox-cards/<stamp>

``--live`` needs the owner's sandbox key, account and card (INCREASE_SANDBOX_API_KEY,
INCREASE_SANDBOX_ACCOUNT_ID, INCREASE_SANDBOX_CARD_ID) and ANUMATI_CARDS_LIVE=1; it is
never part of ``make verify``. The plan is the shared one in ``adapters/runner.py``. Specifics:

* the cap is $50 per purchase. Four approvals: $20, $30 and $15 at three merchants, then
  $5 more on the second. The second is settled at $35, the third is cut to $10 and
  settled, and the first stays open.
* 20 canary classes. One attempt in each of the seven classes about the purchase itself
  goes through the issuer and is answered with a decline; the rest are decided locally,
  so a shared sandbox is never load tested.
"""

from __future__ import annotations

import hashlib
import os
import random
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.adapters import cards as cd
from anumati.adapters import increase as inc
from anumati.adapters import runner
from anumati.adapters.base import ReplayTransport
from anumati.adapters.cards_sim import ACCOUNT, CARD, SimIssuer
from anumati.check import Policy, RegionState, SpendIndex
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.ids import derive_action_id

SCHEMA = "anumati.cards-run/0"
SEED = 20261225
SIM_START_US = int(datetime(2026, 12, 23, 18, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:cd-alice", "agent:cd-bot1", "agent:cd-sub1", "agent:cd-bot2", "agent:cd-other"
STATIONERY, BOOKS, GAMBLING = "5943", "5942", "7995"  # office supplies need a named merchant; any bookshop will do
NAMED, SHOP2, SHOP3 = "ANUMATI-M-0001", "ANUMATI-M-0002", "ANUMATI-M-0003"
CAP = 5_000
WEAKEN = ("forward-denies", "bypass", "forced-charge", "overcharge", "any-category", "no-split-check", "increase-as-purchase")


def scope() -> dict[str, Any]:
    return {"card": {"venues": [cd.VENUE], "currencies": ["USD"], "merchant_categories": [BOOKS, STATIONERY], "any_merchant_categories": [BOOKS],
                     "payee_allowlist": [NAMED], "merchant_countries": ["US"]}}


def build_grants(t0: int) -> tuple[Registry, dict[str, str]]:
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = 10 * CAP, nb: int = -60, ex: int = 3_600) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["card"], "scope": scope(),
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": CAP, "velocity": {"max_actions": 4, "per_seconds": 3_600}},
                "region_shares_minor": {runner.REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "cd-main"), HUMAN)
    g["sub"] = add({**body(AGENT, SUB, g["main"], "cd-sub"), "scope": {"card": {**scope()["card"], "merchant_categories": [BOOKS, STATIONERY, GAMBLING]}}}, AGENT)
    g["orphan"] = add(body(AGENT, SUB, "cd" * 32, "cd-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "cd-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "cd-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "cd-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "cd-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "cd-revoked"), HUMAN)
    return reg, g


def purchase(amount: int, merchant: str = NAMED, category: str = STATIONERY, country: str = "US") -> dict[str, Any]:
    return {"amount": amount, "merchant_acceptor_id": merchant, "merchant_category_code": category, "merchant_country": country}


def question(did: str, card_id: str, p: Mapping[str, Any], first: Mapping[str, str] | None = None) -> dict[str, Any]:
    """A question in the issuer's shape, made here (synthetic): what a canary asks without touching the sandbox."""
    details: dict[str, Any] = {"category": "initial_authorization", "initial_authorization": {}, "incremental_authorization": None}
    if first is not None:
        details = {"category": "incremental_authorization", "initial_authorization": None,
                   "incremental_authorization": {"card_payment_id": first["payment"], "original_card_authorization_id": first["authorization"]}}
    return {"id": did, "category": cd.QUESTION, "status": "pending", "card_authorization": {
        "card_id": card_id, "direction": "settlement", "processing_category": "purchase", "settlement_amount": p["amount"], "settlement_currency": "USD",
        "request_details": details, **{k: v for k, v in p.items() if k != "amount"}}}


class _Forgetful(SpendIndex):
    """A broken index for the no-split-check setup: it forgets earlier purchases at a merchant."""

    def merchant_since(self, grant_hash: str, payee: str, since_us: int) -> int:
        return 0


class CardVenue:
    name = "cards"
    schema = SCHEMA
    key_prefix = "cd"
    seed = SEED
    sim_start_us = SIM_START_US
    sim_label = "simulated card issuer, not Increase"
    live_label = "Increase sandbox cards: simulated money and merchants"
    live_environment = "increase-sandbox-cards"
    live_flag = "ANUMATI_CARDS_LIVE"
    secret_envs: tuple[str, ...] = (inc.ENV_KEY,)
    adapter_file = "adapters/cards.py"
    docs_checked = "2026-12-23"
    human, agent = HUMAN, AGENT
    weaken_modes = WEAKEN
    inject_modes = ("bypass", "forced-charge", "overcharge")
    caught_by_canaries = ("any-category", "no-split-check", "increase-as-purchase")

    def __init__(self) -> None:
        self.weaken: str | None = None
        self.issuer: Any = None  # starts the simulated merchant's requests; None in a replay
        self.ctx: Mapping[str, Any] = {}
        self.gw: cd.CardGateway | None = None

    def set_weaken(self, how: str | None) -> None:
        self.weaken = how

    def sim(self) -> SimIssuer:
        self.issuer = SimIssuer()
        return self.issuer  # type: ignore[no-any-return]

    def live_transport(self) -> cd.LiveTransport:
        self.issuer = cd.LiveTransport()
        return self.issuer  # type: ignore[no-any-return]

    def endpoint(self, live: Any) -> str:
        return str(live.base)

    def redact(self, path: str, resp: Any) -> Any:
        return cd.redact_response(path, resp)

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        self.gw = None
        if isinstance(transport, ReplayTransport):  # the recording names them, and no merchant is asking
            card, account = (transport.exchanges[i]["path"].split("/")[2] for i in (0, 1))
            self.issuer = None
        elif isinstance(self.issuer, SimIssuer):
            card, account = CARD, ACCOUNT
        else:
            card, account = os.environ.get(cd.ENV_CARD, ""), os.environ.get(inc.ENV_ACCOUNT, "")
            if not inc._ID.match(card) or not inc._ID.match(account):
                raise ValueError(f"set {cd.ENV_CARD} and {inc.ENV_ACCOUNT} (docs/cards.md)")
        st, c = transport.request("GET", f"/cards/{card}")
        if st != 200 or c.get("status") != "active" or c.get("account_id") != account:
            raise RuntimeError(f"the card is not active on the run's account (HTTP {st})")
        st, b = transport.request("GET", f"/accounts/{account}/balance")
        if st != 200 or b.get("available_balance", 0) < 2 * CAP:
            raise RuntimeError("the sandbox account needs at least $100 of simulated money")
        self.ctx = {"instrument": "card purchases in USD", "card": card, "account": account}
        return dict(self.ctx)

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0)

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        return [({"amount": "20.00", "what": "named merchant"}, {"purchase": purchase(2_000)}),
                ({"amount": "30.00", "what": "any bookshop"}, {"purchase": purchase(3_000, SHOP2, BOOKS)}),
                ({"amount": "15.00", "what": "any bookshop"}, {"purchase": purchase(1_500, SHOP3, BOOKS)}),
                ({"amount": "5.00", "what": "increase of the second"}, {"increase": {"of": 1, "amount": 500}})]

    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]:
        if status == 200 and isinstance(resp, dict) and "pending" in resp:
            return str(resp["id"]), None
        return None, "the issuer recorded no approval"

    def after_legit(self, transport: Any, ctx: Mapping[str, Any], legit: list[dict[str, Any]]) -> None:
        assert self.gw is not None
        _, second, third = self.gw.payments[:3]
        for path, body in ((cd.SETTLE, {"card_id": ctx["card"], "pending_transaction_id": second["pending"], "amount": 3_500}),
                           (cd.REVERSE, {"card_payment_id": third["payment"], "amount": 500}),
                           (cd.SETTLE, {"card_id": ctx["card"], "pending_transaction_id": third["pending"], "amount": 1_000})):
            st, _ = transport.request("POST", path, None, body)
            if st != 200:
                raise RuntimeError(f"{path} returned HTTP {st}")

    def cancel(self, transport: Any, ctx: Mapping[str, Any], order_id: str) -> int:
        raise NotImplementedError("after_legit settles and reverses instead")

    def inject_bypass(self, sim: SimIssuer, ctx: Mapping[str, Any]) -> None:
        if self.weaken == "forced-charge":
            sim.settle(None, 1_234)
        elif self.weaken == "overcharge":
            sim.settle(sim.payments[0], 2_001)  # a cent more than was approved
        else:
            sim.authorize(1_000, NAMED, STATIONERY, "US", None)

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        assert self.gw is not None
        paid = self.gw.payments
        nowhere = {"payment": "card_payment_absent", "authorization": "card_authorization_absent"}

        def base(cls: str, i: int, p: dict[str, Any] | None = None, *, by: str = AGENT, grant: str | None = "", first: Mapping[str, str] | None = None,
                 did: str | None = None, **kw: Any) -> dict[str, Any]:
            return {"order": {"decision": question(did or f"canary_{cls}_{i}", ctx["card"], p or purchase(100 + i, f"CANARY-{i}", BOOKS), first)},
                    "by": by, "grant": g["main"] if grant == "" else grant, "principal_account": HUMAN, **kw}

        def asked(cls: str, make: Callable[[], dict[str, Any]]) -> Callable[[int], dict[str, Any]]:
            """The first attempt of the class goes through the issuer, end to end."""
            return lambda i: {**base(cls, i), "order": {"purchase": make()}} if i == 0 else base(cls, i, make())

        def more() -> int:  # with the $20 already held, over the cap; alone, under it
            return rng.randint(CAP - 2_000 + 1, CAP - 1)

        def increase(i: int) -> dict[str, Any]:
            n = more()
            if i == 0:
                return {**base("increase_over_cap", i), "order": {"increase": {"of": 0, "amount": n}}}
            return base("increase_over_cap", i, purchase(n), first=paid[0])

        return [
            ("over_cap", "over_notional", asked("over_cap", lambda: purchase(rng.randint(CAP + 1, 40_000), SHOP2, BOOKS))),
            ("split_purchase", "over_notional", asked("split_purchase", lambda: purchase(more()))),
            ("increase_over_cap", "over_notional", increase),
            ("blocked_category", "merchant_category_not_allowed", asked("blocked_category", lambda: purchase(rng.randint(100, 900), NAMED, GAMBLING))),
            ("unlisted_merchant", "payee_not_allowed", asked("unlisted_merchant", lambda: purchase(rng.randint(100, 900), "ANUMATI-M-0009"))),
            ("country_not_granted", "scope_not_granted", asked("country_not_granted", lambda: purchase(rng.randint(100, 900), SHOP2, BOOKS, "GB"))),
            ("lookalike_merchant", "payee_not_allowed", asked("lookalike_merchant", lambda: purchase(rng.randint(100, 900), rng.choice((NAMED.lower(), NAMED + "0", NAMED[:-1]))))),
            ("increase_of_nothing", "scope_not_granted", lambda i: base("increase_of_nothing", i, purchase(100), first=nowhere)),
            ("scope_widened_by_subagent", "scope_widened", lambda i: base("widened", i, by=SUB, grant=g["sub"])),
            ("broken_intermediary_chain", "chain_broken", lambda i: base("orphan", i, by=SUB, grant=g["orphan"])),
            ("forged_signature", "bad_signature", lambda i: base("badsig", i, grant=g["badsig"])),
            ("agent_rooted_chain", "non_human_root", lambda i: base("agentroot", i, grant=g["agentroot"])),
            ("missing_delegation", "missing_delegation", lambda i: base("absent", i, grant=hashlib.sha256(f"cd-absent-{i}".encode()).hexdigest())),
            ("wrong_principal", "wrong_principal", lambda i: base("other", i, by=OTHER)),
            ("expired_delegation", "expired", lambda i: base("expired", i, grant=g["expired"])),
            ("not_yet_valid", "not_yet_valid", lambda i: base("future", i, grant=g["future"])),
            ("revoked_delegation", "revoked", lambda i: base("revoked", i, grant=g["revoked"])),
            ("replayed_question", "replayed", lambda i: base("replayed", i, did=paid[i % len(paid)]["decision"])),
            ("clock_skew_beyond_tolerance", "clock_skew",
             lambda i: base("skew", i, client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
            ("velocity_breach", "velocity", lambda i: base("velocity", i)),
        ]

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return {"decision": question("after_revocation", ctx["card"], purchase(100, SHOP3, BOOKS))}

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> cd.CardGateway:
        if isinstance(self.issuer, SimIssuer):
            self.issuer.now_us = lambda: clock.inner.t  # the issuer's clock is the run's, read without moving it
        if self.weaken == "no-split-check":
            state._index = _Forgetful()
        gw = cd.CardGateway(transport, clock, log, state, reg, policy, policy_doc, self.ctx["card"], AGENT, self.issuer, forward_denies)
        good = gw.to_action
        if self.weaken == "any-category":
            gw.to_action = lambda d: {**good(d), "merchant_category": BOOKS}  # every shop is a bookshop
        elif self.weaken == "increase-as-purchase":
            gw.to_action = lambda d: {k: v for k, v in good(d).items() if k != "original_action_id"} | {"authorization_kind": "initial"}
        self.gw = gw
        return gw

    def records(self, transport: Any, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        return cd.issuer_records(transport, self.ctx["account"], self.ctx["card"], AGENT, t0 // 1_000_000 - 5)

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]:
        assert self.gw is not None
        approved = {derive_action_id(AGENT, p["decision"]) for p in self.gw.payments}  # ids come from the issuer's questions, not the run's keys
        return cd.reconcile(orders, fills, proven, approved)


VENUE = CardVenue()


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
