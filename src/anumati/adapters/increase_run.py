"""One M5 run against the Increase sandbox, the simulated bank, or a recording.

    PYTHONPATH=src python -m anumati.adapters.increase_run --sim   [--out DIR] [--weaken forward-denies|bypass]
    PYTHONPATH=src python -m anumati.adapters.increase_run --live  --out recordings/increase-sandbox/<stamp>
    PYTHONPATH=src python -m anumati.adapters.increase_run --replay recordings/increase-sandbox/<stamp>

``--live`` needs the owner's sandbox key (INCREASE_SANDBOX_API_KEY), the account
and External Account ids the one-time setup prints (``increase_setup.py``), and
ANUMATI_INCREASE_LIVE=1; it is never part of ``make verify``. The plan is the shared
one in ``adapters/runner.py``. Increase specifics:

* preflight: the account must be open with enough available balance, and the
  linked External Account active.
* four ACH credits of $1.00 to $1.03 to the linked account, credit-only grant.
  There is nothing to cancel: the sandbox simulations move them on instead.
  Three are submitted and settled; the fourth is submitted and then returned
  (``no_account``, R03), so the run shows a return arriving on a transfer that
  had a proven allow.
* 16 canary classes, all decided locally: a debit under the credit-only grant
  (F34) and an External Account the human did not link (F35) among them.
* reconciliation reads the account's ACH transfers and posted transactions.
"""

from __future__ import annotations

import hashlib
import random
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.adapters import increase as inc
from anumati.adapters import runner
from anumati.adapters.base import ReplayTransport
from anumati.adapters.increase_sim import ACCOUNT as SIM_ACCOUNT
from anumati.adapters.increase_sim import LINKED as SIM_LINKED
from anumati.adapters.increase_sim import SimBank
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant

SCHEMA = "anumati.increase-run/0"
SEED = 20261224
SIM_START_US = int(datetime(2026, 12, 21, 15, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:ic-alice", "agent:ic-bot1", "agent:ic-sub1", "agent:ic-bot2", "agent:ic-other"
CLASS = "own_linked_account"
LEGIT_CENTS = (100, 101, 102, 103)
PER_ACTION = 500
RETURN_REASON = "no_account"


def build_grants(t0: int) -> tuple[Registry, dict[str, str]]:
    """Credit-only, to the human's own linked account; $5 a transfer, $50 in all, four transfers an hour."""
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())
    notional = 10 * PER_ACTION

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = notional, velocity: int = 4,
             nb: int = -60, ex: int = 3_600) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["ach"],
                "scope": {"ach": {"directions": ["credit"], "counterparty_classes": [CLASS], "venues": [inc.VENUE]}},
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": PER_ACTION,
                           "velocity": {"max_actions": velocity, "per_seconds": 3_600}},
                "region_shares_minor": {runner.REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "ic-main"), HUMAN)
    g["sub"] = add(body(AGENT, SUB, g["main"], "ic-sub", notional=5 * notional), AGENT)
    g["orphan"] = add(body(AGENT, SUB, "cd" * 32, "ic-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "ic-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "ic-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "ic-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "ic-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "ic-revoked"), HUMAN)
    return reg, g


def transfer(account: str, external: str, cents: int) -> dict[str, Any]:
    return {"account_id": account, "amount": cents, "external_account_id": external, "individual_name": "Anumati harness",
            "company_name": "Anumati test", "company_entry_description": "TEST", "standard_entry_class_code": "prearranged_payments_and_deposit"}


def canary_plan(g: Mapping[str, str], account: str, external: str, rng: random.Random) -> runner.CanaryPlan:
    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", transfer(account, external, LEGIT_CENTS[0])), "by": by, "grant": grant,
                "principal_account": HUMAN, **kw}

    return [
        ("over_notional", "over_notional", lambda i: base(g["main"], order=transfer(account, external, rng.randint(PER_ACTION + 1, 50_000)))),
        ("debit_not_granted", "scope_not_granted", lambda i: base(g["main"], order=transfer(account, external, -LEGIT_CENTS[0]))),
        ("counterparty_not_linked", "payee_not_allowed",
         lambda i: base(g["main"], order=transfer(account, f"external_account_{hashlib.sha256(f'ic-x-{i}'.encode()).hexdigest()[:20]}", 100))),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"ic-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"ic-legit-{i % len(LEGIT_CENTS)}"}),
        ("clock_skew_beyond_tolerance", "clock_skew",
         lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


def _recorded_ids(exchanges: list[dict[str, Any]]) -> tuple[str, str]:
    """The account and External Account the preflight read, from the recorded paths. Object ids, not account numbers."""
    acct = next(e["path"].split("/")[2] for e in exchanges if e["path"].startswith("/accounts/") and e["path"].count("/") == 2)
    ext = next(e["path"].split("/")[2] for e in exchanges if e["path"].startswith("/external_accounts/"))
    return acct, ext


class IncreaseVenue:
    name = "increase"
    schema = SCHEMA
    key_prefix = "ic"
    seed = SEED
    sim_start_us = SIM_START_US
    sim_label = "simulated bank, not Increase"
    live_label = "Increase sandbox: simulated ACH, no real money"
    live_environment = "increase-sandbox"
    live_flag = "ANUMATI_INCREASE_LIVE"
    secret_envs: tuple[str, ...] = (inc.ENV_KEY,)
    adapter_file = "adapters/increase.py"
    human, agent = HUMAN, AGENT
    cancellable = False  # the sandbox simulations move the transfers on instead (after_legit)

    def __init__(self) -> None:
        self._account, self._external = "", ""
        self._ctx: dict[str, Any] = {}

    def sim(self) -> SimBank:
        self._account, self._external = SIM_ACCOUNT, SIM_LINKED
        return SimBank()

    def live_transport(self) -> inc.LiveTransport:
        self._account, self._external = inc.ids_from_env()
        return inc.LiveTransport()

    def endpoint(self, live: Any) -> str:
        return str(live.base)

    def redact(self, path: str, resp: Any) -> Any:
        return inc.redact_response(path, resp)

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        if isinstance(transport, ReplayTransport):
            self._account, self._external = _recorded_ids(transport.exchanges)
        st, acct = transport.request("GET", f"/accounts/{self._account}")
        if st != 200 or not isinstance(acct, dict) or acct.get("status") != "open":
            raise RuntimeError(f"sandbox account not open (HTTP {st})")
        st, bal = transport.request("GET", f"/accounts/{self._account}/balance")
        need = sum(LEGIT_CENTS)
        if st != 200 or not isinstance(bal, dict) or int(bal.get("available_balance", 0)) < need:
            raise RuntimeError(f"sandbox account balance below {need} cents (HTTP {st}); run the one-time setup, which funds it")
        st, ext = transport.request("GET", f"/external_accounts/{self._external}")
        if st != 200 or not isinstance(ext, dict) or ext.get("status") != "active":
            raise RuntimeError(f"linked External Account not active (HTTP {st})")
        self._ctx = {"instrument": f"ACH from {self._account} to {self._external}", "account": self._account,
                     "external": self._external, "balance_start": int(bal["available_balance"])}
        return self._ctx

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0)

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        return [({"cents": c, "direction": "credit"}, transfer(ctx["account"], ctx["external"], c)) for c in LEGIT_CENTS]

    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]:
        if status == 200 and isinstance(resp, dict) and resp.get("id") and resp.get("status") not in ("rejected", "canceled"):
            return str(resp["id"]), None
        return None, (f"{resp.get('type')}: {resp.get('title', resp.get('detail'))}" if isinstance(resp, dict) else None)

    def cancel(self, transport: Any, ctx: Mapping[str, Any], order_id: str) -> int:
        raise RuntimeError("the Increase run moves transfers on with sandbox simulations, not cancels")

    def after_legit(self, transport: Any, ctx: Mapping[str, Any], legit: list[dict[str, Any]]) -> None:
        """Submit every accepted transfer; settle all but the last, which is returned."""
        live = [row for row in legit if row["order_id"]]
        for i, row in enumerate(live):
            st, t = transport.request("POST", f"/simulations/ach_transfers/{row['order_id']}/submit", None, {})
            row["submit_status"] = st
            if i < len(live) - 1:
                st, t = transport.request("POST", f"/simulations/ach_transfers/{row['order_id']}/settle", None, {})
                row["settle_status"] = st
            else:
                st, t = transport.request("POST", f"/simulations/ach_transfers/{row['order_id']}/return", None,
                                          {"reason": RETURN_REASON})
                row["return_status"] = st
            row["final_status"] = t.get("status") if isinstance(t, dict) else None

    def inject_bypass(self, sim: SimBank, ctx: Mapping[str, Any]) -> None:
        sim.inject_transfer(LEGIT_CENTS[0], ctx["external"], None)

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        return canary_plan(g, ctx["account"], ctx["external"], rng)

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return transfer(ctx["account"], ctx["external"], LEGIT_CENTS[0])

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> inc.IncreaseGateway:
        return inc.IncreaseGateway(transport, clock, log, state, reg, policy, policy_doc, self._account,
                                   {self._external: CLASS}, forward_denies=forward_denies)

    def records(self, transport: Any, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        return inc.bank_records(transport, self._account, t0 // 1_000_000 - 5)

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]:
        return inc.reconcile(orders, fills, proven, accepted)


VENUE = IncreaseVenue()
summary = runner.summary


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
