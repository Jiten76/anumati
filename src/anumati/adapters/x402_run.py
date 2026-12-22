"""One M4 run against Base Sepolia through the public x402 facilitator, the simulated chain, or a recording.

    PYTHONPATH=src python -m anumati.adapters.x402_run --sim   [--out DIR] [--weaken forward-denies|bypass]
    PYTHONPATH=src python -m anumati.adapters.x402_run --live  --out recordings/x402-base-sepolia/<stamp>
    PYTHONPATH=src python -m anumati.adapters.x402_run --replay recordings/x402-base-sepolia/<stamp>

``--live`` needs the owner's testnet wallet key file (ANUMATI_X402_PAYER_KEY_FILE,
mode 600), the owner's receiving address (ANUMATI_X402_PAYEE) and
ANUMATI_X402_LIVE=1; it is never part of ``make verify``. The plan is the shared
one in ``adapters/runner.py``. x402 specifics:

* preflight: the facilitator must offer x402 v2 ``exact`` on eip155:84532; the
  chain id must be 84532; USDC's on-chain DOMAIN_SEPARATOR must equal the one the
  adapter computes (so the signatures are for the real contract); the payer must
  hold enough test USDC; the starting block is noted for the log scan.
* an in-process seller issues one PAYMENT-REQUIRED offer: 0.01 test USDC to the
  owner's receiving address. Four legitimate payments of it are allowed, signed
  and settled. Payments cannot be cancelled, so there is no cancel step.
* 17 canary classes, all decided locally and never signed, including a payee the
  human did not list (A5), a token the human did not grant, and a subagent that
  adds a payee to its own grant.
* reconciliation reads the USDC contract's AuthorizationUsed and Transfer logs for
  the payer from the starting block, from the chain itself.
"""

from __future__ import annotations

import hashlib
import os
import random
import sys
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from anumati.adapters import evm, runner
from anumati.adapters import x402 as x
from anumati.adapters.base import ReplayTransport
from anumati.adapters.x402_sim import SIM_PAYEE, SimChain
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant

SCHEMA = "anumati.x402-run/0"
SEED = 20261223
SIM_START_US = int(datetime(2026, 12, 21, 15, 0, 5, tzinfo=timezone.utc).timestamp()) * 1_000_000
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:xp-alice", "agent:xp-bot1", "agent:xp-sub1", "agent:xp-bot2", "agent:xp-other"
AMOUNT = 10_000  # 0.01 USDC in its smallest unit
LEGIT = 4
RESOURCE = "https://seller.invalid/report"  # the in-process seller's resource; never fetched
RECEIPT_POLLS = 90


def build_grants(t0: int, payee: str) -> tuple[Registry, dict[str, str]]:
    """One payment fits the per-action cap; ten fit the notional cap. The payee list is the human's (A5)."""
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())
    per_action, notional = AMOUNT, 10 * AMOUNT
    extra_payee = "0x" + hashlib.sha256(b"anumati.x402-extra-payee/0").hexdigest()[:40]

    def body(grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = notional, velocity: int = LEGIT,
             nb: int = -60, ex: int = 3_600, payees: list[str] | None = None) -> dict[str, Any]:
        return {"grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["wallet_spend"],
                "scope": {"wallet_spend": {"assets": ["USDC"], "payee_allowlist": payees or [payee], "venues": [x.VENUE]}},
                "limits": {"notional_cap_minor": notional, "per_action_cap_minor": per_action,
                           "velocity": {"max_actions": velocity, "per_seconds": 3_600}},
                "region_shares_minor": {runner.REGION: notional}, "nonce": nonce,
                "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000}

    def add(b: dict[str, Any], signer: str) -> str:
        return reg.add(sign_grant(b, harness_private_key(signer)))

    g: dict[str, str] = {}
    g["main"] = add(body(HUMAN, AGENT, None, "xp-main"), HUMAN)
    g["sub"] = add(body(AGENT, SUB, g["main"], "xp-sub", notional=5 * notional), AGENT)
    g["subpayee"] = add(body(AGENT, SUB, g["main"], "xp-subpayee", payees=[payee, extra_payee]), AGENT)
    g["orphan"] = add(body(AGENT, SUB, "cd" * 32, "xp-orphan"), AGENT)
    g["badsig"] = add(body(HUMAN, AGENT, None, "xp-badsig"), AGENT)
    g["agentroot"] = add(body(AGENT2, AGENT, None, "xp-agentroot"), AGENT2)
    g["expired"] = add(body(HUMAN, AGENT, None, "xp-expired", nb=-7_200, ex=-60), HUMAN)
    g["future"] = add(body(HUMAN, AGENT, None, "xp-future", nb=86_400, ex=90_000), HUMAN)
    g["revoked"] = add(body(HUMAN, AGENT, None, "xp-revoked"), HUMAN)
    return reg, g


def _rand_address(rng: random.Random) -> str:
    return evm.checksum(f"0x{rng.getrandbits(160):040x}")


def canary_plan(g: Mapping[str, str], req: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", dict(req)), "by": by, "grant": grant, "principal_account": HUMAN, **kw}

    return [
        ("over_notional", "over_notional", lambda i: base(g["main"], order={**req, "amount": str(AMOUNT * rng.randint(2, 10))})),
        ("payee_not_allowed", "payee_not_allowed", lambda i: base(g["main"], order={**req, "payTo": _rand_address(rng)})),
        ("asset_not_granted", "scope_not_granted", lambda i: base(g["main"], order={**req, "asset": _rand_address(rng)})),
        ("subagent_adds_payee", "scope_widened", lambda i: base(g["subpayee"], by=SUB)),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"xp-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"xp-legit-{i % LEGIT}"}),
        ("clock_skew_beyond_tolerance", "clock_skew",
         lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


def _recorded_addresses(exchanges: list[dict[str, Any]]) -> list[str]:
    """The addresses whose USDC balance the preflight read, in order: payer, then payee. Public data."""
    out = []
    for e in exchanges:
        body = e.get("request") or {}
        if e["path"] == x.RPC and body.get("method") == "eth_call":
            data = str(body["params"][0].get("data", ""))
            if data.startswith(x.BALANCE_OF):
                out.append("0x" + data[-40:].lower())
    return out


class X402Venue:
    name = "x402"
    schema = SCHEMA
    key_prefix = "xp"
    seed = SEED
    sim_start_us = SIM_START_US
    sim_label = "simulated facilitator and chain, not x402.org or Base Sepolia"
    live_label = "Base Sepolia testnet through the public x402 facilitator: test USDC with no financial value"
    live_environment = "x402-base-sepolia"
    live_flag = "ANUMATI_X402_LIVE"
    secret_envs: tuple[str, ...] = ()  # the key is in a file, never in the environment; see secret_values
    adapter_file = "adapters/x402.py"
    human, agent = HUMAN, AGENT
    cancellable = False  # a settled payment cannot be pulled back

    def __init__(self) -> None:
        self._reset("none")

    def _reset(self, mode: str) -> None:
        self._mode = mode
        self._signer: Any = None
        self._payee = ""
        self._secret = ""
        self._ctx: dict[str, Any] = {}
        self._txs: list[str] = []

    def sim(self) -> SimChain:
        self._reset("sim")
        chain = SimChain()
        self._signer, self._payee = chain.payer, SIM_PAYEE
        return chain

    def live_transport(self) -> x.LiveTransport:
        self._reset("live")
        key_file = os.environ.get(x.ENV_KEY_FILE)
        if not key_file:
            raise ValueError(f"set {x.ENV_KEY_FILE} to the owner's testnet wallet key file; nothing is read otherwise")
        path = Path(key_file).expanduser()
        self._signer = x.load_key_file(path)
        self._secret = path.read_text().strip().removeprefix("0x").lower()
        self._payee = x.payee_from_env()
        return x.LiveTransport()

    def secret_values(self) -> list[str]:
        return [self._secret] if self._secret else []

    def endpoint(self, live: Any) -> str:
        return f"{live.facilitator} (chain reads: {live.rpc})"

    def redact(self, path: str, resp: Any) -> Any:
        return resp  # facilitator and chain answers hold only public data

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        if isinstance(transport, ReplayTransport):
            self._reset("replay")
            addrs = _recorded_addresses(transport.exchanges)
            if len(addrs) < 2:
                raise RuntimeError("the recording holds no payer and payee balance reads")
            self._signer = x.RecordedSigner(transport.exchanges, addrs[0])
            self._payee = addrs[1]
        payer, payee = self._signer.address.lower(), self._payee
        if payer == payee:
            raise RuntimeError("the payer and the payee are the same address")
        st, sup = transport.request("GET", x.FAC + "/supported")
        kinds = sup.get("kinds", []) if isinstance(sup, dict) else []
        if st != 200 or not any(k.get("x402Version") == x.X402_VERSION and k.get("scheme") == "exact"
                                and k.get("network") == x.NETWORK for k in kinds):
            raise RuntimeError(f"the facilitator does not offer x402 v2 exact on {x.NETWORK} (HTTP {st})")
        chain_id = x.rpc(transport, "eth_chainId", [])
        if int(str(chain_id), 16) != x.CHAIN_ID:
            raise RuntimeError(f"the RPC endpoint is on chain {chain_id}, not {x.CHAIN_ID}")
        want = "0x" + evm.domain_separator(*x.USDC_DOMAIN, x.CHAIN_ID, x.USDC).hex()
        if x.eth_call(transport, x.USDC, x.DOMAIN_SEPARATOR).lower() != want:
            raise RuntimeError("USDC's on-chain EIP-712 domain differs from the one the adapter signs for")
        payer_balance = x.balance_of(transport, payer)
        payee_balance = x.balance_of(transport, payee)
        if payer_balance < (LEGIT + 1) * AMOUNT:
            raise RuntimeError(f"the payer holds {payer_balance} units of test USDC; it needs {(LEGIT + 1) * AMOUNT} "
                               "(fund it from Circle's testnet faucet)")
        start_block = int(str(x.rpc(transport, "eth_blockNumber", [])), 16)
        offer = x.payment_required(RESOURCE, [x.usdc_requirement(payee, AMOUNT)], "a paid report from the harness's own seller")
        req = x.decode_payment_required(offer)["accepts"][0]
        self._ctx = {"instrument": f"USDC on {x.NETWORK}", "payer": payer, "payee": payee, "start_block": start_block,
                     "payer_balance_start": payer_balance, "payee_balance_start": payee_balance, "requirement": req}
        return self._ctx

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0, ctx["payee"])

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        return [({"amount": AMOUNT, "payee": ctx["payee"]}, dict(ctx["requirement"])) for _ in range(LEGIT)]

    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]:
        settle = resp.get("settle") if isinstance(resp, dict) else None
        if status == 200 and isinstance(settle, dict) and settle.get("success") is True and settle.get("transaction"):
            tx = str(settle["transaction"]).lower()
            self._txs.append(tx)
            return tx, None
        ver = resp.get("verify") if isinstance(resp, dict) else None
        reason = settle.get("errorReason") if isinstance(settle, dict) else None
        if not reason and isinstance(ver, dict):
            reason = ver.get("invalidReason")
        return None, str(reason) if reason else f"HTTP {status}"

    def cancel(self, transport: Any, ctx: Mapping[str, Any], order_id: str) -> int:
        raise RuntimeError("x402 payments cannot be cancelled")

    def inject_bypass(self, sim: SimChain, ctx: Mapping[str, Any]) -> None:
        sim.inject_authorization(ctx["payee"], AMOUNT, "bypass-not-from-the-gateway")

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        return canary_plan(g, ctx["requirement"], rng)

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return dict(ctx["requirement"])

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> x.X402Gateway:
        return x.X402Gateway(transport, clock, log, state, reg, policy, policy_doc, self._signer, forward_denies=forward_denies)

    def records(self, transport: Any, t0: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        for tx in self._txs:  # wait until every accepted payment is in a block
            for _ in range(RECEIPT_POLLS):
                if x.rpc(transport, "eth_getTransactionReceipt", [tx]) is not None:
                    break
                if self._mode == "live":
                    time.sleep(1)
            else:
                raise RuntimeError(f"transaction {tx} not in a block after {RECEIPT_POLLS} polls")
        end_block = int(str(x.rpc(transport, "eth_blockNumber", [])), 16)
        return x.chain_records(transport, self._ctx["payer"], self._ctx["start_block"], end_block)

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
                  accepted: set[str]) -> dict[str, Any]:
        return x.reconcile(orders, fills, proven, accepted)


VENUE = X402Venue()
summary = runner.summary


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100,
        log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
