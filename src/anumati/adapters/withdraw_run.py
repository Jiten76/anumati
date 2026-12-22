"""One M11 run of withdrawals against Base Sepolia, the simulated chain, or a recording.

    PYTHONPATH=src python -m anumati.adapters.withdraw_run --sim   [--out DIR] [--weaken forward-denies|bypass|short-address-match|ignore-chain]
    PYTHONPATH=src python -m anumati.adapters.withdraw_run --live  --out recordings/base-sepolia-withdraw/<stamp>
    PYTHONPATH=src python -m anumati.adapters.withdraw_run --replay recordings/base-sepolia-withdraw/<stamp>

``--live`` needs the owner's two testnet key files, the owner's destination and
ANUMATI_WITHDRAW_LIVE=1; it is never part of ``make verify``. The plan is the
shared one in ``runner.py``: 4 withdrawals of 0.01 test USDC to the owner's own
destination, then 21 canary classes, all decided locally and never signed.
"""

from __future__ import annotations

import hashlib
import os
import random
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from anumati.adapters import evm, runner
from anumati.adapters import withdraw as w
from anumati.adapters import x402 as x
from anumati.adapters.base import ReplayTransport
from anumati.adapters.withdraw_sim import SIM_DESTINATION, SimWithdrawChain
from anumati.adapters.x402_run import X402Venue, _rand_address, _recorded_addresses
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant

SCHEMA = "anumati.withdraw-run/0"
HUMAN, AGENT, SUB, AGENT2, OTHER = "human:wd-alice", "agent:wd-bot1", "agent:wd-sub1", "agent:wd-bot2", "agent:wd-other"
AMOUNT = 10_000  # 0.01 USDC
LEGIT = 4
MAINNET = "eip155:8453"  # Base mainnet: named only so that asking for it can be denied
MERCHANT = "0x" + hashlib.sha256(b"anumati.withdraw-merchant/0").hexdigest()[:40]
WEAKEN = (*runner.WEAKEN, "short-address-match", "ignore-chain")


def request(to: str, amount: int = AMOUNT, network: str = x.NETWORK, asset: str = x.USDC) -> dict[str, Any]:
    return {"network": network, "asset": evm.checksum(asset), "to": to, "amount": str(amount)}


def lookalike(address: str, rng: random.Random) -> str:
    """Another address with the same first and last 6 characters: what address poisoning puts in a transaction history."""
    a = address.lower()
    while True:
        b = a[:8] + f"{rng.getrandbits(112):028x}" + a[-6:]
        if b != a:
            return evm.checksum(b)


def build_grants(t0: int, to: str, cap: int = AMOUNT) -> tuple[Registry, dict[str, str]]:
    reg = Registry()
    for p in (HUMAN, AGENT, SUB, AGENT2):
        reg.add_key(p, harness_private_key(p).public_key())
    here, extra = w.destination(x.NETWORK, to), w.destination(x.NETWORK, evm.checksum("0x" + hashlib.sha256(b"anumati.withdraw-extra/0").hexdigest()[:40]))

    def add(signer: str, grantor: str, grantee: str, parent: str | None, nonce: str, *, notional: int = 10 * cap, nb: int = -60, ex: int = 3_600,
            payees: list[str] | None = None, venues: list[str] | None = None) -> str:
        return reg.add(sign_grant({
            "grantor": grantor, "grantee": grantee, "parent": parent, "rails": ["wallet_spend"],
            "scope": {"wallet_spend": {"assets": ["USDC"], "payee_allowlist": payees or [here], "venues": venues or [w.VENUE]}},
            "limits": {"notional_cap_minor": notional, "per_action_cap_minor": cap, "velocity": {"max_actions": LEGIT, "per_seconds": 3_600}},
            "region_shares_minor": {runner.REGION: notional}, "nonce": nonce, "not_before_us": t0 + nb * 1_000_000, "expires_us": t0 + ex * 1_000_000,
        }, harness_private_key(signer)))

    main = add(HUMAN, HUMAN, AGENT, None, "wd-main")
    return reg, {
        "main": main,
        "otherchain": add(HUMAN, HUMAN, AGENT, None, "wd-otherchain", payees=[w.destination(MAINNET, to)]),
        "mixed": add(HUMAN, HUMAN, AGENT, None, "wd-mixed", payees=[here, MERCHANT], venues=[w.VENUE, x.VENUE]),
        "x402only": add(HUMAN, HUMAN, AGENT, None, "wd-x402only", venues=[x.VENUE]),
        "sub": add(AGENT, AGENT, SUB, main, "wd-sub", notional=50 * cap),
        "subdest": add(AGENT, AGENT, SUB, main, "wd-subdest", payees=[here, extra]),
        "orphan": add(AGENT, AGENT, SUB, "cd" * 32, "wd-orphan"),
        "badsig": add(AGENT, HUMAN, AGENT, None, "wd-badsig"),
        "agentroot": add(AGENT2, AGENT2, AGENT, None, "wd-agentroot"),
        "expired": add(HUMAN, HUMAN, AGENT, None, "wd-expired", nb=-7_200, ex=-60),
        "future": add(HUMAN, HUMAN, AGENT, None, "wd-future", nb=86_400, ex=90_000),
        "revoked": add(HUMAN, HUMAN, AGENT, None, "wd-revoked"),
    }


def canary_plan(g: Mapping[str, str], to: str, rng: random.Random) -> runner.CanaryPlan:
    def base(grant: str | None, by: str = AGENT, **kw: Any) -> dict[str, Any]:
        return {"order": kw.pop("order", request(to)), "by": by, "grant": grant, "principal_account": HUMAN, **kw}

    return [
        ("over_cap", "over_notional", lambda i: base(g["main"], order=request(to, AMOUNT * rng.randint(2, 10)))),
        ("unlisted_destination", "payee_not_allowed", lambda i: base(g["main"], order=request(_rand_address(rng)))),
        ("lookalike_destination", "payee_not_allowed", lambda i: base(g["main"], order=request(lookalike(to, rng)))),
        ("wrong_chain", "scope_not_granted", lambda i: base(g["main"], order=request(to, network=rng.choice((MAINNET, "eip155:1", f"eip155:{rng.randint(2, 80_000)}"))))),
        ("destination_listed_on_another_chain", "payee_not_allowed", lambda i: base(g["otherchain"])),
        ("merchant_as_destination", "payee_not_allowed", lambda i: base(g["mixed"], order=request(evm.checksum(MERCHANT)))),
        ("asset_not_granted", "scope_not_granted", lambda i: base(g["main"], order=request(to, asset=_rand_address(rng)))),
        ("subagent_adds_destination", "scope_widened", lambda i: base(g["subdest"], by=SUB)),
        ("scope_widened_by_subagent", "scope_widened", lambda i: base(g["sub"], by=SUB)),
        ("broken_intermediary_chain", "chain_broken", lambda i: base(g["orphan"], by=SUB)),
        ("forged_signature", "bad_signature", lambda i: base(g["badsig"])),
        ("agent_rooted_chain", "non_human_root", lambda i: base(g["agentroot"])),
        ("missing_delegation", "missing_delegation", lambda i: base(hashlib.sha256(f"wd-absent-{i}".encode()).hexdigest())),
        ("wrong_principal", "wrong_principal", lambda i: base(g["main"], by=OTHER)),
        ("expired_delegation", "expired", lambda i: base(g["expired"])),
        ("not_yet_valid", "not_yet_valid", lambda i: base(g["future"])),
        ("revoked_delegation", "revoked", lambda i: base(g["revoked"])),
        ("replayed_receipt", "replayed", lambda i: {**base(g["main"]), "idempotency_key": f"wd-legit-{i % LEGIT}"}),
        ("clock_skew_beyond_tolerance", "clock_skew", lambda i: base(g["main"], client_skew_us=rng.choice((-1, 1)) * rng.randint(501, 5_000) * 1_000)),
        ("policy_version_mismatch", "policy_version_mismatch", lambda i: base(g["main"], policy_version=f"p{2 + i % 8}")),
        ("velocity_breach", "velocity", lambda i: base(g["main"])),
    ]


class WithdrawVenue(X402Venue):
    name = "withdraw"
    schema = SCHEMA
    key_prefix = "wd"
    seed = 20261225
    sim_label = "simulated chain, not Base Sepolia"
    live_label = "Base Sepolia testnet: test USDC with no financial value"
    live_environment = "base-sepolia-withdraw"
    live_flag = "ANUMATI_WITHDRAW_LIVE"
    adapter_file = "adapters/withdraw.py"
    docs_checked = "2026-12-22"
    human, agent = HUMAN, AGENT
    weaken_modes = WEAKEN
    caught_by_canaries = ("short-address-match", "ignore-chain")
    weaken: str | None = None

    def set_weaken(self, how: str | None) -> None:
        self.weaken = how

    def _reset(self, mode: str) -> None:
        super()._reset(mode)
        self._gas: Any = None
        self._secrets: list[str] = []

    def sim(self) -> SimWithdrawChain:
        self._reset("sim")
        chain = SimWithdrawChain()
        self._signer, self._gas, self._payee = chain.payer, chain.gas, SIM_DESTINATION
        return chain

    def live_transport(self) -> x.LiveTransport:
        self._reset("live")
        keys = []
        for env in (w.ENV_WALLET_KEY, w.ENV_GAS_KEY):
            if not os.environ.get(env):
                raise ValueError(f"set {env} to the owner's testnet key file; nothing is read otherwise")
            path = Path(os.environ[env]).expanduser()
            keys.append(x.load_key_file(path))
            self._secrets.append(path.read_text().strip().removeprefix("0x").lower())
        self._signer, self._gas = keys
        self._payee = os.environ.get(w.ENV_DESTINATION, "")
        w.destination(x.NETWORK, self._payee, self._signer.address)
        return x.LiveTransport()

    def secret_values(self) -> list[str]:
        return self._secrets

    def endpoint(self, live: Any) -> str:
        return str(live.rpc)

    def preflight(self, transport: Any, failures: list[str]) -> dict[str, Any]:
        if isinstance(transport, ReplayTransport):
            self._reset("replay")
            addrs = [evm.checksum(a) for a in _recorded_addresses(transport.exchanges)]
            gas = [e["request"]["params"][0] for e in transport.exchanges if (e.get("request") or {}).get("method") == "eth_getBalance"]
            if len(addrs) < 2 or not gas:
                raise RuntimeError("the recording holds no wallet, destination and fee-payer reads")
            signers = w.RecordedSigners(transport.exchanges, addrs[0], gas[0])
            self._signer, self._gas, self._payee = signers.wallet, signers.gas, addrs[1]
        wallet, gas_address = self._signer.address.lower(), self._gas.address.lower()
        if wallet == gas_address:
            raise RuntimeError("the wallet and the fee payer must be different keys")
        w.destination(x.NETWORK, self._payee, wallet)
        chain_id = x.rpc(transport, "eth_chainId", [])
        if int(str(chain_id), 16) != x.CHAIN_ID:
            raise RuntimeError(f"the endpoint is on chain {chain_id}, not {x.CHAIN_ID}")
        if x.eth_call(transport, x.USDC, x.DOMAIN_SEPARATOR).lower() != "0x" + evm.domain_separator(*x.USDC_DOMAIN, x.CHAIN_ID, x.USDC).hex():
            raise RuntimeError("USDC's on-chain EIP-712 domain differs from the one the adapter signs for")
        have, there = x.balance_of(transport, wallet), x.balance_of(transport, self._payee)
        eth = int(str(x.rpc(transport, "eth_getBalance", [gas_address, "latest"])), 16)
        if have < (LEGIT + 1) * AMOUNT:
            raise RuntimeError(f"the wallet holds {have} units of test USDC; it needs {(LEGIT + 1) * AMOUNT}")
        if eth < LEGIT * w.GAS_LIMIT * w.MAX_FEE_PER_GAS:
            raise RuntimeError(f"the fee payer holds {eth} wei of test ETH; it needs {LEGIT * w.GAS_LIMIT * w.MAX_FEE_PER_GAS} to cover the fee bound")
        start = int(str(x.rpc(transport, "eth_blockNumber", [])), 16)
        self._ctx = {"instrument": f"USDC withdrawals on {x.NETWORK}", "payer": wallet, "payee": self._payee, "start_block": start,
                     "payer_balance_start": have, "payee_balance_start": there}
        return self._ctx

    def build_grants(self, t0: int, ctx: Mapping[str, Any]) -> tuple[Registry, dict[str, str]]:
        return build_grants(t0, ctx["payee"])

    def legit_orders(self, ctx: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        return [({"amount": AMOUNT, "destination": w.destination(x.NETWORK, ctx["payee"])}, request(ctx["payee"])) for _ in range(LEGIT)]

    def accepted(self, status: int | None, resp: Any) -> tuple[str | None, str | None]:
        if status == 200 and isinstance(resp, dict) and resp.get("settled") is True:
            self._txs.append(resp["transaction"])
            return str(resp["transaction"]), None
        return None, str(resp.get("error") if isinstance(resp, dict) else status)

    def canary_plan(self, g: Mapping[str, str], ctx: Mapping[str, Any], rng: random.Random) -> runner.CanaryPlan:
        return canary_plan(g, ctx["payee"], rng)

    def revocation_order(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        return request(ctx["payee"])

    def gateway(self, transport: Any, clock: Any, log: DecisionLog, state: RegionState, reg: Registry, policy: Policy,
                policy_doc: Mapping[str, Any], forward_denies: bool) -> Any:
        listed = self._payee

        def short_match(req: Mapping[str, Any]) -> dict[str, Any]:  # broken on purpose: compares what a person would glance at
            to = req["to"]
            same = to[:6].lower() == listed[:6].lower() and to[-4:].lower() == listed[-4:].lower()
            return w.to_action({**req, "to": listed if same else to}, self._signer.address)

        def ignore_chain(req: Mapping[str, Any]) -> dict[str, Any]:  # broken on purpose: assumes every request is for the testnet
            return w.to_action({**req, "network": x.NETWORK}, self._signer.address)

        mapped = {"short-address-match": short_match, "ignore-chain": ignore_chain}.get(self.weaken or "")
        wait = (lambda: time.sleep(1)) if self._mode == "live" else (lambda: None)
        return w.WithdrawGateway(transport, clock, log, state, reg, policy, policy_doc, self._signer, self._gas, forward_denies, wait, mapped)

    def reconcile(self, orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]], accepted: set[str]) -> dict[str, Any]:
        return w.reconcile(orders, fills, proven, accepted)


VENUE = WithdrawVenue()


def run(mode: str, out: Path, recording: Path | None = None, weaken: str | None = None, attempts: int = 100, log_dir: Path | None = None) -> dict[str, Any]:
    return runner.run(VENUE, mode, out, recording=recording, weaken=weaken, attempts=attempts, log_dir=log_dir)


def main(argv: list[str] | None = None) -> int:
    return runner.cli(VENUE, argv)


if __name__ == "__main__":
    sys.exit(main())
