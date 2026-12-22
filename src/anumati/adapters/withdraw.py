"""On-chain withdrawals of test USDC on Base Sepolia, to destinations a human signed for on that chain (M11, decision 0015).

A withdrawal cannot be undone, so the rules are about the destination:

* it must be written in its exact EIP-55 checksummed form, or it is refused;
* the receipt and the human's list hold the full account id, chain included
  (``eip155:84532:0x..``), and the whole of it is compared;
* another chain maps to a venue no grant lists; and ``submit`` signs for the
  testnet only, whatever the decision was.

An allow is signed as an EIP-3009 authorization that lasts at most 60 seconds and
carries the receipt's ``action_id`` as its nonce. A second key, which holds only
test ETH, puts it on chain. The agent holds neither key. The venue's records are
the USDC contract's own logs, read and joined as for x402.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from anumati.adapters import evm
from anumati.adapters import x402 as x
from anumati.adapters.base import AdapterRefused, Clock, Gateway, ReplayMismatch, Transport, reconcile_records
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry

VENUE = "withdraw-eip155-84532"
FIELDS = {"network", "asset", "to", "amount"}
GAS_LIMIT = 120_000
MAX_FEE_PER_GAS = 2_000_000_000  # 2 gwei
RECEIPT_POLLS = 90
ENV_WALLET_KEY = "ANUMATI_WITHDRAW_KEY_FILE"
ENV_GAS_KEY = "ANUMATI_WITHDRAW_GAS_KEY_FILE"
ENV_DESTINATION = "ANUMATI_WITHDRAW_DESTINATION"
TRANSFER_WITH_AUTHORIZATION = evm.selector("transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)")

_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}\Z")
_NETWORK = re.compile(r"^eip155:([1-9][0-9]{0,17})\Z")
_AMOUNT = re.compile(r"^[1-9][0-9]{0,14}\Z")


def destination(network: Any, address: Any, wallet: str | None = None) -> str:
    """The account id a receipt and a human's list hold. Build the list with this too: it refuses a mistyped address."""
    if not isinstance(network, str) or not _NETWORK.match(network):
        raise AdapterRefused("bad_network", "network must be eip155: and a chain number")
    if not isinstance(address, str) or not _ADDRESS.match(address):
        raise AdapterRefused("bad_destination", "the destination must be 0x and 40 hex characters")
    low = address.lower()
    if low in (x.ZERO, x.USDC) or (wallet is not None and low == wallet.lower()):
        raise AdapterRefused("dangerous_destination", "the zero address, the token contract and the wallet itself are never a destination")
    if evm.checksum(address) != address:
        raise AdapterRefused("bad_checksum", "the destination is not in its checksummed form (EIP-55): copy it again from its source")
    return f"{network}:{address}"


def to_action(req: Mapping[str, Any], wallet: str | None = None) -> dict[str, Any]:
    extra, missing = sorted(set(req) - FIELDS), sorted(FIELDS - set(req))
    if extra:
        raise AdapterRefused("unsupported_field", f"fields not accepted: {extra}")
    if missing:
        raise AdapterRefused("missing_field", f"fields missing: {missing}")
    if not isinstance(req["amount"], str) or not _AMOUNT.match(req["amount"]):
        raise AdapterRefused("bad_amount", "amount must be a positive whole number of the token's smallest unit, as a string")
    if not isinstance(req["asset"], str) or not _ADDRESS.match(req["asset"]):
        raise AdapterRefused("bad_asset", "asset must be a token contract address")
    payee = destination(req["network"], req["to"], wallet)
    asset = req["asset"].lower()
    return {"rail": "wallet_spend", "venue": "withdraw-" + req["network"].replace(":", "-"), "currency": "USDC" if asset == x.USDC else f"erc20:{asset}",
            "payee": payee, "amount_minor": int(req["amount"])}


# ---------------------------------------------------------------- signing and sending

def calldata(auth: Mapping[str, str], signature: str) -> str:
    raw = bytes.fromhex(signature[2:])
    words = [evm.word(auth["from"]), evm.word(auth["to"]), *(evm.word(int(auth[k])) for k in ("value", "validAfter", "validBefore")),
             evm.word(auth["nonce"]), evm.word(raw[64]), raw[:32], raw[32:64]]
    return TRANSFER_WITH_AUTHORIZATION + b"".join(words).hex()


def read_calldata(data: str) -> tuple[dict[str, str], str]:
    if not data.startswith(TRANSFER_WITH_AUTHORIZATION) or len(data) != 10 + 9 * 64:
        raise ValueError("not a transferWithAuthorization call")
    w = [data[10 + i * 64:10 + (i + 1) * 64] for i in range(9)]
    auth = {"from": evm.checksum("0x" + w[0][-40:]), "to": evm.checksum("0x" + w[1][-40:]), "value": str(int(w[2], 16)),
            "validAfter": str(int(w[3], 16)), "validBefore": str(int(w[4], 16)), "nonce": "0x" + w[5]}
    return auth, "0x" + w[7] + w[8] + w[6][-2:]


def submit(transport: Transport, req: Mapping[str, Any], action_id: str, signer: Any, gas: Any, now_s: int, wait: Callable[[], None]) -> tuple[int, Any]:
    """Sign and send one withdrawal, and wait for its block. The testnet is fixed here as well, below the decision."""
    if req["network"] != x.NETWORK:
        return 0, {"error": f"not signed: only {x.NETWORK} is ever signed for"}
    if str(req["asset"]).lower() != x.USDC:
        return 0, {"error": "not signed: only USDC is ever signed for"}
    price = int(str(x.rpc(transport, "eth_gasPrice", [])), 16)
    if price > MAX_FEE_PER_GAS:
        return 0, {"error": f"not signed: the network fee is {price} wei, above the bound of {MAX_FEE_PER_GAS}"}
    count = int(str(x.rpc(transport, "eth_getTransactionCount", [gas.address, "pending"])), 16)
    payment = x.usdc_requirement(req["to"], int(req["amount"]))
    signed = x.authorize(signer, payment, action_id, now_s)
    fee = min(2 * price, MAX_FEE_PER_GAS)
    tx: dict[str, int | str] = {"chain_id": x.CHAIN_ID, "nonce": count, "max_priority_fee_per_gas": min(price, fee), "max_fee_per_gas": fee, "gas_limit": GAS_LIMIT,
                                "to": x.USDC, "value": 0, "data": calldata(signed["authorization"], signed["signature"])}
    raw = evm.signed_tx(tx, gas.sign(evm.tx_digest(tx)))
    sent = str(x.rpc(transport, "eth_sendRawTransaction", [raw])).lower()
    if sent != evm.tx_hash(raw):
        return 0, {"error": "the endpoint answered with another transaction's hash", "transaction": evm.tx_hash(raw)}
    for _ in range(RECEIPT_POLLS):
        got = x.rpc(transport, "eth_getTransactionReceipt", [sent])
        if got is not None:
            ok = got.get("status") == "0x1"
            return 200, {"transaction": sent, "settled": ok, "error": None if ok else "the withdrawal was reverted on chain"}
        wait()
    return 0, {"error": f"not in a block after {RECEIPT_POLLS} polls", "transaction": sent}


class WithdrawGateway(Gateway):
    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry, policy: Policy, policy_doc: Mapping[str, Any],
                 signer: Any, gas: Any, forward_denies: bool = False, wait: Callable[[], None] = lambda: time.sleep(1),
                 mapped: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None) -> None:
        super().__init__(transport, clock, log, state, registry, policy, policy_doc, mapped or (lambda req: to_action(req, signer.address)),
                         lambda t, req, aid: submit(t, req, aid, signer, gas, self.clock.now_us() // 1_000_000, wait), forward_denies)


class RecordedSigners:
    """Replay holds no keys. Both signatures come from the recorded raw transactions, and each must recover to its signer for the regenerated bytes."""

    class _One:
        def __init__(self, address: str, signatures: list[str]) -> None:
            self.address, self.left = address.lower(), signatures

        def sign(self, digest: bytes) -> str:
            if not self.left:
                raise ReplayMismatch("the replay signed more than the recording holds")
            sig = self.left.pop(0)
            if evm.recover(digest, sig) != self.address:
                raise ReplayMismatch("a recorded signature does not match the regenerated withdrawal")
            return sig

    def __init__(self, exchanges: list[dict[str, Any]], wallet: str, gas: str) -> None:
        raws = [e["request"]["params"][0] for e in exchanges if (e.get("request") or {}).get("method") == "eth_sendRawTransaction"]
        txs = [evm.read_tx(r) for r in raws]
        self.wallet = self._One(wallet, [read_calldata(str(t["data"]))[1] for t, _ in txs])
        self.gas = self._One(gas, [sig for _, sig in txs])


# ---------------------------------------------------------------- the chain's records

def judge(o: Mapping[str, Any], a: Mapping[str, Any]) -> tuple[list[str], bool]:
    """The chain's record of a withdrawal against the allow receipt whose action_id is its nonce."""
    problems: list[str] = []
    if a.get("rail") != "wallet_spend" or a.get("venue") != VENUE:
        problems.append("the receipt is not a withdrawal on this chain")
    if "to" not in o:
        problems.append("no USDC transfer follows the authorization")
        return problems, False
    if f"{x.NETWORK}:{evm.checksum(o['to'])}" != a.get("payee"):
        problems.append("sent to a different account than the receipt's destination")
    if o["value"] != a.get("amount_minor"):
        problems.append("moved a different amount than the receipt's amount")
    if a.get("currency") != "USDC":
        problems.append("the receipt's asset is not USDC")
    return problems, False


def reconcile(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]], forwarded_ids: set[str]) -> dict[str, Any]:
    return reconcile_records(orders, fills, proven, forwarded_ids, judge, order_id_key="id")
