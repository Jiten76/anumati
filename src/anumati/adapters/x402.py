"""x402 adapter (M4): wallet spends on Base Sepolia through Anumati's check.

x402 (protocol version 2) is HTTP 402 payments. A seller answers a request with
402 and a ``PAYMENT-REQUIRED`` header listing what it accepts. The buyer signs an
EIP-3009 ``TransferWithAuthorization`` for one of those options, and the seller
hands the signed payment to a facilitator, which verifies it and settles it on
chain. A settled payment cannot be pulled back.

Anumati's boundary sits between the agent and the wallet key:

* the agent hands the gateway one ``PaymentRequirements`` entry it wants to pay;
* the gateway maps it to a ``wallet_spend`` action and decides it with the real
  ``check()`` through the durable log;
* only an allow is signed, with the authorization's ``nonce`` set to the receipt's
  ``action_id``. The agent never holds the key, so it cannot pay without a decision;
* the signed payment goes to the public testnet facilitator for verify and settle,
  as a seller would send it (the run plays the seller itself);
* reconciliation reads the USDC contract's own event logs from the chain:
  every ``AuthorizationUsed`` by the payer must carry the ``action_id`` of an allow
  receipt whose proof verified, and every USDC ``Transfer`` out of the payer must
  belong to such an authorization.

The mapping (decision 0009):

* venue ``x402-base-sepolia``; asset USDC at Circle's Base Sepolia address, as
  currency ``USDC``; any other token maps to ``erc20:<address>`` so the checker
  denies it as an asset the human did not grant;
* the payee is ``payTo``, lowercased, and must be on the human-signed allowlist (A5);
* ``amount_minor`` is the x402 ``amount``: USDC's smallest unit (one millionth of a
  dollar), the receipt encoding's "asset's smallest unit";
* scheme ``exact`` on ``eip155:84532`` only, EIP-3009 transfer method only, and the
  EIP-712 domain must be USDC's own ("USDC", "2"): the gateway signs nothing else;
* a signed authorization is valid for at most 60 seconds (``MAX_VALID_S``).

Live mode reaches only the facilitator and the public Base Sepolia RPC, refuses
redirects, and needs the owner's testnet key file, the owner's payee address and
ANUMATI_X402_LIVE=1. Facts were read on 2026-12-21 (docs/environments.md).
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from anumati.adapters import evm
from anumati.adapters.base import (
    AdapterRefused,
    Clock,
    Gateway,
    NoRedirect,
    OutcomeUnknown,
    ReplayMismatch,
    Transport,
    reconcile_records,
)
from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry

VENUE = "x402-base-sepolia"
X402_VERSION = 2
NETWORK = "eip155:84532"
CHAIN_ID = 84532
USDC = "0x036cbd53842c5426634e7929541ec2318f3dcf7e"  # Circle, Base Sepolia
USDC_DOMAIN = ("USDC", "2")
FACILITATOR_URL = "https://x402.org/facilitator"
RPC_URL = "https://sepolia.base.org"
FAC = "fac:"  # a path starting with this goes to the facilitator
RPC = "rpc:"  # the JSON-RPC endpoint
ENV_KEY_FILE = "ANUMATI_X402_PAYER_KEY_FILE"
ENV_PAYEE = "ANUMATI_X402_PAYEE"
MAX_VALID_S = 60
VALID_AFTER_SLACK_S = 10
FIELDS = {"scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds", "extra"}
_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}\Z")
_AMOUNT = re.compile(r"^[1-9][0-9]{0,14}\Z")
ZERO = "0x" + "0" * 40

AUTHORIZATION_USED = evm.topic("AuthorizationUsed(address,bytes32)")
TRANSFER = evm.topic("Transfer(address,address,uint256)")
BALANCE_OF = evm.selector("balanceOf(address)")
DOMAIN_SEPARATOR = evm.selector("DOMAIN_SEPARATOR()")


def is_address(v: Any) -> bool:
    return isinstance(v, str) and bool(_ADDR.match(v))


def to_action(req: Mapping[str, Any]) -> dict[str, Any]:
    """The action fields Anumati decides on, from one PaymentRequirements entry. Raises AdapterRefused."""
    extra_fields = sorted(set(req) - FIELDS)
    if extra_fields:
        raise AdapterRefused("unsupported_field", f"fields not accepted: {extra_fields}")
    missing = sorted(FIELDS - set(req))
    if missing:
        raise AdapterRefused("missing_field", f"fields missing: {missing}")
    if req["scheme"] != "exact":
        raise AdapterRefused("unsupported_scheme", "scheme exact only: other schemes do not fix the amount before signing")
    if req["network"] != NETWORK:
        raise AdapterRefused("unsupported_network", f"network {NETWORK} (Base Sepolia) only")
    if not is_address(req["asset"]):
        raise AdapterRefused("bad_asset", "asset must be a 20-byte hex address")
    if not is_address(req["payTo"]) or req["payTo"].lower() == ZERO:
        raise AdapterRefused("bad_payee", "payTo must be a non-zero 20-byte hex address")
    if not isinstance(req["amount"], str) or not _AMOUNT.match(req["amount"]):
        raise AdapterRefused("bad_amount", "amount must be a positive whole number of the asset's smallest unit, as a string")
    t = req["maxTimeoutSeconds"]
    if not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= 3_600:
        raise AdapterRefused("bad_timeout", "maxTimeoutSeconds must be a whole number from 1 to 3600")
    extra = req["extra"]
    if not isinstance(extra, Mapping) or not isinstance(extra.get("name"), str) or not isinstance(extra.get("version"), str):
        raise AdapterRefused("bad_extra", "extra must carry the token's EIP-712 name and version")
    if set(extra) - {"name", "version", "assetTransferMethod"} or extra.get("assetTransferMethod", "eip3009") != "eip3009":
        raise AdapterRefused("unsupported_transfer_method", "EIP-3009 transferWithAuthorization only")
    asset = req["asset"].lower()
    if asset == USDC and (extra["name"], extra["version"]) != USDC_DOMAIN:
        raise AdapterRefused("domain_mismatch", "USDC's EIP-712 domain is name USDC, version 2")
    return {"rail": "wallet_spend", "venue": VENUE, "currency": "USDC" if asset == USDC else f"erc20:{asset}",
            "payee": req["payTo"].lower(), "amount_minor": int(req["amount"])}


# ---------------------------------------------------------------- the seller's side (in-process)

def payment_required(resource_url: str, accepts: list[dict[str, Any]], description: str) -> dict[str, str]:
    """The headers of a seller's 402 answer: PAYMENT-REQUIRED is base64 JSON (x402 v2, HTTP transport)."""
    body = {"x402Version": X402_VERSION, "resource": {"url": resource_url, "description": description,
                                                      "mimeType": "application/json"}, "accepts": accepts}
    return {"PAYMENT-REQUIRED": base64.b64encode(json.dumps(body, separators=(",", ":")).encode()).decode()}


def decode_payment_required(headers: Mapping[str, str]) -> dict[str, Any]:
    body = json.loads(base64.b64decode(headers["PAYMENT-REQUIRED"]))
    if body.get("x402Version") != X402_VERSION or not isinstance(body.get("accepts"), list):
        raise AdapterRefused("bad_payment_required", "not an x402 version 2 PAYMENT-REQUIRED header")
    return dict(body)


def usdc_requirement(pay_to: str, amount: int, timeout_s: int = MAX_VALID_S) -> dict[str, Any]:
    return {"scheme": "exact", "network": NETWORK, "amount": str(amount), "asset": evm.checksum(USDC),
            "payTo": evm.checksum(pay_to), "maxTimeoutSeconds": timeout_s, "extra": {"name": USDC_DOMAIN[0], "version": USDC_DOMAIN[1]}}


# ---------------------------------------------------------------- signers

class RecordedSigner:
    """Replay has no key. It takes each signature from the recorded verify request,
    in order, and accepts it only if it recovers to the payer for the digest the
    replay computed itself from regenerated fields."""

    def __init__(self, exchanges: list[dict[str, Any]], address: str) -> None:
        self.address = address.lower()
        self._sigs = [e["request"]["paymentPayload"]["payload"]["signature"] for e in exchanges
                      if e["path"] == FAC + "/verify" and isinstance(e.get("request"), dict)]
        self._i = 0

    def sign(self, digest: bytes) -> str:
        if self._i >= len(self._sigs):
            raise ReplayMismatch("the replay signed more payments than the recording holds")
        sig = self._sigs[self._i]
        self._i += 1
        if evm.recover(digest, sig) != self.address:
            raise ReplayMismatch(f"recorded signature {self._i - 1} does not recover to the payer for the regenerated authorization")
        return str(sig)


def load_key_file(path: Path) -> evm.KeySigner:
    """The owner's testnet key: one line of 64 hex characters, optionally 0x-prefixed. Never recorded."""
    if path.stat().st_mode & 0o077:
        raise ValueError(f"{path} is readable by other users: chmod 600 it first")
    return evm.KeySigner.from_hex(path.read_text())


# ---------------------------------------------------------------- the payment

def authorize(signer: Any, req: Mapping[str, Any], action_id: str, now_s: int) -> dict[str, Any]:
    """An EIP-3009 authorization for exactly this requirement, nonce = the receipt's action_id."""
    auth = {"from": evm.checksum(signer.address), "to": evm.checksum(req["payTo"]), "value": req["amount"],
            "validAfter": str(now_s - VALID_AFTER_SLACK_S),
            "validBefore": str(now_s + min(int(req["maxTimeoutSeconds"]), MAX_VALID_S)), "nonce": "0x" + action_id}
    ds = evm.domain_separator(req["extra"]["name"], req["extra"]["version"], CHAIN_ID, req["asset"])
    return {"signature": signer.sign(evm.transfer_authorization_digest(ds, auth)), "authorization": auth}


def forward(transport: Transport, req: Mapping[str, Any], action_id: str, signer: Any, now_s: int) -> tuple[int, Any]:
    """Sign, then hand the payment to the facilitator as a seller would: verify, and settle only if valid."""
    payload = {"x402Version": X402_VERSION, "accepted": dict(req), "payload": authorize(signer, req, action_id, now_s)}
    body = {"x402Version": X402_VERSION, "paymentPayload": payload, "paymentRequirements": dict(req)}
    st, ver = transport.request("POST", FAC + "/verify", None, body)
    if st != 200 or not isinstance(ver, dict) or ver.get("isValid") is not True:
        return st, {"verify": ver}
    st, settle = transport.request("POST", FAC + "/settle", None, body)
    return st, {"verify": ver, "settle": settle}


class X402Gateway(Gateway):
    def __init__(self, transport: Transport, clock: Clock, log: DecisionLog, state: RegionState, registry: Registry,
                 policy: Policy, policy_doc: Mapping[str, Any], signer: Any, forward_denies: bool = False) -> None:
        self.signer = signer
        super().__init__(transport, clock, log, state, registry, policy, policy_doc, to_action,
                         lambda t, req, aid: forward(t, req, aid, self.signer, self.clock.now_us() // 1_000_000), forward_denies)


# ---------------------------------------------------------------- live transport

class LiveTransport:
    """HTTPS to the public x402 facilitator and the public Base Sepolia RPC only."""

    def __init__(self, facilitator: str = FACILITATOR_URL, rpc: str = RPC_URL, min_interval_s: float = 0.35,
                 timeout_s: float = 90.0) -> None:
        if facilitator != FACILITATOR_URL:
            raise ValueError(f"refusing facilitator {facilitator!r}: only the public testnet facilitator is allowed")
        if rpc != RPC_URL:
            raise ValueError(f"refusing RPC {rpc!r}: only the public Base Sepolia endpoint is allowed")
        self.facilitator = facilitator
        self.rpc = rpc
        self._opener = urllib.request.build_opener(NoRedirect)
        self.min_interval_s = min_interval_s
        self.timeout_s = timeout_s
        self._last = 0.0

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        wait = self._last + self.min_interval_s - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        if path.startswith(FAC) and path[len(FAC):] in ("/supported", "/verify", "/settle"):
            url = self.facilitator + path[len(FAC):]
        elif path == RPC and method == "POST":
            url = self.rpc
        else:
            raise ValueError(f"refusing {method} {path!r}")
        if query:
            raise ValueError("no query strings are sent")
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read() if e.fp else b""
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise OutcomeUnknown(f"{method} {path}: {type(e).__name__}") from e
        finally:
            self._last = time.monotonic()
        if status == 408 or status >= 500:
            raise OutcomeUnknown(f"{method} {path}: HTTP {status}")
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, {"non_json_body_bytes": len(raw)}


# ---------------------------------------------------------------- the chain's records

def rpc(transport: Transport, method: str, params: list[Any]) -> Any:
    st, resp = transport.request("POST", RPC, None, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if st != 200 or not isinstance(resp, dict) or "error" in resp or "result" not in resp:
        err = resp.get("error") if isinstance(resp, dict) else None
        raise RuntimeError(f"RPC {method} failed (HTTP {st}): {err}")
    return resp["result"]


def eth_call(transport: Transport, to: str, data: str) -> str:
    return str(rpc(transport, "eth_call", [{"to": to, "data": data}, "latest"]))


def balance_of(transport: Transport, owner: str) -> int:
    return int(eth_call(transport, USDC, BALANCE_OF + evm.word(owner).hex()), 16)


def get_logs(transport: Transport, topics: list[Any], from_block: int, to_block: int, step: int = 1_000) -> list[dict[str, Any]]:
    """USDC event logs in block chunks (Base advises ranges under 2,000 blocks)."""
    out: list[dict[str, Any]] = []
    lo = from_block
    while lo <= to_block:
        hi = min(lo + step - 1, to_block)
        out.extend(rpc(transport, "eth_getLogs", [{"address": USDC, "fromBlock": hex(lo), "toBlock": hex(hi), "topics": topics}]))
        lo = hi + 1
    return out


def _addr_topic(a: str) -> str:
    return "0x" + evm.word(a).hex()


def chain_records(transport: Transport, payer: str, from_block: int, to_block: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The payer's authorizations (``orders``) and USDC transfers out (``fills``), from the contract's logs.

    An authorization is joined to the Transfer the same transaction emits right
    after it (FiatToken marks the authorization used, then transfers)."""
    auths = get_logs(transport, [AUTHORIZATION_USED, _addr_topic(payer)], from_block, to_block)
    transfers = get_logs(transport, [TRANSFER, _addr_topic(payer)], from_block, to_block)
    by_pos = {(t["transactionHash"].lower(), int(t["logIndex"], 16)): t for t in transfers}
    orders: list[dict[str, Any]] = []
    linked: dict[tuple[str, int], str] = {}
    for a in auths:
        tx, idx = a["transactionHash"].lower(), int(a["logIndex"], 16)
        oid = f"{tx}:{idx}"
        o: dict[str, Any] = {"id": oid, "tx": tx, "block": int(a["blockNumber"], 16),
                             "client_order_id": a["topics"][2].lower().removeprefix("0x")}
        t = by_pos.get((tx, idx + 1))
        if t is not None:
            o["to"] = "0x" + t["topics"][2][-40:].lower()
            o["value"] = int(t["data"], 16)
            linked[(tx, idx + 1)] = oid
        orders.append(o)
    fills = [{"id": f"{k[0]}:{k[1]}", "tx": k[0], "to": "0x" + t["topics"][2][-40:].lower(), "value": int(t["data"], 16),
              "order_id": linked.get(k)} for k, t in sorted(by_pos.items())]
    return orders, fills


def judge(o: Mapping[str, Any], a: Mapping[str, Any]) -> tuple[list[str], bool]:
    """The chain's record of a payment against the allow receipt whose action_id is its nonce."""
    problems: list[str] = []
    if a.get("rail") != "wallet_spend" or a.get("venue") != VENUE:
        problems.append("the receipt is not an x402 wallet spend")
    if "to" not in o:
        problems.append("no USDC transfer follows the authorization")
        return problems, False
    if o["to"] != a.get("payee"):
        problems.append("paid to a different address than the receipt's payee")
    if o["value"] != a.get("amount_minor"):
        problems.append("transferred a different amount than the receipt's amount")
    if a.get("currency") != "USDC":
        problems.append("the receipt's asset is not USDC")
    return problems, False


def reconcile(orders: list[dict[str, Any]], fills: list[dict[str, Any]], proven: Mapping[str, dict[str, Any]],
              forwarded_ids: set[str]) -> dict[str, Any]:
    return reconcile_records(orders, fills, proven, forwarded_ids, judge, order_id_key="id")


def payee_from_env() -> str:
    v = os.environ.get(ENV_PAYEE, "")
    if not is_address(v) or v.lower() == ZERO:
        raise ValueError(f"set {ENV_PAYEE} to the owner's receiving address on Base Sepolia (0x + 40 hex)")
    return v.lower()
