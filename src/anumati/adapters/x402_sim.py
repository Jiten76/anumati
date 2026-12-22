"""A simulated x402 facilitator and Base Sepolia chain, for offline tests and ``make x402``.

SIMULATED: this is not the x402.org facilitator, not Base Sepolia and not USDC, and
proves nothing about them. Modelled on the x402 v2 specification and the facilitator's
/supported answer as read on 2026-12-21: GET /supported, POST /verify and /settle
with {x402Version, paymentPayload, paymentRequirements}; a USDC-like token whose
transferWithAuthorization checks the EIP-712 signature, the validity window
bounds, the balance and single use of each nonce, then emits AuthorizationUsed and
Transfer; and the JSON-RPC reads the adapter makes (chain id, block number,
balanceOf, DOMAIN_SEPARATOR, transaction receipts, event logs).

The payer key and payee address are synthetic and derived from fixed strings.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from anumati.adapters import evm
from anumati.adapters import x402 as x

SIM_PAYER_KEY = int.from_bytes(hashlib.sha256(b"anumati.x402-sim-payer/0").digest(), "big") % evm.N
SIM_PAYEE = "0x" + hashlib.sha256(b"anumati.x402-sim-payee/0").hexdigest()[:40]
SIM_SIGNER_ADDRESS = "0x" + hashlib.sha256(b"anumati.x402-sim-facilitator/0").hexdigest()[:40]
START_BLOCK = 40_000_000
START_BALANCE = 1_000_000_000  # 1,000 simulated USDC


class SimChain:
    def __init__(self) -> None:
        self.payer = evm.KeySigner(SIM_PAYER_KEY)
        self.balances: dict[str, int] = {self.payer.address: START_BALANCE}
        self.block = START_BLOCK
        self.used: set[tuple[str, str]] = set()
        self.logs: list[dict[str, Any]] = []
        self.txs: dict[str, int] = {}
        self.domain = evm.domain_separator(*x.USDC_DOMAIN, x.CHAIN_ID, x.USDC)
        self.requests = 0

    # ------------------------------------------------------------ the token
    def _transfer_with_authorization(self, auth: Mapping[str, str], signature: str, tx: str | None = None) -> str:
        frm, to = auth["from"].lower(), auth["to"].lower()
        value = int(auth["value"])
        if int(auth["validAfter"]) >= int(auth["validBefore"]):
            raise ValueError("invalid_exact_evm_payload_authorization_valid_before")
        if evm.recover(evm.transfer_authorization_digest(self.domain, dict(auth)), signature) != frm:
            raise ValueError("invalid_exact_evm_payload_signature")
        if (frm, auth["nonce"].lower()) in self.used:
            raise ValueError("invalid_exact_evm_payload_authorization_nonce_used")
        if self.balances.get(frm, 0) < value:
            raise ValueError("insufficient_funds")
        self.used.add((frm, auth["nonce"].lower()))
        self.balances[frm] -= value
        self.balances[to] = self.balances.get(to, 0) + value
        self.block += 1
        tx = tx or "0x" + evm.keccak256(f"sim-tx/{self.block}/{auth['nonce']}".encode()).hex()
        self.txs[tx] = self.block
        base = len([lg for lg in self.logs if lg["blockNumber"] == hex(self.block)])
        self.logs.append({"address": x.USDC, "blockNumber": hex(self.block), "transactionHash": tx, "logIndex": hex(base),
                          "topics": [x.AUTHORIZATION_USED, "0x" + evm.word(frm).hex(), "0x" + evm.word(auth["nonce"]).hex()],
                          "data": "0x"})
        self.logs.append({"address": x.USDC, "blockNumber": hex(self.block), "transactionHash": tx, "logIndex": hex(base + 1),
                          "topics": [x.TRANSFER, "0x" + evm.word(frm).hex(), "0x" + evm.word(to).hex()],
                          "data": "0x" + evm.word(value).hex()})
        return tx

    def inject_authorization(self, to: str, value: int, nonce_label: str) -> str:
        """A payment signed with the payer's key and settled without the gateway (the bypass test)."""
        auth = {"from": self.payer.address, "to": to, "value": str(value), "validAfter": "0", "validBefore": "99999999999",
                "nonce": "0x" + hashlib.sha256(nonce_label.encode()).hexdigest()}
        return self._transfer_with_authorization(auth, self.payer.sign(evm.transfer_authorization_digest(self.domain, auth)))

    # ------------------------------------------------------------ the facilitator
    def _check(self, body: Mapping[str, Any]) -> tuple[str | None, Mapping[str, Any], Mapping[str, Any]]:
        p = body.get("paymentPayload") or {}
        req = body.get("paymentRequirements") or {}
        inner = p.get("payload") or {}
        auth = inner.get("authorization") or {}
        if body.get("x402Version") != 2 or p.get("x402Version") != 2:
            return "invalid_x402_version", auth, inner
        if p.get("accepted") != req:
            return "invalid_payload", auth, inner
        if req.get("scheme") != "exact":
            return "invalid_scheme", auth, inner
        if req.get("network") != x.NETWORK:
            return "invalid_network", auth, inner
        if str(req.get("asset", "")).lower() != x.USDC:
            return "invalid_exact_evm_payload_asset", auth, inner
        if str(auth.get("to", "")).lower() != str(req.get("payTo", "")).lower():
            return "invalid_exact_evm_payload_recipient_mismatch", auth, inner
        if auth.get("value") != req.get("amount"):
            return "invalid_exact_evm_payload_authorization_value_mismatch", auth, inner
        return None, auth, inner

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None,
                body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        self.requests += 1
        if method == "GET" and path == x.FAC + "/supported":
            return 200, {"kinds": [{"x402Version": 2, "scheme": "exact", "network": x.NETWORK},
                                   {"x402Version": 1, "scheme": "exact", "network": "base-sepolia"}],
                         "extensions": [], "signers": {"eip155:*": [SIM_SIGNER_ADDRESS]}}
        if method == "POST" and path in (x.FAC + "/verify", x.FAC + "/settle"):
            err, auth, inner = self._check(body or {})
            payer = str(auth.get("from", "")).lower() or None
            if err is None and path.endswith("/verify"):
                if evm.recover(evm.transfer_authorization_digest(self.domain, dict(auth)), inner.get("signature", "")) != payer:
                    err = "invalid_exact_evm_payload_signature"
                elif self.balances.get(payer or "", 0) < int(auth["value"]):
                    err = "insufficient_funds"
                elif (payer, str(auth.get("nonce", "")).lower()) in self.used:
                    err = "invalid_exact_evm_payload_authorization_nonce_used"
                return 200, ({"isValid": True, "payer": payer} if err is None else {"isValid": False, "invalidReason": err, "payer": payer})
            tx = ""
            if err is None:
                try:
                    tx = self._transfer_with_authorization(auth, inner["signature"])
                except ValueError as e:
                    err = str(e)
            if err:
                return 200, {"success": False, "errorReason": err, "payer": payer, "transaction": "", "network": x.NETWORK}
            return 200, {"success": True, "payer": payer, "transaction": tx, "network": x.NETWORK}
        if method == "POST" and path == x.RPC:
            return 200, self._rpc(body or {})
        return 404, {"error": "not found"}

    # ------------------------------------------------------------ JSON-RPC
    def _rpc(self, body: Mapping[str, Any]) -> dict[str, Any]:
        m, params = body.get("method"), body.get("params") or []

        def ok(result: Any) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": body.get("id"), "result": result}

        if m == "eth_chainId":
            return ok(hex(x.CHAIN_ID))
        if m == "eth_blockNumber":
            return ok(hex(self.block))
        if m == "eth_call":
            call = params[0]
            data = str(call.get("data", ""))
            if str(call.get("to", "")).lower() != x.USDC:
                return ok("0x")
            if data == x.DOMAIN_SEPARATOR:
                return ok("0x" + self.domain.hex())
            if data.startswith(x.BALANCE_OF):
                owner = "0x" + data[-40:].lower()
                return ok("0x" + evm.word(self.balances.get(owner, 0)).hex())
            return {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32000, "message": "execution reverted"}}
        if m == "eth_getTransactionReceipt":
            tx = str(params[0]).lower()
            if tx not in self.txs:
                return ok(None)
            return ok({"transactionHash": tx, "blockNumber": hex(self.txs[tx]), "status": "0x1"})
        if m == "eth_getLogs":
            f = params[0]
            lo, hi = int(f["fromBlock"], 16), int(f["toBlock"], 16)
            topics = [t.lower() if isinstance(t, str) else t for t in f.get("topics", [])]
            rows = [lg for lg in self.logs if lo <= int(lg["blockNumber"], 16) <= hi
                    and all(t is None or lg["topics"][i] == t for i, t in enumerate(topics))]
            return ok(rows)
        return {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32601, "message": "method not found"}}
