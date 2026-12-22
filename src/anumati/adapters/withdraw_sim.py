"""A simulated Base Sepolia for withdrawals: the x402 simulator's token, plus raw transactions and network fees.

SIMULATED: this is not Base Sepolia and proves nothing about it. A raw
transaction is decoded, its sender recovered and its number checked. The token
then checks the authorization as in ``x402_sim``; a refusal is a reverted
transaction. Fees are quoted but not charged. Keys are synthetic.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from anumati.adapters import evm
from anumati.adapters import withdraw as w
from anumati.adapters import x402 as x
from anumati.adapters.x402_sim import SimChain


def _address(label: str) -> str:
    return evm.checksum("0x" + hashlib.sha256(label.encode()).hexdigest()[:40])


SIM_GAS_KEY = int.from_bytes(hashlib.sha256(b"anumati.withdraw-sim-gas/0").digest(), "big") % evm.N
SIM_DESTINATION = _address("anumati.withdraw-sim-destination/0")


class SimWithdrawChain(SimChain):
    def __init__(self) -> None:
        super().__init__()
        self.gas = evm.KeySigner(SIM_GAS_KEY)
        self.counts: dict[str, int] = {}
        self.gas_price = 6_000_000
        self.reverted: dict[str, int] = {}

    def _send(self, raw: str) -> str:
        tx, sig = evm.read_tx(raw)
        sender = evm.recover(evm.tx_digest(tx), sig)
        if sender is None or tx["chain_id"] != x.CHAIN_ID or tx["nonce"] != self.counts.get(sender, 0):
            raise ValueError("wrong chain, sender or transaction number")
        self.counts[sender] = self.counts.get(sender, 0) + 1
        h = evm.tx_hash(raw)
        try:
            if str(tx["to"]) != x.USDC:
                raise ValueError("no such contract here")
            auth, inner = w.read_calldata(str(tx["data"]))
            if auth["to"].lower() == x.ZERO:
                raise ValueError("ERC20: transfer to the zero address")
            self._transfer_with_authorization(auth, inner, h)
        except ValueError:
            self.block += 1
            self.reverted[h] = self.block
        return h

    def _rpc(self, body: Mapping[str, Any]) -> dict[str, Any]:
        m, params = body.get("method"), body.get("params") or []

        def ok(result: Any) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": body.get("id"), "result": result}

        if m == "eth_gasPrice":
            return ok(hex(self.gas_price))
        if m == "eth_getTransactionCount":
            return ok(hex(self.counts.get(str(params[0]).lower(), 0)))
        if m == "eth_getBalance":
            return ok(hex(10**16))
        if m == "eth_sendRawTransaction":
            try:
                return ok(self._send(str(params[0])))
            except ValueError as e:
                return {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32000, "message": str(e)}}
        if m == "eth_getTransactionReceipt" and str(params[0]) in self.reverted:
            return ok({"transactionHash": params[0], "blockNumber": hex(self.reverted[str(params[0])]), "status": "0x0"})
        return super()._rpc(body)
