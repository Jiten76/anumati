"""A simulated chain for the settlement watcher: blocks, reorganizations and an endpoint that misbehaves.

SIMULATED: this is not Base Sepolia and proves nothing about it. It answers the
four JSON-RPC reads the watcher makes. A block's hash depends on its number and on
the replacement it belongs to, so replacing block n changes every hash from n up.
Token logs are written directly: signatures are not checked here (``x402_sim`` does
that). The finality lag is invented and much shorter than the real one.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from typing import Any

from anumati.adapters import evm
from anumati.adapters import x402 as x
from anumati.adapters.base import OutcomeUnknown
from anumati.watch import APPROVAL, CANCELED

BLOCK_MS = 200
FINALITY_LAG_S = 120
START_BLOCK = 41_000_000
START_BALANCE = 1_000_000_000


def _t(v: str | int) -> str:
    return "0x" + evm.word(v).hex()


class Chain:
    def __init__(self, wallet: str, t0_s: int) -> None:
        self.wallet, self.t0_ms = wallet.lower(), t0_s * 1000
        self.now_ms = self.t0_ms
        self.forks: list[tuple[int, int]] = []  # (first replaced block, number of the replacement), oldest first
        self.txs: dict[str, dict[str, Any]] = {}
        self.chain_id = x.CHAIN_ID
        self.requests = 0
        # how the endpoint misbehaves
        self.down = False
        self.lag_ms = 0
        self.leave_out: Callable[[str], bool] = lambda tx: False
        self.leave_out_kind: set[str] = set()  # topic 0 of the events left out
        self.hide_fully: Callable[[str], bool] = lambda tx: False
        self.during_read: Callable[[str], None] | None = None

    # ------------------------------------------------------------ blocks
    def head(self, lag_ms: int = 0) -> int:
        return START_BLOCK + (self.now_ms - lag_ms - self.t0_ms) // BLOCK_MS

    def block_time(self, n: int) -> int:
        return (self.t0_ms + (n - START_BLOCK) * BLOCK_MS) // 1000

    def block_hash(self, n: int) -> str:
        fork = next((k for first, k in reversed(self.forks) if first <= n), 0)
        return "0x" + hashlib.sha256(f"sim-block/{n}/{fork}".encode()).hexdigest()

    def finalized(self) -> int:
        return self.head() - FINALITY_LAG_S * 1000 // BLOCK_MS  # before the run's first block at first

    def reorg(self, first: int, moved: Callable[[str], int | None]) -> None:
        """Replace every block from ``first`` up. ``moved`` gives each transaction's new block, or None if it is gone."""
        self.forks.append((first, len(self.forks) + 1))
        for h, tx in list(self.txs.items()):
            if tx["block"] >= first:
                n = moved(h)
                if n is None:
                    del self.txs[h]
                else:
                    tx["block"] = max(n, first)

    # ------------------------------------------------------------ transactions
    def add(self, label: str, logs: list[tuple[list[str], str]], block: int | None = None) -> str:
        """Goes into the next block: a block that exists cannot change without its hash changing."""
        h = "0x" + hashlib.sha256(f"sim-tx/{label}".encode()).hexdigest()
        self.txs[h] = {"block": self.head() + 1 if block is None else block, "logs": logs}
        return h

    def transfer(self, to: str, value: int, frm: str | None = None) -> tuple[list[str], str]:
        return [x.TRANSFER, _t(frm or self.wallet), _t(to)], _t(value)

    def payment(self, nonce: str, to: str, value: int) -> list[tuple[list[str], str]]:
        return [([x.AUTHORIZATION_USED, _t(self.wallet), "0x" + nonce], "0x"), self.transfer(to, value)]

    def approval(self, spender: str, value: int) -> tuple[list[str], str]:
        return [APPROVAL, _t(self.wallet), _t(spender)], _t(value)

    def cancellation(self, nonce: str) -> tuple[list[str], str]:
        return [CANCELED, _t(self.wallet), "0x" + nonce], "0x"

    def balance(self, upto: int) -> int:
        me, b = _t(self.wallet), START_BALANCE
        for h, tx in self.txs.items():
            if tx["block"] <= upto and not self.hide_fully(h):
                for topics, data in tx["logs"]:
                    if topics[0] == x.TRANSFER:
                        b += int(data, 16) * ((topics[2] == me) - (topics[1] == me))
        return b

    # ------------------------------------------------------------ the endpoint
    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None, body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        self.requests += 1
        if self.down:
            raise OutcomeUnknown("simulated outage")
        assert method == "POST" and path == x.RPC and body is not None
        answer = self._answer(body["method"], body["params"])
        if self.during_read:
            self.during_read(body["method"])
        return 200, {"jsonrpc": "2.0", "id": body["id"], "result": answer}

    def _answer(self, m: str, params: list[Any]) -> Any:
        head = self.head(self.lag_ms)
        if m == "eth_chainId":
            return hex(self.chain_id)
        if m == "eth_getBlockByNumber":
            n = head if params[0] == "latest" else self.finalized() if params[0] == "finalized" else int(params[0], 16)
            return None if n > head else {"number": hex(n), "hash": self.block_hash(n), "parentHash": self.block_hash(n - 1), "timestamp": hex(self.block_time(n))}
        if m == "eth_call":
            return _t(self.balance(int(params[1], 16)))
        assert m == "eth_getLogs"
        f = params[0]
        lo, hi = int(f["fromBlock"], 16), min(int(f["toBlock"], 16), head)  # asked past its newest block, a node answers with less

        def match(topics: list[str]) -> bool:
            return all(want is None or i < len(topics) and topics[i] in (want if isinstance(want, list) else [want]) for i, want in enumerate(f["topics"]))

        out: list[dict[str, Any]] = []
        index: dict[int, int] = {}
        for h, tx in sorted(self.txs.items(), key=lambda kv: (kv[1]["block"], kv[0])):
            n = tx["block"]
            for topics, data in tx["logs"]:
                index[n] = i = index.get(n, -1) + 1
                if lo <= n <= hi and match(topics) and topics[0] not in self.leave_out_kind and not self.leave_out(h) and not self.hide_fully(h):
                    out.append({"address": x.USDC, "blockNumber": hex(n), "blockHash": self.block_hash(n), "transactionHash": h, "logIndex": hex(i), "topics": topics, "data": data})
        return out
