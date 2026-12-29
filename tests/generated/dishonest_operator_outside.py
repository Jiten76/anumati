"""Three notaries on the clock of a simulated history, and the auditor who asks them (decision 0030)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from anumati.grants import harness_private_key
from anumati.notary import Notary
from anumati.outside_audit import Outside as Known
from anumati.outside_audit import outside_audit
from anumati.payment_audit import audit
from anumati.revocation import authority_key
from generated.tricked_agent import POLICY, REGIONS

if TYPE_CHECKING:
    from generated.dishonest_operator import History


class Outside:
    def __init__(self, folder: Path) -> None:
        self.now = 0
        self.notaries = [Notary(f"n{i}", harness_private_key(f"notary-{i}"), folder / f"n{i}", level="none", clock=lambda: self.now) for i in range(3)]

    def tell(self, log: str, texts: list[bytes], now: int) -> None:
        self.now = now
        for n in self.notaries:
            length, mark = n.last(log)
            n.seen(log, length, mark, [hashlib.sha256(t).hexdigest() for t in texts])

    def known(self) -> list[Known]:
        def asks(n: Notary) -> Any:
            return lambda log, after, nonce: {"statements": n.said.get(log, [])[after:][:1000], "now": n.fresh(log, nonce)}
        return [Known(n.name, n.key.public_key(), asks(n)) for n in self.notaries]

    def audit(self, h: History, **more: Any) -> list[str]:
        lines = [json.dumps(r, sort_keys=True, separators=(",", ":")).encode() for r in h.withdrawals]
        got = outside_audit(REGIONS[0], h.path.read_bytes(), lines, h.reg, POLICY, authority_key().public_key(), more.pop("known", self.known()), held=[h.held], lab=True, **more)
        return [*got["failures"], *audit(h.path.read_bytes(), h.reg, h.orders)["failures"]]
