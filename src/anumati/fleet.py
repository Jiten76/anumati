"""The twelve simulated regions, kept running for the review page (M15, decision 0022).

The same region processes, checker, revocation records and published delays as ``anumati.regions``, but
long-lived: grants and revocations arrive when a person sends them, and each region says when it has
applied a revocation. The clock is this machine's. Everything is on one laptop, and starts from nothing
each time.

One authority issues the records. It asks the revocation signer for each signature, a heartbeat every
50 ms included. When the signer is down no heartbeat goes out, so after T every region denies. The same
happens on purpose when this clock and the machine's part ways, which is what a laptop's sleep does: a
grant would otherwise outlive its last hour by as long as the lid was closed.
"""

from __future__ import annotations

import multiprocessing as mp
import random
import threading
import time
from collections.abc import Mapping
from multiprocessing.connection import wait as wait_any
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from anumati import regions as R
from anumati.custody import SignerDown, SignerRefused
from anumati.grants import Grant
from anumati.revocation import Issuer

MAX_DRIFT_US = 1_000_000


class _Line:
    """The way to one region. If its process is gone, that is noted and the other regions still get theirs."""

    def __init__(self, region: str, conn: Any, gone: set[str]) -> None:
        self.region, self.conn, self.gone = region, conn, gone

    def send(self, msg: Any) -> None:
        try:
            self.conn.send(msg)
        except OSError:
            self.gone.add(self.region)


class Fleet:
    def __init__(self, policy_doc: dict[str, Any], revoker: Ed25519PrivateKey, log_dir: Path, seed: int = 20261224) -> None:
        self.regions: list[str] = list(policy_doc["regions"])
        self.slo_ms = int(policy_doc["revocation_slo_ms"])
        self.issuer, self.rng = Issuer(revoker), random.Random(seed)
        self.t0_ns = time.monotonic_ns() - (time.time_ns() - R.BASE_US * 1000)  # so that the regions' clock is this machine's
        self.sending = threading.Lock()  # one record at a time: numbers and times must go out in order
        self.heard = threading.Condition()
        self.applied: dict[int, dict[str, int]] = {}  # record number -> region -> when it was applied
        self.receipts: dict[str, dict[str, Any]] = {}  # action id -> receipt
        self.held: dict[str, list[Any]] = {}  # a region cut off -> what is waiting for it
        self.gone: set[str] = set()
        self.refused: dict[str, str] = {}  # region -> the last grant it would not take, and why
        self.granted: list[str] = []  # every grant and every revocation sent out, in order
        self.revoked: list[str] = []
        self.stopping = threading.Event()
        log_dir.mkdir(parents=True)
        ctx = mp.get_context("spawn")
        raw = revoker.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.conns: dict[str, Any] = {}
        self.procs = []
        for r in self.regions:
            (log_dir / f"{r}.log").touch()
            parent, child = ctx.Pipe()
            p = ctx.Process(target=R.region_main, args=(r, child, self.t0_ns, [], {}, policy_doc, None, str(log_dir / f"{r}.log"), raw, True), daemon=True)
            p.start()
            child.close()
            self.conns[r] = parent
            self.procs.append(p)
        for r in self.regions:
            if self.conns[r].recv() != ("ready", r):
                raise RuntimeError(f"region {r} did not start")
        self.router = R.Router({r: _Line(r, c, self.gone) for r, c in self.conns.items()}, self.t0_ns)
        self.threads = [threading.Thread(target=f, daemon=True) for f in (self.router.run, self._listen, self._heartbeats)]
        for t in self.threads:
            t.start()

    def now_us(self) -> int:
        return R.harness_clock(self.t0_ns)

    def clock_is_off(self) -> bool:
        return abs(time.time_ns() // 1000 - self.now_us()) > MAX_DRIFT_US

    def trouble(self) -> str:
        """What is wrong with the regions as a whole, for the top of every page. Empty when nothing is."""
        if self.clock_is_off():
            return "This desk's clock has stopped matching the laptop's, perhaps because it slept. Every region now denies. Stop the desk and start it again."
        if self.refused:
            return f"Some regions would not take a grant they were sent, and will deny every payment under it: {', '.join(sorted(self.refused))}. {next(iter(self.refused.values()))}"
        return f"Not answering: {', '.join(sorted(self.gone))}. A region that has stopped allows nothing." if self.gone else ""

    def _listen(self) -> None:
        open_: dict[Any, str] = {c: r for r, c in self.conns.items()}
        while open_:
            ready: list[Any] = wait_any(list(open_), timeout=0.2)
            for c in ready:
                try:
                    msg = c.recv()
                except (EOFError, OSError):
                    msg = ("done",)
                if msg[0] == "done":
                    self.gone.add(open_.pop(c))
                    continue
                with self.heard:
                    if msg[0] == "applied":
                        self.applied.setdefault(msg[2], {})[msg[1]] = msg[3]
                    elif msg[0] == "refused":
                        self.refused[msg[1]] = msg[2]
                    elif msg[0] == "decided":
                        self.receipts.update({x["action"]["action_id"]: x for x in msg[2]})
                    self.heard.notify_all()

    def _issue(self, kind: str, grant: str | None = None) -> dict[str, Any]:
        """Sign a record and send it to every region. If it cannot be signed, its number is not used up, or the regions would wait for it for ever."""
        if self.clock_is_off():
            raise SignerDown("this desk's clock is off")
        with self.sending:
            before = self.issuer.seq, self.issuer.last_us
            try:
                rec = self.issuer.issue(self.now_us(), kind, grant)
            except (SignerDown, SignerRefused):
                self.issuer.seq, self.issuer.last_us = before
                raise
            now = self.router.now_ms()
            for r in self.regions:
                self._send(r, ("rec", rec), now + R.delay_ms(self.rng, r))
            return rec

    def _send(self, region: str, msg: Any, due_ms: float) -> None:
        if region in self.held:
            self.held[region].append(msg)
        else:
            self.router.put(due_ms, region, msg)

    def _heartbeats(self) -> None:
        while not self.stopping.wait(R.HEARTBEAT_MS / 1000):
            try:
                self._issue("heartbeat")
            except (SignerDown, SignerRefused):
                self.stopping.wait(0.2)

    # ---- what the page uses

    def add(self, grant: Grant, keys: Mapping[str, bytes]) -> None:
        self.granted.append(grant.grant_hash)
        for r in self.regions:
            self.router.put(0, r, ("grant", grant, dict(keys)))

    def revoke(self, grant_hash: str) -> dict[str, Any]:
        """The signed record, already on its way. Raises if no signature could be had, and then nothing was sent."""
        rec = self._issue("revoke", grant_hash)
        self.revoked.append(grant_hash)
        return rec

    def wait(self, seq: int, seconds: float) -> dict[str, int]:
        """Which regions have applied a record, and when, after waiting at most this long for all of them."""
        with self.heard:
            self.heard.wait_for(lambda: len(self.applied.get(seq, {})) == len(self.regions), timeout=seconds)
            return dict(self.applied.get(seq, {}))

    # ---- what only the run uses

    def cut(self, region: str) -> None:
        with self.sending:
            self.held[region] = []

    def heal(self, region: str) -> None:
        with self.sending:
            for msg in self.held.pop(region):
                self.router.put(0, region, msg)

    def decide(self, region: str, action: dict[str, Any]) -> None:
        self.router.put(0, region, ("check", {**action, "client_ts_us": self.now_us()}))

    def answers(self, action_ids: list[str], seconds: float = 10) -> list[dict[str, Any]]:
        with self.heard:
            if not self.heard.wait_for(lambda: all(a in self.receipts for a in action_ids), timeout=seconds):
                raise RuntimeError("a region did not answer")
            return [self.receipts[a] for a in action_ids]

    def close(self) -> None:
        self.stopping.set()
        self.threads[2].join(timeout=15)
        with self.router.cv:
            self.router.closed = True
            self.router.heap.clear()
            self.router.cv.notify()
        self.threads[0].join(timeout=5)
        for c in self.conns.values():
            try:
                c.send(("stop",))
            except OSError:
                pass
        for p in self.procs:
            p.join(timeout=10)
            if p.is_alive():
                p.terminate()
        self.threads[1].join(timeout=5)
