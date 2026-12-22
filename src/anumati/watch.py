"""Follow one wallet's USDC as blocks arrive, and alert on anything without a proven allow (M10, decision 0014).

    ANUMATI_WATCH_LIVE=1 PYTHONPATH=src python3 -m anumati.watch --wallet 0x.. --proofs DIR --state FILE [--start-now]

Read-only: it holds no key and no grant, and sends no transaction. It trusts the
pinned signing key and verifies every proof itself. It does not trust the
endpoint to say when something changed or was left out:

* every read remembers the hash of the newest block it covered (a mark). The next
  read asks for that block again; the same hash means nothing below it changed;
* every read must add up: the balance at the mark, plus USDC in, minus USDC out,
  must be the balance the contract reports. Otherwise the mark does not move, and
  nothing is concluded from a log that is missing;
* every block is read a second time once it is final, for logs that move no money
  (an approval, an authorization), which a balance cannot miss.

Known limit: an endpoint that hides a transfer and also reports a matching false
balance is not caught. That needs a second, independent endpoint.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from anumati import verify as V
from anumati.adapters import evm, withdraw
from anumati.adapters import x402 as x
from anumati.adapters.base import Clock, OutcomeUnknown, Transport, WallClock

SCHEMA = "anumati.watch-state/0"
PROOF_GRACE_S = 30
VALID_S = x.MAX_VALID_S + 5  # the signature lasts 60 s; 5 s for the clock reading between decision and signing
FAILED_READS = 3
STALLED_S = 60
WEAKEN = ("ignore-reorgs", "trust-empty-answers", "no-deadline", "start-at-newest")

APPROVAL = evm.topic("Approval(address,address,uint256)")
CANCELED = evm.topic("AuthorizationCanceled(address,bytes32)")
OUTGOING = [x.TRANSFER, x.AUTHORIZATION_USED, CANCELED, APPROVAL]
ROOT = Path(__file__).resolve().parents[2]


class StateError(RuntimeError):
    """The watcher will not start: starting anyway could skip blocks unseen."""


class Discard(RuntimeError):
    """The chain changed, or the endpoint disagreed with itself, during a read. Read again."""


def load_pinned(period: int) -> tuple[Any, str, bytes]:
    name = "hour-signer.json" if period == V.HOUR_S else "period-signer.json"
    return V.load_key(json.loads((ROOT / "keys" / name).read_text()))


# ---------------------------------------------------------------- state

def save_state(path: Path, state: Mapping[str, Any], durable: bool = True) -> None:
    body = json.dumps(state, sort_keys=True, separators=(",", ":"))
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w") as f:
        f.write(json.dumps({"sha256": hashlib.sha256(body.encode()).hexdigest(), "state": body}))
        f.flush()
        if durable:
            os.fsync(f.fileno())
    os.replace(tmp, path)
    if durable:
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def load_state(path: Path) -> dict[str, Any]:
    try:
        outer = json.loads(path.read_text())
        body = outer["state"]
        good = hashlib.sha256(body.encode()).hexdigest() == outer["sha256"]
        state = json.loads(body)
    except FileNotFoundError:
        raise StateError(f"no state at {path}: start a new watch on purpose, or restore the file") from None
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        raise StateError(f"the state at {path} is unreadable") from None
    if not good or not isinstance(state, dict) or state.get("schema") != SCHEMA:
        raise StateError(f"the state at {path} is damaged")
    return state


# ---------------------------------------------------------------- the watcher

class Watcher:
    def __init__(self, transport: Transport, clock: Clock, state: dict[str, Any], path: Path, proofs: Callable[[], Iterable[Any]],
                 key: tuple[Any, str, bytes], weaken: str | None = None, durable: bool = True) -> None:
        self.t, self.clock, self.state, self.path, self.feed, self.key = transport, clock, state, path, proofs, key
        self.weaken, self.durable = weaken, durable
        self.wallet: str = state["wallet"]
        self.period: int = state["period_s"]
        self.receipts: dict[str, dict[str, Any]] = {}  # action_id -> receipt whose proof verified here
        self.bad_proofs = 0

    # ------------------------------------------------------------ starting
    @classmethod
    def begin(cls, transport: Transport, clock: Clock, wallet: str, path: Path, proofs: Callable[[], Iterable[Any]], key: tuple[Any, str, bytes],
              period: int, weaken: str | None = None, durable: bool = True) -> Watcher:
        """A new watch from the newest block on. Refuses to replace a state that exists."""
        if path.exists():
            raise StateError(f"{path} exists: resume it instead")
        if not x.is_address(wallet):
            raise StateError("the wallet must be 0x and 40 hex characters")
        cls._check_chain(transport)
        state: dict[str, Any] = {"schema": SCHEMA, "wallet": wallet.lower(), "chain_id": x.CHAIN_ID, "period_s": period, "marks": [], "finalized": None,
                                 "events": [], "alerts": {}, "failed_reads": 0, "confirmed": 0, "last_new_block_us": clock.now_us(), "stopped": False}
        w = cls(transport, clock, state, path, proofs, key, weaken, durable)
        state["marks"] = [w._newest_mark()]
        state["confirmed"] = state["marks"][0]["number"]
        w.save()
        return w

    @classmethod
    def resume(cls, transport: Transport, clock: Clock, wallet: str, path: Path, proofs: Callable[[], Iterable[Any]], key: tuple[Any, str, bytes],
               period: int, weaken: str | None = None, durable: bool = True) -> Watcher:
        """Continue from the last mark: everything since is read, however long the watcher was down."""
        state = load_state(path)
        if state["wallet"] != wallet.lower() or state["period_s"] != period:
            raise StateError("the state is for another wallet or signing period")
        cls._check_chain(transport)
        w = cls(transport, clock, state, path, proofs, key, weaken, durable)
        if weaken == "start-at-newest":
            state["marks"] = [w._newest_mark()]
            state["confirmed"] = state["marks"][0]["number"]
        return w

    @staticmethod
    def _check_chain(transport: Transport) -> None:
        got = int(str(x.rpc(transport, "eth_chainId", [])), 16)
        if got != x.CHAIN_ID:
            raise StateError(f"the endpoint is on chain {got}, not {x.CHAIN_ID}")

    def save(self) -> None:
        save_state(self.path, self.state, self.durable)

    # ------------------------------------------------------------ chain reads
    def _header(self, block: str | int) -> dict[str, Any] | None:
        h = x.rpc(self.t, "eth_getBlockByNumber", [hex(block) if isinstance(block, int) else block, False])
        return None if h is None else {"number": int(h["number"], 16), "hash": str(h["hash"]).lower(), "time": int(h["timestamp"], 16)}

    def _balance(self, block: int) -> int:
        data = x.BALANCE_OF + evm.word(self.wallet).hex()
        return int(str(x.rpc(self.t, "eth_call", [{"to": x.USDC, "data": data}, hex(block)])), 16)

    def _newest_mark(self) -> dict[str, Any]:
        for _ in range(FAILED_READS):
            h = self._header("latest")
            if h is None:
                break
            balance, again = self._balance(h["number"]), self._header(h["number"])
            if again is not None and again["hash"] == h["hash"]:
                return {**h, "balance": balance}
        raise StateError("could not read one block twice the same way")

    def _logs(self, lo: int, hi: int) -> list[dict[str, Any]]:
        me = "0x" + evm.word(self.wallet).hex()
        rows = {(str(r["blockHash"]), r["logIndex"]): r for r in (*x.get_logs(self.t, [OUTGOING, me], lo, hi), *x.get_logs(self.t, [x.TRANSFER, None, me], lo, hi))}
        headers: dict[int, dict[str, Any] | None] = {}
        out = []
        for r in rows.values():
            n = int(r["blockNumber"], 16)
            if n not in headers:
                headers[n] = self._header(n)
            h = headers[n]
            if str(r["address"]).lower() != x.USDC or not lo <= n <= hi or h is None or h["hash"] != str(r["blockHash"]).lower():
                raise Discard("a log names a block that is not on the chain")
            out.append(self._event(r, h))
        return sorted(out, key=lambda e: (e["block"], e["index"]))

    def _event(self, r: Mapping[str, Any], h: Mapping[str, Any]) -> dict[str, Any]:
        kind = {x.TRANSFER: "transfer", x.AUTHORIZATION_USED: "used", CANCELED: "canceled", APPROVAL: "approval"}[r["topics"][0]]
        e: dict[str, Any] = {"kind": kind, "tx": str(r["transactionHash"]).lower(), "block": h["number"], "block_hash": h["hash"], "time": h["time"],
                             "index": int(r["logIndex"], 16)}
        if kind in ("transfer", "approval"):
            e |= {"from": "0x" + r["topics"][1][-40:].lower(), "to": "0x" + r["topics"][2][-40:].lower(), "value": int(r["data"], 16)}
        else:
            e["nonce"] = str(r["topics"][2]).lower().removeprefix("0x")
        return e

    def _last_good_mark(self, head: int) -> dict[str, Any] | None:
        """The newest mark still on the chain, or None if the endpoint is behind it. Drops the marks that are not."""
        marks, fin = self.state["marks"], self.state["finalized"]
        if self.weaken == "ignore-reorgs":
            return dict(marks[-1]) if marks[-1]["number"] <= head else None
        good = len(marks)
        while good:
            m = marks[good - 1]
            if m["number"] > head:
                return None
            h = self._header(m["number"])
            if h is None:
                raise Discard("the endpoint does not know a block below its own newest one")
            if h["hash"] == m["hash"]:
                return dict(m)
            if fin is not None and m["number"] <= fin["number"]:
                break
            good -= 1
        first = marks[0]["number"]
        if fin is None or first > fin["number"]:  # the block this watch began at was replaced before it was final: take its successor
            h = self._header(first)
            if h is None:
                raise Discard("the block this watch began at is gone")
            return {**h, "balance": self._balance(first)}
        self.state["stopped"] = True
        self._alert("finality_violated", str(marks[0]["number"]), "a finalized block was replaced; nothing read so far can be relied on", marks[0]["number"])
        return None

    def _read_chain(self, now: int) -> None:
        s = self.state
        head = self._header("latest")
        if head is None:
            raise Discard("no newest block")
        mark = self._last_good_mark(head["number"])
        if mark is None or head["number"] <= mark["number"]:
            return
        found = self._logs(mark["number"] + 1, head["number"])
        balance = self._balance(head["number"])
        fin = self._header("finalized")
        again = self._header(head["number"])
        if again is None or again["hash"] != head["hash"]:
            raise Discard("the newest block was replaced during the read")
        second = self._logs(s["confirmed"] + 1, fin["number"]) if fin is not None and s["confirmed"] < fin["number"] <= mark["number"] else None
        net = sum((e["to"] == self.wallet) * e["value"] - (e["from"] == self.wallet) * e["value"] for e in found if e["kind"] == "transfer")
        below = [e for e in s["events"] if e["block"] <= mark["number"]]
        s["marks"] = [m for m in s["marks"] if m["number"] < mark["number"]] + [mark]  # later marks are off the chain, whether this read adds up or not
        if mark["balance"] + net != balance and self.weaken != "trust-empty-answers":
            seen = {(e["block_hash"], e["index"]) for e in found}
            s["events"] = below + sorted([e for e in s["events"] if e["block"] > mark["number"] and (e["block_hash"], e["index"]) not in seen] + found,
                                         key=lambda e: (e["block"], e["index"]))
            s["failed_reads"] += 1
            if s["failed_reads"] >= FAILED_READS:
                self._alert("records_incomplete", str(mark["number"]),
                            f"USDC moved that the endpoint's logs do not show: the balance is off by {balance - mark['balance'] - net}", mark["number"])
            return
        if second is not None and fin is not None:
            known = {(e["block_hash"], e["index"]) for e in below}
            below = sorted(below + [e for e in second if (e["block_hash"], e["index"]) not in known], key=lambda e: (e["block"], e["index"]))
            s["confirmed"] = fin["number"]
        s["events"] = below + found
        s["marks"].append({**head, "balance": balance})
        s["failed_reads"], s["last_new_block_us"] = 0, now
        if fin is not None and fin["number"] <= head["number"] and (s["finalized"] is None or fin["number"] > s["finalized"]["number"]):
            s["finalized"] = fin
            old = [m for m in s["marks"] if m["number"] <= fin["number"]]
            s["marks"] = old[-1:] + [m for m in s["marks"] if m["number"] > fin["number"]]
        present = {e["tx"] for e in s["events"]}
        for a in s["alerts"].values():
            if a["kind"] in ("stalled", "records_incomplete") and a["status"] == "open":
                a["status"] = "over"
            elif a["tx"] and a["tx"] not in present:
                a["status"] = "reorged_out"
            elif a["status"] == "reorged_out":
                a["status"] = "open"

    # ------------------------------------------------------------ judging
    def _alert(self, kind: str, what: str, detail: str, block: int, tx: str | None = None, block_time: int | None = None) -> None:
        self.state["alerts"].setdefault(f"{kind}:{what}", {"kind": kind, "detail": detail, "block": block, "tx": tx, "block_time_s": block_time,
                                                          "raised_at_us": self.now, "status": "open"})

    def _take_proofs(self) -> None:
        for p in self.feed():
            if V.verify_proof(p, *self.key, period=self.period):
                self.bad_proofs += 1
            else:
                self.receipts[p["receipt"]["action"]["action_id"]] = p["receipt"]

    def payments(self) -> list[dict[str, Any]]:
        """Every payment now on the chain, with the transfer that follows its authorization."""
        moves = {(e["block_hash"], e["tx"], e["index"]): e for e in self.state["events"] if e["kind"] == "transfer"}
        return [{**e, "transfer": moves.get((e["block_hash"], e["tx"], e["index"] + 1))} for e in self.state["events"] if e["kind"] == "used"]

    def _judge(self, now: int) -> None:
        linked, used = set(), set()
        # While a read does not add up, a log that seems absent above the mark may only have been left out, and
        # a payment seen twice may be one payment before and after a reorganization.
        unsure_above = self.state["marks"][-1]["number"] if self.state["failed_reads"] else None
        for p in self.payments():
            t, nonce = p["transfer"], p["nonce"]
            if t is not None and t["from"] == self.wallet:
                linked.add((t["block_hash"], t["index"]))
            r = self.receipts.get(nonce)
            at, what = (p["block"], p["tx"], p["time"]), f"{nonce}:{p['tx']}"
            if r is None:
                if now > (p["time"] + self.period + PROOF_GRACE_S) * 1_000_000 and self.weaken != "no-deadline":
                    self._alert("no_proven_allow", what, f"a payment names receipt {nonce[:16]}, which nobody has proven", *at)
                continue
            if r["decision"] != "allow":
                self._alert("denied_receipt", what, f"a payment names receipt {nonce[:16]}, which was denied: {r['reason_code']}", *at)
                continue
            unsure = unsure_above is not None and p["block"] > unsure_above
            if t is None and unsure:
                continue
            order = {} if t is None else {"to": t["to"], "value": t["value"]}
            problems, _ = (withdraw.judge if r["action"]["venue"] == withdraw.VENUE else x.judge)(order, r["action"])
            if nonce in used and not unsure:
                problems.append("the receipt was paid twice")
            used.add(nonce)
            if problems:
                self._alert("differs_from_receipt", what, "; ".join(problems), *at)
            elif p["time"] * 1_000_000 > r["decided_at"]["t_us"] + VALID_S * 1_000_000:
                self._alert("outside_validity", what, f"paid {p['time'] - r['decided_at']['t_us'] // 1_000_000} s after the decision, when the gateway's signature had expired", *at)
            late = self.state["alerts"].get(f"no_proven_allow:{what}")
            if late and not problems and late["status"] == "open":
                late["status"] = "proven_late"
        count: dict[str, int] = {}
        unlinked: set[str] = set()
        for e in self.state["events"]:
            at = (e["block"], e["tx"], e["time"])
            if e["kind"] == "transfer" and e["from"] == self.wallet and (e["block_hash"], e["index"]) not in linked:
                if unsure_above is not None and e["block"] > unsure_above:
                    continue
                what = f"{e['tx']}:{e['to']}:{e['value']}"
                count[what] = n = count.get(what, 0) + 1
                unlinked.add(f"transfer_without_authorization:{what}:{n}")
                self._alert("transfer_without_authorization", f"{what}:{n}", f"{e['value']} units of USDC left for {e['to']} outside the gateway", *at)
            elif e["kind"] == "approval" and e["value"] > 0:
                self._alert("approval_outside_gateway", f"{e['tx']}:{e['to']}", f"{e['to']} may now spend up to {e['value']} units of this wallet's USDC", *at)
            elif e["kind"] == "canceled":
                self._alert("cancellation_outside_gateway", f"{e['nonce']}:{e['tx']}", "an authorization was cancelled with the wallet's key; the gateway never does this", *at)

        if unsure_above is None:
            for k, a in self.state["alerts"].items():
                if a["kind"] == "transfer_without_authorization" and a["status"] == "open" and k not in unlinked:
                    a["status"] = "explained"  # its authorization had been left out and turned up in the second read

    # ------------------------------------------------------------ one read
    def read(self) -> None:
        """Read the chain and the proofs once, judge, and save. Never raises for the endpoint's sake."""
        if self.state["stopped"]:
            raise StateError("stopped: a finalized block was replaced")
        self.now = self.clock.now_us()
        self._take_proofs()
        try:
            self._read_chain(self.now)
        except (Discard, OutcomeUnknown, RuntimeError, ValueError, KeyError, TypeError, IndexError):
            pass  # nothing was changed; if it keeps happening, the lines below say so
        s = self.state
        if not s["stopped"]:
            self._judge(self.now)
            incomplete = any(a["kind"] == "records_incomplete" and a["status"] == "open" for a in s["alerts"].values())
            if self.now - s["last_new_block_us"] > STALLED_S * 1_000_000 and not incomplete:
                self._alert("stalled", str(s["marks"][-1]["number"]), f"no new block read for more than {STALLED_S} s: the wallet is not being watched", s["marks"][-1]["number"])
        self.save()

    def settled(self) -> list[str]:
        """Payments that match a proven allow and whose block is finalized."""
        fin = self.state["finalized"]
        bad = {a["tx"] for a in self.state["alerts"].values() if a["status"] not in ("proven_late", "explained")}
        return sorted(p["nonce"] for p in self.payments() if fin and p["block"] <= fin["number"] and p["tx"] not in bad
                      and self.receipts.get(p["nonce"], {}).get("decision") == "allow")

    def report(self) -> dict[str, Any]:
        s, settled = self.state, self.settled()
        on_chain = {p["nonce"] for p in self.payments()}
        return {"wallet": self.wallet, "last_block": s["marks"][-1]["number"], "finalized_block": s["finalized"] and s["finalized"]["number"],
                "settled": settled, "seen": sorted(on_chain - set(settled)), "alerts": s["alerts"], "stopped": s["stopped"],
                "proven_allows_not_on_chain": sorted(a for a, r in self.receipts.items() if r["decision"] == "allow" and a not in on_chain),
                "proofs_refused": self.bad_proofs}


# ---------------------------------------------------------------- live

class ProofFolder:
    """New proofs from every .jsonl and .jsonl.gz file in a folder. A file is read again when it changes."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.seen: dict[Path, tuple[int, int]] = {}

    def __call__(self) -> list[Any]:
        out: list[Any] = []
        for p in sorted(self.folder.glob("*proofs*.jsonl*")):
            st = p.stat()
            if self.seen.get(p) == (st.st_mtime_ns, st.st_size):
                continue
            try:
                raw = gzip.decompress(p.read_bytes()) if p.suffix == ".gz" else p.read_bytes()
                rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
            except (OSError, EOFError, ValueError):
                continue  # half written: try again at the next read
            self.seen[p] = (st.st_mtime_ns, st.st_size)
            out += rows
        return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Watch a Base Sepolia wallet's USDC. Read-only.")
    ap.add_argument("--wallet", required=True)
    ap.add_argument("--proofs", type=Path, required=True, help="folder of proof files (*proofs*.jsonl or .jsonl.gz)")
    ap.add_argument("--state", type=Path, required=True)
    ap.add_argument("--start-now", action="store_true", help="begin a new watch at the newest block; without it, the state must exist")
    ap.add_argument("--period", type=int, choices=V.PERIODS, default=V.HOUR_S)
    ap.add_argument("--every", type=float, default=5.0, help="seconds between reads")
    ap.add_argument("--reads", type=int, default=0, help="stop after this many reads (0: until interrupted)")
    a = ap.parse_args(argv)
    if os.environ.get("ANUMATI_WATCH_LIVE") != "1":
        raise SystemExit("set ANUMATI_WATCH_LIVE=1 to let the watcher read the public Base Sepolia endpoint")
    start = Watcher.begin if a.start_now else Watcher.resume
    try:
        w = start(x.LiveTransport(), WallClock(), a.wallet, a.state, ProofFolder(a.proofs), load_pinned(a.period), a.period)
    except (StateError, OutcomeUnknown, RuntimeError) as e:
        raise SystemExit(f"not started: {e}") from None
    shown: dict[str, str] = {}
    n = 0
    try:
        while not w.state["stopped"] and (not a.reads or n < a.reads):
            w.read()
            n += 1
            for k, al in w.state["alerts"].items():
                if shown.get(k) != al["status"]:
                    shown[k] = al["status"]
                    print(json.dumps({"alert": k, **al}), flush=True)
            time.sleep(a.every)
    except KeyboardInterrupt:
        pass
    print(json.dumps({k: v for k, v in w.report().items() if k != "alerts"}, indent=1))
    return 1 if w.state["alerts"] else 0


if __name__ == "__main__":
    sys.exit(main())
