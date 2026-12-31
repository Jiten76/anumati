"""One region's decider as a service: the ``check()`` a gateway calls before money moves.

Run: PYTHONPATH=src python3 -m anumati.decider --region r01 --data DIR --grants DIR
         --policy frozen/policy.json --authority http://host:8096 [--port 8095]

``POST /v1/check`` ``{"region", "action"}`` with a gateway's credential
(``ANUMATI_GATEWAY_TOKENS``, ``name=token`` pairs) answers ``{"receipt"}``. The receipt is on
disk before the answer leaves. Every other status means no usable decision, and the gateway
must block:

* 400 the call is malformed; nothing was decided or recorded
* 401 not a gateway
* 409 another region's call. A retry must reach the region that saw the first attempt, or
  it is decided twice (reference-stack ``docs/gateway-interface.md`` section 9)
* 503 not ready, too many calls waiting, or the log failed

**More than one machine.** With ``--keepers URL,URL,URL`` (:mod:`anumati.keeper`, decision 0027)
start this on two machines or more. One is in charge, the others stand by and answer 503 with
``"standby": true``: the gateway asks the next one. A decider that was replaced stops.

**What the gateway has seen.** An answer carries ``"log": {"length", "mark"}``, the name of the log
it is based on. The gateway sends the last one back as ``"seen"``. If this log does not hold that
decision, it was put back from an older copy: the decider writes that down beside the log, stops,
and does not start again until the log holds it.

**New grants.** Grants are read from files at start, and from the authority when a payment names
one this decider does not hold (decision 0028). An agent's grant for bank transfers or wallet
payments must be for one payment to one payee, else it is refused, unless ``--allow-open-grants``.

**A payment asked for again** (decision 0029). The verdict is ``replayed``. If the first was allowed, for
exactly this payment, the answer also carries ``"earlier": {"receipt", "stands"}``: the first receipt, and
whether its permission still holds now. A gateway that does not know whether the payment left may then
send the same one again, if the bank takes two with one id as one.

``GET /v1/used?grant=HASH``, for the bills desk (``ANUMATI_DESK_TOKENS``): what was allowed under a bill's
grant, and whether it can still be used. Only a decider that is still in charge answers.

**One thread decides.** Calls wait in a queue; the thread takes all that wait, decides them
in order and flushes once. So two copies of one call cannot both be allowed, and two calls
cannot both spend the last of a limit. The file lock of :mod:`anumati.decisionlog` keeps a
second decider for the region out.

**After any failure it stops.** A failed write or an unexpected error ends the process with
no answer given. The next start recovers from the log.

**Not ready until the revocations are current.** At start it reads every record of the
authority (:mod:`anumati.authority`). Until then it answers 503, which uses up no action id.
If the authority falls silent later, calls are denied ``stale_revocation_view`` after T.

**What time it is** (decision 0031). The later of this machine's clock and the authority's: its last
record, plus the time gone by since that came, on a clock that nobody can set. So a clock set back does
not bring back what was withdrawn or ran out, and does not hide that the authority fell silent.

Grants are read once, at start, from every ``*.json`` file in the grants directory
(``anumati.grants/1``). Keep old files: recovery needs each grant the log names. Whoever can
write that directory decides who may spend.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import queue
import random
import re
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from anumati.authority import PAGE, JsonHandler, Server, caller, now_us, steady_us, tokens
from anumati.bills import one_payment
from anumati.check import ENVELOPE, CheckResult, Policy, RegionState, not_in_force
from anumati.decisionlog import Copy, DecisionLog, LogCorrupt, Recovery, refuse_unrecordable
from anumati.drill import GRANTORS as PLANTED_BY
from anumati.grants import Grant, Registry, signature_ok
from anumati.harness import _receipt_body
from anumati.herald import from_env
from anumati.keys import public
from anumati.quorum import NoMajority, Quorum
from anumati.quorum_rules import knows, majority
from anumati.revocation import RegionView, authority_key

MAX_BATCH = 256
MAX_WAITING = 4096
ANSWER_S = 10.0
POLL_S = 0.25


def load_grants(directory: Path, open_grants: bool = True, desk: str = "") -> Registry:
    """Every grant and public key in the directory. A grant that would not be enforced stops the start."""
    reg = Registry()
    for path in sorted(directory.glob("*.json")):
        doc = json.loads(path.read_text())
        if doc.get("schema") != "anumati.grants/1":
            raise SystemExit(f"{path}: schema {doc.get('schema')!r} is not anumati.grants/1")
        for principal, key in doc["public_keys"].items():
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
            if principal in reg.keys and reg.keys[principal].public_bytes_raw() != pub.public_bytes_raw():
                raise SystemExit(f"{path}: a second key for {principal}")
            reg.add_key(principal, pub)
        for g in doc["grants"]:
            why = None if open_grants else one_payment(g["body"], desk)
            if why:
                raise SystemExit(f"{path}: a grant is refused because {why}. Sign it to a bills desk (docs/service.md), or start with --allow-open-grants")
            if reg.add(Grant(g["body"], bytes.fromhex(g["signature_hex"]))) != g["grant_hash"]:
                raise SystemExit(f"{path}: a grant's hash is not the one the file names")
    return reg


class GrantFeed:
    """Grants handed out by the authority since the start."""

    def __init__(self, url: str, registry: Registry, open_grants: bool, desk: str = "") -> None:
        self.url, self.registry, self.open_grants, self.desk = url, registry, open_grants, desk
        self.lock = threading.Lock()
        self.have = 0
        self.began = -1.0

    def read(self) -> None:
        """All pages. What the authority says is not trusted: a grant whose signature fails is left out."""
        self.began = time.monotonic()
        while True:
            with urllib.request.urlopen(f"{self.url}/v1/grants?after={self.have}", timeout=2) as r:
                doc = json.load(r)
            for rec in doc["grants"]:
                self.have += 1
                try:
                    g = Grant(rec["body"], bytes.fromhex(rec["signature_hex"]))
                    why = None if self.open_grants else one_payment(g.body, self.desk)
                    if why is None and not signature_ok(g, self.registry.keys.get(g.grantor)):
                        why = "its signature does not verify"
                    if why is None:
                        self.registry.add(g)
                except Exception as e:
                    why = f"{type(e).__name__}: {e}"
                if why:
                    print(f"grant {str(rec.get('grant_hash'))[:16]} left out: {why}", file=sys.stderr, flush=True)
            if not doc["grants"]:
                return

    def find(self, grant: Any) -> None:
        """Before a payment under an unknown grant is judged: a deny would use up its id for good."""
        asked = time.monotonic()
        if isinstance(grant, str) and grant not in self.registry.grants:
            with self.lock:
                if self.began < asked and grant not in self.registry.grants:
                    self.read()


@dataclass
class Waiting:
    action: Mapping[str, Any]
    seen: tuple[int, str] | None = None
    done: threading.Event = field(default_factory=threading.Event)
    receipt: dict[str, Any] | None = None
    log: dict[str, Any] | None = None  # the log the answer is based on
    earlier: dict[str, Any] | None = None
    about: str | None = None  # no payment, a question: was this grant used
    used: dict[str, Any] | None = None


class Decider:
    def __init__(self, region: str, log_path: Path, registry: Registry, policy_doc: Mapping[str, Any],
                 stop: Callable[[str], None], level: str = "full", clock: Callable[[], int] = now_us,
                 quorum: Quorum | None = None, feed: GrantFeed | None = None,
                 authority: Ed25519PublicKey | None = None, steady: Callable[[], int] = steady_us) -> None:
        self.feed = feed
        self.steady, self.heard = steady, (-1, 0)  # the last record's date, and when it came
        self.region, self.registry, self.stop, self.clock = region, registry, stop, clock
        self.policy_doc = {**policy_doc, "clock_source": "system-utc"}
        self.policy = Policy.from_frozen(policy_doc)

        def fresh() -> RegionState:
            return RegionState(region=region, policy_versions={self.policy.version}, revocation_watermark_us=-1)

        self.view = RegionView(pub=authority or authority_key().public_key())
        self.view_lock = threading.RLock()
        self.current = False  # has the revocation feed been caught up once
        self.queue: queue.Queue[Waiting] = queue.Queue(MAX_WAITING)
        self.log: DecisionLog
        self.recovery: Recovery
        self.behind = log_path.with_name(log_path.name + ".behind")
        self.copy = Copy(log_path, fresh, registry, level, quorum) if quorum else None  # until take_charge() it only stands by
        if self.copy is None:
            self.state = fresh()
            self.log, self.recovery = DecisionLog.open(log_path, self.state, registry, level=level)
            self._not_older(log_path)

    def take_charge(self, first: bool = False) -> None:
        """``NoMajority`` if this decider is not in charge now: ask again."""
        assert self.copy is not None
        self.log, self.recovery = DecisionLog.of(self.copy, first)
        self.state = self.copy.state
        self._not_older(self.copy.path)

    def _not_older(self, log_path: Path) -> None:
        if self.behind.exists():
            doc = json.loads(self.behind.read_text())
            if not knows(self.log.marks, (doc["length"], doc["mark"])):
                raise LogCorrupt(f"{log_path} does not hold decision {doc['length']}, which a gateway was answered from ({self.behind}). "
                                 "It is an older copy: find the newer log. Starting on this one would forget what was spent")
            os.replace(self.behind, self.behind.with_name(f"{self.behind.name}-resolved-{self.clock()}"))

    def _receipt(self, action: Mapping[str, Any], result: CheckResult, at: int, state: RegionState) -> dict[str, Any]:
        return _receipt_body(action, result, at, state, self.policy_doc)

    # ---- revocations

    def authority_us(self) -> int:
        """At least this late it is for the authority. -1: nothing heard yet."""
        with self.view_lock:
            date, now = self.view.watermark_us, self.steady()
            if date != self.heard[0]:
                self.heard = (date, now)
            return date + now - self.heard[1] if date >= 0 else -1

    def now(self) -> int:
        return max(self.clock(), self.authority_us())

    def receive(self, records: list[Any], more: bool = False) -> None:
        """``more``: there are later records that were not read yet, so this view is not complete."""
        with self.view_lock:
            for r in records:
                self.view.receive(r)
            self.authority_us()  # notes when it came
            if not more and self.view.watermark_us >= self.clock() - self.policy.revocation_slo_us:
                self.current = True

    def follow(self, url: str) -> None:
        while True:
            try:
                with urllib.request.urlopen(f"{url}/v1/records?after={self.view.next_seq - 1}", timeout=2) as r:
                    records = json.load(r)["records"]
                self.receive(records, more=len(records) >= PAGE)
                if len(records) > 1 and not self.current:
                    continue  # more pages to read
            except Exception as e:  # the watermark stops moving, and check() denies after T
                print(f"revocation feed: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            time.sleep(POLL_S)

    # ---- decisions

    def check(self, action: Mapping[str, Any], seen: tuple[int, str] | None = None) -> Waiting:
        """With the receipt, once it is on disk. Without: no answer, and the call may have been decided."""
        w = Waiting(action, seen)
        self.queue.put_nowait(w)
        w.done.wait(ANSWER_S)
        return w

    def used(self, grant: str) -> Waiting:
        w = Waiting({}, about=grant)
        self.queue.put_nowait(w)
        w.done.wait(ANSWER_S)
        return w

    def _stands(self, chain: list[str], now_us: int) -> bool:
        """Could a payment under this chain still leave now?"""
        grants = [self.registry.grants[h] for h in chain if h in self.registry.grants]
        return len(grants) == len(chain) and not_in_force(grants, now_us, self.state, self.policy) is None

    def _earlier(self, action: Mapping[str, Any]) -> dict[str, Any] | None:
        first = self.log.allowed(str(action["action_id"]))
        if first is None or first["delegation_chain"][-1] != action["grant"] or any(action.get(k) != v for k, v in first["action"].items()):
            return None
        if {k for k, v in action.items() if v is not None} - set(ENVELOPE) != {k for k, v in first["action"].items() if v is not None}:
            return None
        return {"receipt": first, "stands": self._stands(first["delegation_chain"], self.now())}

    def _used(self, grant: str) -> dict[str, Any]:
        """After this answer no payment can be allowed under a grant that is ``over`` and does not show it here."""
        # both clocks must say that it is over: one that ran ahead for a moment would have a bill paid twice
        now, (chain, whole) = min(self.clock(), self.authority_us()), self.registry.chain(grant)
        over = whole and any(now >= g.body["expires_us"] or self.state.revocations.get(g.grant_hash, now) + self.policy.revocation_slo_us <= now for g in chain)
        paid = [self.log.allowed(a) for a in self.log.paid_by.get(grant, [])]
        return {"grant": grant, "known": whole, "over": over, "allowed": [{"action": r["action"], "at_us": r["decided_at"]["t_us"]} for r in paid if r]}

    def decide_waiting(self) -> None:
        batch: list[Waiting] = []
        questions: list[Waiting] = []
        first = self.queue.get()
        while True:
            (batch if first.about is None else questions).append(first)
            if len(batch) + len(questions) >= MAX_BATCH:
                break
            try:
                first = self.queue.get_nowait()
            except queue.Empty:
                break
        for w in batch:
            if not knows(self.log.marks, w.seen):
                assert w.seen is not None
                with open(self.behind, "w") as f:
                    json.dump({"length": w.seen[0], "mark": w.seen[1], "this_log": self.log.seq}, f)
                    f.flush()
                    os.fsync(f.fileno())
                raise LogCorrupt(f"a gateway has seen decision {w.seen[0]}, and this log of {self.log.seq} does not hold it: it is an older copy")
        with self.view_lock:
            self.state.revocation_watermark_us = self.view.watermark_us
            self.state.revocations = dict(self.view.revocations)
        for w in questions:
            w.used = self._used(str(w.about))
            w.done.set()
        if not batch:
            return
        receipts = self.log.decide([(w.action, self.now()) for w in batch], self.state, self.registry, self.policy, self._receipt)
        log = {"length": self.log.seq, "mark": self.log.marks[-1]}
        for w, receipt in zip(batch, receipts, strict=True):
            if receipt["reason_code"] == "replayed":
                w.earlier = self._earlier(w.action)
            w.receipt, w.log = receipt, log
            w.done.set()

    def loop(self) -> None:
        while True:
            try:
                self.decide_waiting()
            except BaseException as e:
                self.stop(f"{type(e).__name__}: {e}")
                return


def _seen(doc: Mapping[str, Any]) -> tuple[int, str] | None:
    seen = doc.get("seen")
    if seen is None:
        return None
    if (not isinstance(seen, dict) or type(seen.get("length")) is not int or seen["length"] < 0
            or not isinstance(seen.get("mark"), str) or not re.fullmatch(r"[0-9a-f]{64}", seen["mark"])):
        raise ValueError("seen must be the log of an earlier answer")
    return seen["length"], seen["mark"]


class DeciderServer(Server):
    decider: Decider | None = None  # None: standing by
    standing_by: Decider | None = None
    missing: int | None = None  # records that a majority holds and the one standing by does not, when it last looked


def serve(decider: Decider | None, gateways: Mapping[str, str], host: str, port: int, desks: Mapping[str, str] | None = None, drill: str = "") -> DeciderServer:
    class Handler(JsonHandler):
        server: DeciderServer

        def used(self, decider: Decider | None, query: str) -> None:
            if caller(self.headers, desks or {}) is None:
                return self.answer(401, {"error": "a desk's credential is needed"})
            grant = urllib.parse.parse_qs(query).get("grant", [""])[0]
            if decider is None:
                return self.answer(503, {"error": "standing by", "standby": True})
            try:
                if decider.feed:
                    decider.feed.find(grant)
                done = decider.used(grant)
                if done.used is None or not decider.current:
                    return self.answer(503, {"error": "no answer in time"})
                if decider.log.quorum:
                    decider.log.quorum.confirm()
            except Exception as e:
                return self.answer(503, {"error": f"{type(e).__name__}: {e}"})
            self.answer(200, done.used)

        def do_GET(self) -> None:
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/v1/used":
                return self.used(self.server.decider, url.query)
            if self.path != "/healthz":
                return self.answer(404, {"error": "not found"})
            decider = self.server.decider
            if decider is None:
                by = self.server.standing_by
                return self.answer(200, {"ok": True, "standby": True, "missing": self.server.missing, "withdrawals_read": by is not None and by.current})
            age = (now_us() - decider.view.watermark_us) // 1000 if decider.view.watermark_us >= 0 else None
            self.answer(200 if decider.current else 503, {
                "ok": decider.current, "region": decider.region, "decisions": decider.log.seq, "flushes": decider.log.flushes,
                "grants": len(decider.registry.grants), "revocation_view_age_ms": age, "recovered": decider.recovery.records})

        def do_POST(self) -> None:
            try:
                doc = self.body()
            except ValueError:
                self.close_connection = True
                return self.answer(400, {"error": "invalid JSON body"})
            if self.path != "/v1/check":
                return self.answer(404, {"error": "not found"})
            who = caller(self.headers, gateways)
            if who is None:
                return self.answer(401, {"error": "a gateway credential is needed"})
            if not isinstance(doc, dict) or not isinstance(doc.get("action"), dict):
                return self.answer(400, {"error": "region and action are needed"})
            decider = self.server.decider
            if decider is None:
                return self.answer(503, {"error": "standing by", "standby": True})
            if doc.get("region") != decider.region:
                return self.answer(409, {"error": f"this is the decider of {decider.region}"})
            if not decider.current:
                return self.answer(503, {"error": "revocations are not current yet"})
            try:
                refuse_unrecordable(doc["action"])
                if decider.feed:
                    try:
                        decider.feed.find(doc["action"].get("grant"))
                    except Exception as e:  # not known whether there is such a grant: nothing is decided
                        return self.answer(503, {"error": f"grants cannot be read: {type(e).__name__}"})
                if drill and who == drill:
                    g = decider.registry.grants.get(str(doc["action"].get("grant")))
                    if g is not None and g.grantor not in PLANTED_BY:  # else the test's credential could use up a real bill
                        return self.answer(403, {"error": "this credential is for the daily test and its own permissions"})
                done = decider.check(doc["action"], _seen(doc))
            except ValueError as e:
                return self.answer(400, {"error": str(e)})
            except queue.Full:
                return self.answer(503, {"error": "too many calls waiting"})
            if done.receipt is None:
                return self.answer(503, {"error": "no answer in time"})
            self.answer(200, {"receipt": done.receipt, "log": done.log, **({"earlier": done.earlier} if done.earlier else {})})

    server = DeciderServer((host, port), Handler)
    server.decider = decider
    return server


def stand_by(quorum: Quorum, decider: Decider, server: DeciderServer, first: bool = False) -> None:
    """Keep up with the region's log until the region has no decider, then take charge. More than one
    may try at once."""
    copy, feed, told = decider.copy, decider.feed, ""
    assert copy is not None

    def grants() -> str:
        """The log may name a grant from the first moment the authority has it."""
        try:
            if feed:
                with feed.lock:
                    feed.read()
        except OSError as e:
            return f"grants cannot be read from the authority: {e}"
        return ""

    while True:
        time.sleep(0.2 + random.random() * 0.5)
        states = quorum.states()
        if quorum.quiet(states):
            if why := grants():  # if the log needs one of them, recovery stops and says so
                print(why, file=sys.stderr, flush=True)
            try:
                return decider.take_charge(first)
            except NoMajority as e:
                print(f"not in charge: {e}", file=sys.stderr, flush=True)
        elif quorum.behind(states) > 0 or copy.behind_the_quorum():
            why, until = "", time.monotonic() + 1  # then look again whether somebody is in charge
            try:
                while not why and (quorum.behind(states) > 0 or copy.behind_the_quorum()) and time.monotonic() < until:
                    if quorum.behind(states) > 0:
                        quorum.keep_up(states)
                    why = grants()  # after the records: one of them may be about a grant of a moment ago
                    if not why:
                        copy.catch_up()
            except (OSError, NoMajority) as e:
                why = str(e)
            if why and why != told:
                print(f"standing by, not up to date: {why}", file=sys.stderr, flush=True)
            told = why
        if sum(s is not None for s in states) >= majority(len(states)):
            server.missing = max(0, quorum.behind(states)) + copy.behind_the_quorum()


def watch(quorum: Quorum) -> None:
    """Stop at once when replaced, not only at the next payment."""
    while quorum.replaced is None:
        time.sleep(0.2)
    _exit(f"replaced: {quorum.replaced}")


def _exit(why: str) -> None:
    print(f"decider stops: {why}", file=sys.stderr, flush=True)
    os._exit(70)


def main() -> None:
    ap = argparse.ArgumentParser(description="Anumati region decider")
    ap.add_argument("--region", required=True)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--grants", type=Path, required=True)
    ap.add_argument("--policy", type=Path, required=True)
    ap.add_argument("--authority", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8095)
    ap.add_argument("--keepers", default="", help="three or more keeper URLs, comma separated")
    ap.add_argument("--first-start", action="store_true", help="the keepers are new and empty; give them this machine's log")
    ap.add_argument("--allow-open-grants", action="store_true", help="let an agent hold a grant to pay several times or several payees")
    ap.add_argument("--authority-key", help="the revocation authority's public key; without it, the lab key that anyone can sign with")
    ap.add_argument("--drill-login", default="", help="the name in ANUMATI_GATEWAY_TOKENS that only the daily test uses: it can ask about the test's own permissions and no others")
    ap.add_argument("--only-desk", default="", help="the bills desk's name (platform:payables): nobody else may sign a bank or wallet payment for an agent, not even the person")
    a = ap.parse_args()
    if a.only_desk and a.allow_open_grants:
        ap.error("--only-desk and --allow-open-grants contradict each other")
    if not a.only_desk:
        print("a grant that a person signs straight to an agent goes past the bills desk and its checks; use --only-desk", file=sys.stderr, flush=True)
    signer = public(a.authority_key) if a.authority_key else None
    if signer is None:
        print("believing the lab key of the revocation authority, which anyone can derive; use --authority-key", file=sys.stderr, flush=True)
    gateways = tokens(os.environ.get("ANUMATI_GATEWAY_TOKENS", ""))
    if not gateways:
        raise SystemExit("ANUMATI_GATEWAY_TOKENS is empty: no gateway could call")
    desks = tokens(os.environ.get("ANUMATI_DESK_TOKENS", ""))
    quorum = None
    if a.keepers:
        token = os.environ.get("ANUMATI_KEEPER_TOKEN", "")
        if not token:
            raise SystemExit("ANUMATI_KEEPER_TOKEN is needed with --keepers")
        quorum = Quorum(a.region, [u.strip().rstrip("/") for u in a.keepers.split(",")], token)

    registry = load_grants(a.grants, a.allow_open_grants, a.only_desk)
    feed = GrantFeed(a.authority.rstrip("/"), registry, a.allow_open_grants, a.only_desk)

    def start() -> Decider:
        return Decider(a.region, a.data / f"{a.region}.log", registry, json.loads(a.policy.read_text()), _exit,
                       quorum=quorum, feed=feed, authority=signer)

    follow = functools.partial(threading.Thread, args=(a.authority.rstrip("/"),), daemon=True)
    if quorum is None:
        try:
            with feed.lock:
                feed.read()
        except OSError as e:  # if the log needs one of them, recovery stops and says so
            print(f"grants cannot be read from the authority: {e}", file=sys.stderr, flush=True)
        decider = start()  # before the port is open: until then a gateway knows its call did not arrive
        server = serve(decider, gateways, a.host, a.port, desks, a.drill_login)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    else:
        server = serve(None, gateways, a.host, a.port, desks, a.drill_login)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        decider = server.standing_by = start()
        follow(target=decider.follow).start()  # also while it stands by: a day has 172,800 records of the authority
        stand_by(quorum, decider, server, a.first_start)
        threading.Thread(target=watch, args=(quorum,), daemon=True).start()
        print(f"in charge of {a.region}: term {quorum.term}, {decider.recovery.records} decisions"
              + (f"; this machine had others, now in {decider.recovery.behind}" if decider.recovery.behind else ""), file=sys.stderr, flush=True)
    server.decider = decider
    from_env(a.region, decider.log.digests, decider.log.marks, decider.log.secured)
    if quorum is None:
        follow(target=decider.follow).start()
    decider.loop()  # returns only after _exit


if __name__ == "__main__":
    main()
