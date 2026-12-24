"""The review desk: what a person may read, approve and revoke (M15, decision 0022).

``Desk`` holds the rules and no HTML; ``review_html`` draws it and ``review_web`` serves it. It holds no key.
It has the address of the human signer, which wants the person's PIN with every request, and an
authority that sends revocations out (``anumati.fleet``).

A request is a grant body in a JSON file, written by whoever wants the grant. It is known by its hash,
the same one the signed grant will have. Approving names a hash, the files are read again, and only a
file that still has that hash is signed, so what is signed is what was on the screen.

A desk starts in a new, empty folder each time and does not pick up an earlier one.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from anumati import handoff, second_line
from anumati import verify as V
from anumati.canonical import EncodingError, leaf_hash
from anumati.custody import MAX_REQUEST, RemoteKey, SignerDown, SignerRefused
from anumati.grants import GRANT_FIELDS, Grant, Registry, sign_grant, signature_ok
from anumati.receipt import body_of
from anumati.scope import region_part, shares_sound, widenings

WEAKEN = ("signs-latest", "raw-text", "any-origin", "no-wait", "trusts-receipts")
MAX_FILES = 200
REGIONS = tuple(f"r{i:02d}" for i in range(1, 13))
LATEST_US = 253_370_764_800 * 1_000_000  # the year 9999: later times cannot be shown as a date
# What the checker enforces for each rail (anumati/check.py). Anything else in a scope would be shown to the person and then ignored.
SCOPE: dict[str, tuple[str, ...]] = {
    "order": ("venues", "instrument_classes", "sides", "market_caps_minor"),
    "wallet_spend": ("venues", "assets", "payee_allowlist"),
    "ach": ("venues", "directions", "counterparty_classes"),
    "card": ("venues", "currencies", "merchant_categories", "any_merchant_categories", "merchant_countries", "payee_allowlist"),
}


class Authority(Protocol):
    regions: list[str]
    slo_ms: int
    applied: dict[int, dict[str, int]]

    def now_us(self) -> int: ...

    def add(self, grant: Grant, keys: Mapping[str, bytes]) -> None: ...

    def revoke(self, grant_hash: str) -> dict[str, Any]: ...

    def wait(self, seq: int, seconds: float) -> dict[str, int]: ...

    def trouble(self) -> str: ...


class Refused(Exception):
    """Nothing was signed or changed. ``reason`` is a code; ``review_html`` puts it in words."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _count(v: Any) -> bool:
    return type(v) is int and v >= 0


def _names(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) and x for x in v) and len(v) == len(set(v))


def request_problems(body: Any, person: str, now_us: int, nonces: Mapping[str, str]) -> list[str]:
    """Why this person must not be offered this request. Empty means they may approve it."""
    out = shape_problems(body)
    if not isinstance(body, dict) or set(body) != set(GRANT_FIELDS):
        return out
    if body["grantor"] != person:
        out.append("It is in someone else's name, so it is not yours to approve.")
    if body["parent"] is not None:
        out.append("It passes on an earlier grant. The agent that holds that grant signs this one, not you.")
    if type(body["expires_us"]) is int and body["expires_us"] <= now_us:
        out.append("It has already expired.")
    if not out and not shares_sound(body):
        out.append("Its regions' shares add up to more than its limit, so the checker would deny everything under it.")
    card = body["scope"].get("card") if isinstance(body["scope"], dict) else None
    if isinstance(card, dict) and card.get("currencies") != ["USD"]:
        out.append("Its card payments are not in US dollars alone, so one limit would mean different amounts.")
    try:
        h = leaf_hash(body)
    except (EncodingError, ValueError, RecursionError):
        return [*out, "It holds a value that cannot be signed."]
    if isinstance(body["nonce"], str) and nonces.get(body["nonce"], h) != h:
        out.append("It reuses the one-time number of another grant, so the checker would deny it.")
    return out


def shape_problems(body: Any) -> list[str]:
    """What stops a grant from being shown truthfully, whoever signs it."""
    if not isinstance(body, dict) or set(body) != set(GRANT_FIELDS):
        return ["It is not a complete grant."]
    out: list[str] = []
    for f in ("grantor", "grantee", "nonce"):
        if not isinstance(body[f], str) or not body[f]:
            return [f"Its {f} is missing."]
    if not body["grantee"].startswith("agent:"):
        out.append("It is not for an agent.")
    rails, scope, limits = body["rails"], body["scope"], body["limits"]
    if not _names(rails) or not rails or not set(rails) <= set(SCOPE) or not isinstance(scope, dict) or set(scope) != set(rails):
        return [*out, "It does not name the kinds of payment and their rules properly."]
    for rail in rails:
        if not isinstance(scope[rail], dict):
            return [*out, f"Its rules for {rail} cannot be read."]
        for k, v in scope[rail].items():
            if k not in SCOPE[rail]:
                out.append(f"It has a rule that the checker does not enforce for {rail}: {k}.")
            elif not (isinstance(v, dict) and all(isinstance(m, str) and m and _count(c) for m, c in v.items()) if k == "market_caps_minor" else _names(v)):
                out.append(f"Its rule {k} for {rail} cannot be read.")
        if "market_caps_minor" in scope[rail] and scope[rail].get("instrument_classes") != ["event_contract"]:
            out.append("It has limits for single markets, which the checker enforces only for event contracts, and it is not for event contracts alone.")
    speed = limits.get("velocity") if isinstance(limits, dict) else None
    if (not isinstance(limits, dict) or set(limits) != {"notional_cap_minor", "per_action_cap_minor", "velocity"} or not isinstance(speed, dict)
            or set(speed) != {"max_actions", "per_seconds"} or not all(_count(x) for x in (limits["notional_cap_minor"], limits["per_action_cap_minor"], *speed.values()))
            or not speed["per_seconds"]):
        return [*out, "Its limits cannot be read."]
    shares = body["region_shares_minor"]
    if not isinstance(shares, dict) or not shares or not set(shares) <= set(REGIONS) or not all(_count(x) for x in shares.values()):
        return [*out, "Its split between regions cannot be read."]
    start, end = body["not_before_us"], body["expires_us"]
    if not _count(start) or not _count(end) or not start < end < LATEST_US:
        return [*out, "Its dates cannot be read."]
    return out


def _caps(body: Mapping[str, Any], region: str) -> tuple[int, int]:
    """(most in one payment, most in total) that one region would allow: its part of every limit, as the checker works it out (decision 0024)."""
    lim, share = body["limits"], int(body["region_shares_minor"].get(region, 0))
    if not shares_sound(body) or not region_part(lim["velocity"]["max_actions"], body, region):
        return 0, 0
    once = total = 0
    for rail in body["rails"]:
        scope, one, most = body["scope"][rail], min(int(lim["per_action_cap_minor"]), share), share
        if rail == "order" and scope.get("instrument_classes") == ["event_contract"]:
            markets = [region_part(c, body, region) for c in scope.get("market_caps_minor", {}).values()]
            one, most = min(one, max(markets, default=0)), min(most, sum(markets))
        elif rail == "card":
            # its part of the cap holds at one merchant in one time window; an increase in a later window can still take one authorization up to the cap
            one = one if region_part(lim["per_action_cap_minor"], body, region) else 0
        once, total = max(once, one), max(total, most if one else 0)
    return once, total


def most_in_total(body: Mapping[str, Any], also: int | None = None) -> int:
    """The most this grant can move, all regions together, or can in one market with the cap ``also``."""
    return sum(min(total, total if also is None else region_part(also, body, r)) for r in body["region_shares_minor"] for once, total in [_caps(body, r)])


def most_at_once(body: Mapping[str, Any]) -> int:
    """The largest single payment any region would allow."""
    return max(_caps(body, r)[0] for r in body["region_shares_minor"])


def most_often(body: Mapping[str, Any]) -> int:
    """The most payments in one time window, all regions together."""
    times = body["limits"]["velocity"]["max_actions"]
    return sum(min(region_part(times, body, r), _caps(body, r)[1]) for r in body["region_shares_minor"]) if shares_sound(body) else 0


def read_file(p: Path) -> bytes:
    """A request file, and only a plain one: whoever writes requests must not be able to make the desk wait, or read elsewhere."""
    fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a plain file")
        return f.read(MAX_REQUEST + 1)


@dataclass
class Request:
    file: str
    hash: str  # "" when the file holds nothing that has one
    body: Any
    problems: list[str]


@dataclass
class Run:
    """One adapter run, checked here: each proof by the standalone verifier's code, each verdict by running the stand-in."""

    path: Path
    label: str = ""
    simulated: bool = False
    receipts: list[dict[str, Any]] = field(default_factory=list)
    unproven: dict[int, str] = field(default_factory=dict)  # position -> why
    names: dict[str, str] = field(default_factory=dict)  # grant hash -> who holds it
    verdicts: dict[str, Any] | None = None
    as_of_us: int = 0
    problem: str = ""


def load_run(path: Path, trust: bool = False) -> Run:
    run = Run(path)
    try:
        data = handoff.load_run(path)
        run.label, run.receipts = str(data["meta"]["label"]), data["receipts"]
        run.simulated = bool(handoff._run_label(data)["synthetic_or_simulated"])
        run.names = {g["grant_hash"]: str(g["body"]["grantee"]) for g in data["grants"]["grants"]}
        key, kid, context = V.load_key(data["key"])
        proofs: dict[str, str] = {}
        for p in data["proofs"]:
            errors = V.verify_proof(p, key, kid, context)
            try:
                proofs[p["receipt"]["receipt_id"]] = "; ".join(errors)
            except (KeyError, TypeError):
                pass  # the receipt it was for has no proof, and says so
        for i, r in enumerate([] if trust else run.receipts):
            try:
                h = leaf_hash(body_of(r))  # what this receipt says now, not what it calls itself
                why = proofs.get(h, "there is no proof for what it says now") if h == r["receipt_id"] else "it was changed after it was sealed"
            except (EncodingError, KeyError, TypeError, ValueError):
                why = "it cannot be read"
            if why:
                run.unproven[i] = why
    except (Exception, SystemExit) as e:  # whatever is wrong with the folder, the page says it could not be read
        run.problem = str(e).removeprefix(f"{path}: ") if isinstance(e, SystemExit) else f"{type(e).__name__}: {e}"
        return run
    try:
        run.as_of_us = max(r["decided_at"]["t_us"] for r in run.receipts)
        run.verdicts = {"sakshi": second_line.sakshi_reconcile(handoff.export_sakshi(data)), "yukti": second_line.yukti_delegation(handoff.export_yukti(data)),
                        "pramana": second_line.pramana_assess(handoff.export_pramana(data), run.as_of_us)}
    except Exception as e:  # no verdict is an answer; a guess is not
        run.problem = f"{type(e).__name__}: {e}"
    return run


class Desk:
    def __init__(self, folder: Path, person: str, human: RemoteKey, authority: Authority, runs: list[Path] | None = None, weaken: str | None = None) -> None:
        self.person, self.human, self.authority, self.weaken = person, human, authority, weaken
        self.requests_dir, self.grants_dir, self.record = folder / "requests", folder / "grants", folder / "record.jsonl"
        self.requests_dir.mkdir(parents=True)
        self.grants_dir.mkdir()
        self.registry = Registry()
        self.registry.add_key(person, human.public_key())
        self.rejected: set[str] = set()
        self.revoked: dict[str, dict[str, Any]] = {}  # grant hash -> {"record", "asked_us"}
        # Apart, so that a slow signer or disk in an approval cannot hold up a revocation.
        self.approving, self.revoking, self.recording = threading.Lock(), threading.Lock(), threading.Lock()
        self.unrecorded = 0  # revocations in force that the record file could not take
        self.run_paths = list(runs or [])
        self._runs: dict[Path, tuple[Any, Run]] = {}
        self._runs_lock = threading.Lock()

    # ---- reading

    def now_us(self) -> int:
        return self.authority.now_us()

    def nonces(self) -> dict[str, str]:
        return {str(g.body["nonce"]): h for h, g in list(self.registry.grants.items())}

    def requests(self) -> list[Request]:
        """Every request waiting, read from its file now. Signed and rejected ones are left out."""
        out, seen = [], set()
        for p in sorted(self.requests_dir.glob("*.json"))[:MAX_FILES]:
            body: Any = None
            h = ""
            try:
                data = read_file(p)
                body = json.loads(data) if len(data) <= MAX_REQUEST else None
                h = leaf_hash(body) if isinstance(body, dict) else ""
            except (OSError, EncodingError, ValueError, RecursionError):
                h = ""
            if h and (h in self.registry.grants or h in self.rejected or h in seen):
                continue
            seen.add(h)
            problems = request_problems(body, self.person, self.now_us(), self.nonces())
            out.append(Request(p.name, h, body, problems if h or problems else ["It holds a value that cannot be signed."]))
        return out

    def state(self, h: str) -> tuple[str, str]:
        """(state, why). ``active`` means the checker would accept the chain now, limits aside."""
        chain, complete = self.registry.chain(h)
        if not complete:
            return "invalid", "a grant above it is missing"
        if any(not signature_ok(g, self.registry.keys.get(g.grantor)) for g in chain):
            return "invalid", "a signature does not verify"
        if not chain[0].grantor.startswith("human:"):
            return "invalid", "no person is at the start of it"
        for parent, child in pairwise(chain):
            if child.grantor != parent.grantee or widenings(child.body, parent.body):
                return "invalid", "it gives more than the grant above it"
        now = self.now_us()
        if h in self.revoked:
            return "revoked" if now >= self.effective(h) else "stopping", ""
        above = next((g for g in chain[:-1] if g.grant_hash in self.revoked), None)
        if above:
            return "stopped" if now >= self.effective(above.grant_hash) else "stopping", f"the grant to {above.grantee} above it was revoked"
        if any(now >= g.body["expires_us"] for g in chain):
            return "expired", ""
        return ("early", "") if any(now < g.body["not_before_us"] for g in chain) else ("active", "")

    def effective(self, h: str) -> int:
        """When a revocation takes effect. Until then a region that has not heard of it, or has, may still allow (decision 0002)."""
        return int(self.revoked[h]["record"]["body"]["issued_at_us"]) + self.authority.slo_ms * 1000

    def trouble(self) -> str:
        note = f"{self.unrecorded} revocation(s) are in force but could not be written to this desk's record. Check the disk." if self.unrecorded else ""
        return " ".join(x for x in (self.authority.trouble(), note) if x)

    def below(self, h: str) -> list[str]:
        """Every grant that depends on this one."""
        return [x for x in list(self.registry.grants) if x != h and any(g.grant_hash == h for g in self.registry.chain(x)[0])]

    def runs(self) -> list[Run]:
        out = []
        with self._runs_lock:
            for p in self.run_paths:
                stamp = [(f.name, f.stat().st_mtime_ns, f.stat().st_size) for f in sorted(p.iterdir()) if f.is_file()] if p.is_dir() else None
                if p not in self._runs or self._runs[p][0] != stamp:  # checked again whenever a file changes
                    self._runs[p] = stamp, load_run(p, self.weaken == "trusts-receipts")
                out.append(self._runs[p][1])
        return out

    # ---- acting

    def _write(self, what: str, h: str, **more: Any) -> None:
        with self.recording, self.record.open("a") as f:
            f.write(json.dumps({"at_us": self.now_us(), "what": what, "grant": h, **more}, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def add(self, g: Grant, keys: Mapping[str, Ed25519PublicKey] | None = None, what: str = "passed on") -> str:
        """Keep a signed grant, note it in the record, and only then send it to every region. Safe to try again after a failure."""
        h = g.grant_hash
        problems = shape_problems(dict(g.body))
        if problems or self.nonces().get(str(g.body["nonce"]), h) != h:
            raise ValueError(problems or "it reuses a one-time number")
        with tempfile.NamedTemporaryFile("w", dir=self.grants_dir, prefix="unfinished-") as f:
            json.dump({"body": dict(g.body), "signature_hex": g.signature.hex()}, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
            kept = self.grants_dir / f"{h}.json"
            try:
                os.link(f.name, kept)
            except FileExistsError:  # from a try that failed later on
                if kept.read_bytes() != Path(f.name).read_bytes():
                    raise
        self._write(what, h)
        for name, k in (keys or {}).items():
            self.registry.add_key(name, k)
        self.registry.add(g)
        self.authority.add(g, {n: k.public_bytes(Encoding.Raw, PublicFormat.Raw) for n, k in self.registry.keys.items()})
        return h

    def _find(self, h: str) -> Request:
        waiting = self.requests()
        found = next((r for r in waiting if r.hash == h), None)
        if found is None and self.weaken == "signs-latest" and waiting:
            found = waiting[0]  # broken on purpose: whatever is there now
        if found is None:
            raise Refused("rejected" if h in self.rejected else "changed")
        return found

    def approve(self, h: str, pin: str) -> str:
        with self.approving:
            if h in self.registry.grants:
                return h
            q = self._find(h)
            if q.problems:
                raise Refused("not_offered")
            if not pin:
                raise Refused("pin_needed")  # leaving it out is not a guess
            try:
                g = sign_grant(q.body, self.human.with_pin(pin))
            except SignerDown as e:
                raise Refused("signer_down") from e
            except SignerRefused as e:
                raise Refused(e.reason) from e
            try:
                return self.add(g, what="approved")
            except OSError as e:
                raise Refused("disk") from e

    def reject(self, h: str) -> None:
        with self.approving:
            if h in self.registry.grants:
                raise Refused("already_approved")
            if h not in self.rejected:
                self._find(h)
                try:
                    self._write("rejected", h)
                except OSError as e:
                    raise Refused("disk") from e
                self.rejected.add(h)

    def revoke(self, h: str) -> None:
        """Sign and send the revocation, then wait for the regions, up to the time they are allowed."""
        asked = self.now_us()
        with self.revoking:
            if h not in self.registry.grants:
                raise Refused("unknown")
            if h not in self.revoked:
                try:
                    rec = self.authority.revoke(h)
                except (SignerDown, SignerRefused) as e:
                    raise Refused("not_revoked") from e
                self.revoked[h] = {"record": rec, "asked_us": asked}
                try:
                    self._write("revoked", h, record=rec)
                except OSError:
                    self.unrecorded += 1  # it is in force all the same, and the page must say so
        if self.weaken != "no-wait":
            self.authority.wait(self.revoked[h]["record"]["body"]["seq"], self.authority.slo_ms / 1000)

    def reach(self, h: str) -> dict[str, Any]:
        """How far a revocation has got, from what the regions have reported."""
        r = self.revoked[h]
        b = r["record"]["body"]
        got = dict(self.authority.applied.get(b["seq"], {}))
        missing = [] if self.weaken == "no-wait" else [x for x in self.authority.regions if x not in got]
        return {"issued_us": b["issued_at_us"], "asked_us": r["asked_us"], "missing": missing, "regions": len(self.authority.regions),
                "last_us": max(got.values(), default=0), "effective_us": self.effective(h)}
