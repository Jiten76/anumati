"""The M14 custody run: real keys in a token, signers and a checker in separate processes.

    PYTHONPATH=src python -m anumati.custody_run          # make custody; needs the token library

Processes: this one plays the operator (it makes the tokens and PINs, and starts the others), three
signers (human grants, evidence, revocations), and a checker that decides synthetic actions, keeps
the receipts and asks the evidence signer to sign. The checker is given one socket and one public
key. Every case in ``expectations/custody.json`` runs, and each must come out as frozen.

The token is SoftHSM: software on this laptop. The run shows the code working through the standard
interface, not that a key is safe. Every run makes new keys and pins them for that run only.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati import custody as C
from anumati import evidence as E
from anumati import hsm, revocation
from anumati.canonical import canonical_bytes, leaf_hash
from anumati.grants import harness_private_key, sign_grant

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "anumati.custody-run/0"
EXPECTED = ROOT / "expectations" / "custody.json"
HOUR = int(datetime(2026, 12, 20, 12, 0, tzinfo=UTC).timestamp())
HUMAN, AGENT = "human:cu-alice", "agent:cu-bot1"
SPEED_N = 300


# ---------------------------------------------------------------- the checker, in its own process

def checker(cfg: dict[str, Any]) -> int:
    """Decides actions and closes hours. Commands and answers are JSON lines on standard input and output."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from anumati.check import Policy, RegionState
    from anumati.decisionlog import DecisionLog
    from anumati.grants import Grant, Registry
    from anumati.harness import _receipt_body, load_frozen
    from anumati.ids import derive_action_id

    policy_doc, _ = load_frozen()
    reg = Registry()
    reg.add_key(HUMAN, Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["human_public"])))
    reg.add_key(AGENT, harness_private_key(AGENT).public_key())
    view = revocation.RegionView(pub=Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["revoker_public"])))
    state = RegionState(region="r01", policy_versions={policy_doc["policy_version"]}, revocation_watermark_us=-1)
    log, _ = DecisionLog.open(Path(cfg["log"]), state, reg)
    key = C.RemoteKey(cfg["socket"], cfg["evidence_public"], timeout=5)
    receipts: list[dict[str, Any]] = []
    held: Any = None

    def decide(q: dict[str, Any]) -> dict[str, Any]:
        items = []
        for i in range(q["n"]):
            now = (HOUR + q["at_s"] + i) * 1_000_000
            state.revocation_watermark_us = max(state.revocation_watermark_us, now)
            items.append(({"action_id": derive_action_id(AGENT, f"{q['at_s']}-{i}"), "by": AGENT, "grant": q["grant"], "principal_account": HUMAN,
                           "policy_version": "p1", "client_ts_us": now, "rail": "order", "venue": "sim", "instrument_class": "us_equity",
                           "side": "buy", "quantity": 1, "currency": "USD", "amount_minor": 100}, now))
        new = log.decide(items, state, reg, Policy.from_frozen(policy_doc), lambda a, r, t, s: _receipt_body(a, r, t, s, policy_doc))
        receipts.extend(new)
        return {"reasons": sorted({r["reason_code"] for r in new}), "n": len(new)}

    def close(q: dict[str, Any]) -> dict[str, Any]:
        rs = [r for r in receipts if E.receipt_second(r) < HOUR + 3600] if q["period"] == 60 else receipts
        try:
            closed: Any = E.close_hour(rs, HOUR, key) if q["period"] == 3600 else E.close_periods(rs, HOUR, 3600, 60, key=key)
        except C.SignerDown:
            if not cfg.get("fallback"):
                return {"signed": False, "why": "down", "receipts_on_disk": Path(cfg["log"]).stat().st_size > 0 and log.seq}
            closed = E.close_hour(rs, HOUR, E.hour_signer_key())  # the broken setup: a key anyone can derive
        except C.SignerRefused as e:
            return {"signed": False, "why": e.reason}
        Path(q["out"]).write_text("".join(json.dumps(p) + "\n" for _, p in closed.proofs()))
        return {"signed": True, "proofs": len(rs)}

    for line in sys.stdin:
        q = json.loads(line)
        if q["op"] == "grant":
            out: dict[str, Any] = {"hash": reg.add(Grant(q["body"], bytes.fromhex(q["signature"])))}
        elif q["op"] == "decide":
            out = decide(q)
        elif q["op"] == "revocation":
            out = {"applied": len(view.receive(q["record"]))}
            state.revocations, state.revocation_watermark_us = dict(view.revocations), max(state.revocation_watermark_us, view.watermark_us)
        elif q["op"] == "close":
            out = close(q)
        elif q["op"] == "load-library":  # the broken setup: the token's library inside the checker
            import ctypes
            held = ctypes.CDLL(q["path"])
            out = {"loaded": held is not None}
        elif q["op"] == "open-token-file":
            held = open(q["path"], "rb")  # noqa: SIM115
            out = {"open": True}
        else:
            raise ValueError(q["op"])
        print(json.dumps(out), flush=True)
    log.close()
    return 0


class Checker:
    def __init__(self, cfg: dict[str, Any], extra_env: dict[str, str] | None = None, extra_args: tuple[str, ...] = ()) -> None:
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT / "src"), **(extra_env or {})}
        self.p = subprocess.Popen([sys.executable, "-m", "anumati.custody_run", "--checker", json.dumps(cfg), *extra_args], env=env,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, **q: Any) -> dict[str, Any]:
        assert self.p.stdin and self.p.stdout
        self.p.stdin.write(json.dumps(q) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError("the checker process died")
        return dict(json.loads(line))

    def close(self) -> None:
        assert self.p.stdin and self.p.stdout
        self.p.stdin.close()
        self.p.wait(timeout=20)
        self.p.stdout.close()


def look_inside(pid: int, pins: list[str], tokens: Path) -> dict[str, bool]:
    """From outside, at one moment: does this process hold the token library, a PIN, or a token file, or know where the tokens are?

    SoftHSM opens its files only briefly, so a process using a token may show none open. The library and the location are what give it away.
    """
    files = subprocess.run(["lsof", "-w", "-Fn", "-p", str(pid)], capture_output=True, text=True).stdout
    names = [x[1:] for x in files.splitlines() if x.startswith("n")]
    if not names:
        raise RuntimeError("lsof saw nothing: the check would prove nothing")
    if sys.platform == "linux":
        text = Path(f"/proc/{pid}/environ").read_text() + Path(f"/proc/{pid}/cmdline").read_text()
    else:
        text = subprocess.run(["ps", "eww", "-o", "command=", "-p", str(pid)], capture_output=True, text=True).stdout
    if "PYTHONPATH" not in text:
        raise RuntimeError("the environment was not visible: the check would prove nothing")
    return {"library": any(re.search(r"softhsm|pkcs11", Path(n).name) for n in names),
            "location": str(tokens) in text or "SOFTHSM2_CONF" in text,
            "pin": any(p in text for p in pins),
            "token_file": any(n.startswith(str(tokens.resolve())) for n in names)}


# ---------------------------------------------------------------- token setup and attack, each in its own process

def helper(op: str) -> int:
    q = json.loads(sys.stdin.readline())
    out: Any = hsm.attack(**q) if op == "attack" else {"public": hsm.create(**q), "library": hsm.library()}
    print(json.dumps(out))
    return 0


SITES: list[Site] = []  # every one made, so that a run which fails still stops its signers


class Site:
    """One set of tokens, journals and sockets."""

    def __init__(self, base: Path, sockets: Path) -> None:
        self.base, self.sockets = base, sockets
        self.tokens = base / "tokens"
        self.tokens.mkdir(parents=True, mode=0o700)
        self.conf = base / "softhsm2.conf"
        self.conf.write_text(f"directories.tokendir = {self.tokens}\nobjectstore.backend = file\nlog.level = ERROR\n")
        self.pins: dict[str, str] = {}
        self.public: dict[str, str] = {}
        self.library = ""
        self.live: list[subprocess.Popen[str]] = []
        SITES.append(self)

    def env(self) -> dict[str, str]:
        keep = {k: os.environ[k] for k in ("PATH", hsm.MODULE_ENV) if k in os.environ}
        return {**keep, "PYTHONPATH": str(ROOT / "src"), "SOFTHSM2_CONF": str(self.conf)}

    def _helper(self, op: str, q: dict[str, Any]) -> dict[str, Any]:
        r = subprocess.run([sys.executable, "-m", "anumati.custody_run", "--helper", op], env=self.env(), input=json.dumps(q) + "\n", capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"{op}: {r.stderr.strip().splitlines()[-1]}")
        return dict(json.loads(r.stdout))

    def create(self, role: str, weaken: str | None = None) -> None:
        self.pins[role] = secrets.token_hex(12)
        made = self._helper("create", {"label": role, "so_pin": secrets.token_hex(12), "pin": self.pins[role], "weaken": weaken})
        self.public[role], self.library = made["public"], made["library"]

    def attack(self, role: str, other: str) -> dict[str, str]:
        return self._helper("attack", {"label": role, "pin": self.pins[role], "other_label": other})

    def start(self, role: str, *, init: bool = False, pin: str | None = None, conf: Path | None = None, weaken: str | None = None, ask_pin: bool = False) -> tuple[subprocess.Popen[str] | None, str]:
        """(process, "") once it is ready, or (None, why it refused to start)."""
        sock = self.sockets / f"{role}.sock"
        args = [sys.executable, "-m", "anumati.signer", "--role", role, "--journal", str(self.base / f"{role}.journal"), "--socket", str(sock)]
        env = self.env() | ({"SOFTHSM2_CONF": str(conf)} if conf else {})
        p = subprocess.Popen(args + (["--init"] if init else []) + (["--weaken", weaken] if weaken else []) + (["--ask-pin"] if ask_pin else []), env=env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p.stdin and p.stdout and p.stderr
        p.stdin.write(json.dumps({"pin": pin or self.pins[role]}) + "\n")
        p.stdin.close()
        if not p.stdout.readline().startswith("READY"):
            why = p.stderr.read().strip()
            p.wait(timeout=20)
            p.stdout.close()
            p.stderr.close()
            return None, why
        self.live.append(p)
        return p, ""

    def kill(self, p: subprocess.Popen[str]) -> None:
        p.send_signal(signal.SIGKILL)
        p.wait(timeout=20)
        for f in (p.stdout, p.stderr):
            if f:
                f.close()
        self.live.remove(p)

    def key(self, role: str) -> C.RemoteKey:
        return C.RemoteKey(self.sockets / f"{role}.sock", self.public[role])

    def raw(self, role: str, data: bytes) -> dict[str, Any]:
        return C.ask(self.sockets / f"{role}.sock", data)


# ---------------------------------------------------------------- statements

def grant_body(nonce: str = "cu-0") -> dict[str, Any]:
    return {"grantor": HUMAN, "grantee": AGENT, "parent": None, "rails": ["order"],
            "scope": {"order": {"instrument_classes": ["us_equity"], "sides": ["buy"], "venues": ["sim"], "market_caps_minor": {}}},
            "limits": {"notional_cap_minor": 1_000_000, "per_action_cap_minor": 1_000, "velocity": {"max_actions": 500, "per_seconds": 3600}},
            "region_shares_minor": {"r01": 1_000_000}, "nonce": nonce,
            "not_before_us": (HOUR - 60) * 1_000_000, "expires_us": (HOUR + 7200) * 1_000_000}


def hour_statement(public: str, start: int, root: str = "a" * 64) -> dict[str, Any]:
    return {"schema": E.HOUR_SCHEMA, "hour_start_s": start, "seconds": 3600, "regions": list(E.REGIONS), "root": root, "receipts": 0, "signer": E.key_id(public)}


def period_statement(public: str, start: int, root: str = "a" * 64) -> dict[str, Any]:
    return {"schema": E.PERIOD_SCHEMA, "start_s": start, "seconds": 60, "regions": list(E.REGIONS), "root": root, "receipts": 0, "prev": E.GENESIS_PREV,
            "signer": E.key_id(public)}


def revocation_body(seq: int, grant: str | None = "b" * 64) -> dict[str, Any]:
    return {"schema": revocation.SCHEMA, "seq": seq, "issued_at_us": HOUR * 1_000_000 + seq, "kind": "revoke" if grant else "heartbeat", "grant": grant}


def outcome(site: Site, role: str, kind: str, statement: dict[str, Any]) -> str:
    """"signed" (and it verifies), or the signer's reason, or "down"."""
    try:
        site.key(role).sign(C.message(kind, statement))
    except C.SignerRefused as e:
        return e.reason
    except C.SignerDown:
        return "down"
    return "signed"


def verify(proofs: Path, key_doc: dict[str, Any], out: Path, period: int = 3600) -> bool:
    """The existing standalone verifier, in its own process, with this run's pinned key."""
    out.write_text(json.dumps(key_doc))
    r = subprocess.run([sys.executable, "-I", str(ROOT / "src" / "anumati" / "verify.py"), str(proofs), "--key", str(out), "--period", str(period)], capture_output=True, text=True)
    return r.returncode == 0


NOTE = "Made inside a SoftHSM software token for one custody run on one laptop. Pinned for that run only."


# ---------------------------------------------------------------- the run

def run(base: Path, sockets: Path) -> dict[str, Any]:
    got: dict[str, bool] = {}
    s = Site(base / "honest", sockets)
    for role in C.ROLES:
        s.create(role)
    up: dict[str, Any] = {role: s.start(role, init=True)[0] for role in C.ROLES}
    pins = list(s.pins.values())
    ev = s.public["evidence"]
    cfg = {"human_public": s.public["human"], "revoker_public": s.public["revoker"], "evidence_public": ev, "socket": str(s.sockets / "evidence.sock"),
           "log": str(base / "checker" / "r01.log")}
    hour_key, period_key = E.pinned_key_document(s.key("evidence")) | {"note": NOTE}, E.pinned_period_key_document(s.key("evidence")) | {"note": NOTE}

    # Accepted: the human signs a grant, the checker decides under it, the hour, the minutes and a revocation are signed.
    g = sign_grant(grant_body(), s.key("human"))
    chk = Checker(cfg)
    h = chk.ask(op="grant", body=dict(g.body), signature=g.signature.hex())["hash"]
    first = chk.ask(op="decide", grant=h, n=40, at_s=10)
    got["K01"] = first == {"reasons": ["ok"], "n": 40}
    clean = [look_inside(chk.p.pid, pins, s.tokens)]
    rec = revocation.make_record(1, (HOUR + 60) * 1_000_000, "revoke", h, s.key("revoker"))
    got["K04"] = chk.ask(op="revocation", record=rec)["applied"] == 1 and chk.ask(op="decide", grant=h, n=1, at_s=120)["reasons"] == ["revoked"]
    proofs = base / "checker" / "period.jsonl"
    r = chk.ask(op="close", period=60, out=str(proofs))
    got["K03"] = r == {"signed": True, "proofs": 41} and verify(proofs, period_key, base / "period-key.json", 60)

    # The signer goes away before the hour is signed, and comes back.
    s.kill(up["evidence"])
    proofs = base / "checker" / "hour.jsonl"
    r = chk.ask(op="close", period=3600, out=str(proofs))
    got["K16"] = r == {"signed": False, "why": "down", "receipts_on_disk": 41} and not proofs.exists()
    up["evidence"], _ = s.start("evidence")
    r = chk.ask(op="close", period=3600, out=str(proofs))
    good = r == {"signed": True, "proofs": 41} and verify(proofs, hour_key, base / "hour-key.json")
    got["K02"] = got["K17"] = good
    signature = json.loads(proofs.read_text().splitlines()[0])["signature"]
    again = base / "checker" / "hour-again.jsonl"
    got["K05"] = chk.ask(op="close", period=3600, out=str(again))["signed"] and again.read_bytes() == proofs.read_bytes() and len(signature) == 128
    clean.append(look_inside(chk.p.pid, pins, s.tokens))
    seen = look_inside(up["evidence"].pid, pins, s.tokens)  # the same look at the signer must find the library, or it proves nothing
    got["K23"] = seen["library"] and seen["location"] and not any(c["library"] for c in clean)
    got["K24"] = not any(c["pin"] for c in clean) and not seen["pin"]
    got["K25"] = not any(c["token_file"] or c["location"] for c in clean)
    chk.close()

    # Refused by the signer.
    signed_hour = json.loads(proofs.read_text().splitlines()[0])["statement"]
    human = s.public["human"]
    got["K06"] = outcome(s, "evidence", "grant", grant_body("cu-1")) == "wrong_kind"
    got["K07"] = outcome(s, "human", "hour", hour_statement(human, HOUR + 3600)) == "wrong_kind"
    got["K08"] = outcome(s, "human", "revocation", revocation_body(2)) == "wrong_kind"
    odd = [s.raw("evidence", canonical_bytes({"statement": x}) + b"\n") for x in ("6869", {"schema": "anumati.other/0"}, ["hour"], None, {**grant_body(), "more": 1})]
    got["K09"] = all(x == {"ok": False, "reason": "unknown_statement"} for x in odd)
    got["K10"] = outcome(s, "evidence", "hour", {**signed_hour, "root": "c" * 64}) == "already_signed"
    signed_period = json.loads((base / "checker" / "period.jsonl").read_text().splitlines()[0])["statement"]
    got["K11"] = outcome(s, "evidence", "period", {**signed_period, "root": "c" * 64}) == "already_signed"
    s.kill(up["evidence"])
    up["evidence"], _ = s.start("evidence")
    got["K12"] = outcome(s, "evidence", "hour", {**signed_hour, "root": "c" * 64}) == "already_signed" and outcome(s, "evidence", "hour", signed_hour) == "signed"
    shifted = hour_statement(ev, HOUR + 3600)
    bad = [b"not json\n", b"[]\n", b'{"statement":{},"key":"human"}\n', b"x" * (C.MAX_REQUEST + 100) + b"\n",
           *(canonical_bytes({"statement": shifted | x}) + b"\n" for x in ({"hour_start_s": HOUR + 3601}, {"seconds": 60}, {"signer": "0" * 64}, {"root": "zz"}, {"receipts": True}, {"extra": 1}))]
    huge = {**grant_body("cu-2"), "scope": {"order": {"venues": ["x" * 300_000]}}}
    got["K13"] = outcome(s, "human", "grant", huge) == "bad_request" and all(s.raw("evidence", b) == {"ok": False, "reason": "bad_request"} for b in bad)

    # Nothing signed: each broken start leaves no signer, and a request then gets no signature.
    s.kill(up["evidence"])
    ask_hour = hour_statement(ev, HOUR + 7200)

    def none_signed(why: str, words: str) -> bool:
        return words in why and outcome(s, "evidence", "hour", ask_hour) == "down"

    p, why = s.start("evidence", pin=s.pins["human"])
    got["K14"] = p is None and none_signed(why, "PinIncorrect")
    empty = base / "empty"
    (empty / "tokens").mkdir(parents=True)
    (empty / "softhsm2.conf").write_text(f"directories.tokendir = {empty / 'tokens'}\nobjectstore.backend = file\n")
    p, why = s.start("evidence", conf=empty / "softhsm2.conf")
    got["K15"] = p is None and none_signed(why, "no token")
    journal = s.base / "evidence.journal"
    whole = journal.read_bytes()
    lines = whole.splitlines(keepends=True)
    results: list[bool] = []
    for n, damaged in enumerate((None, whole[:-5], b"".join(lines[:1] + lines[2:]), whole.replace(b'"slot":"hour', b'"slot":"hoor', 1), b"")):
        journal.rename(s.base / f"evidence.journal.before-{n}")
        if damaged is not None:
            journal.write_bytes(damaged)
        p, why = s.start("evidence")
        results.append(p is None and none_signed(why, "journal") and damaged != whole)
        if damaged is not None:
            journal.rename(s.base / f"evidence.journal.damaged-{n}")
        journal.write_bytes(whole)
    got["K18"] = len(results) == 5 and all(results)

    # Refused by the token, even for someone who holds a PIN.
    took = s.attack("evidence", "human")
    got["K19"], got["K20"], got["K22"] = took["read"] == "AttributeSensitive", took["wrap"] == "KeyUnextractable", took["other_pin"] == "PinIncorrect"
    got["K21"] = "0x1b" in took["clear"] and took["copy"] == took["unhide"] == "AttributeReadOnly"  # 0x1b: action prohibited

    caught = broken(base, sockets, s, cfg, pins, g, hour_key, up)
    up["evidence"], _ = s.start("evidence")
    speed = speeds(s)
    return {"library": s.library, "cases": got, "broken": caught, "speed": speed, "public_keys": s.public, "receipts": 41}


def broken(base: Path, sockets: Path, s: Site, cfg: dict[str, Any], pins: list[str], g: Any, hour_key: dict[str, Any], up: dict[str, Any]) -> dict[str, bool]:
    """Setups broken on purpose. Each must be caught by a check that passed above."""
    out: dict[str, bool] = {}
    # B1: two keys that could leave. The same attempts that K19 to K21 saw refused must work on them, and the signer must say why it refuses each.
    seen = []
    for how, gets_out, flag in (("extractable", ("wrap", "clear", "copy"), "EXTRACTABLE"), ("readable", ("read", "unhide"), "SENSITIVE")):
        w = Site(base / how, sockets / how)
        w.sockets.mkdir()
        w.create("evidence", weaken=how)
        w.create("human")
        p, why = w.start("evidence", init=True)  # before the attempts: one that works leaves a second copy of the key
        took = w.attack("evidence", "human")
        seen.append(p is None and f"custody rules: {flag} is" in why and all(took[x] == "worked" for x in gets_out))
    out["B1"] = all(seen)

    # B2: the evidence signer is down, and this checker falls back to a key anyone can derive.
    chk = Checker({**cfg, "fallback": True, "log": str(base / "fallback" / "r01.log")})
    h = chk.ask(op="grant", body=dict(g.body), signature=g.signature.hex())["hash"]
    chk.ask(op="decide", grant=h, n=5, at_s=10)
    proofs = base / "fallback" / "hour.jsonl"
    r = chk.ask(op="close", period=3600, out=str(proofs))
    harness = E.pinned_key_document()
    out["B2"] = r["signed"] and not verify(proofs, hour_key, base / "fallback" / "key.json") and verify(proofs, harness, base / "fallback" / "harness-key.json")
    chk.close()

    # B3: a signer that forgets signs two histories for one hour; K12's check is what fails.
    one, two = (hour_statement(s.public["evidence"], HOUR + 36_000, x * 64) for x in "de")
    p1, _ = s.start("evidence", weaken="forgets")
    a = outcome(s, "evidence", "hour", one)
    assert p1
    s.kill(p1)
    p2, _ = s.start("evidence", weaken="forgets")
    out["B3"] = a == "signed" and outcome(s, "evidence", "hour", two) == "signed"
    assert p2
    s.kill(p2)

    # B4: a signer that signs any kind; K08's check is what fails.
    s.kill(up["human"])
    p4, _ = s.start("human", weaken="any-kind")
    out["B4"] = outcome(s, "human", "revocation", revocation_body(3)) == "signed"
    assert p4
    s.kill(p4)

    # B5: a checker holding the library, a PIN in its environment or arguments, or a token file; the look from outside finds each.
    token_file = next(x for x in s.tokens.rglob("*.object"))
    found = []
    holding: list[tuple[dict[str, str], tuple[str, ...], dict[str, Any], str]] = [
            ({}, (), {"op": "load-library", "path": str(hsm.module_path())}, "library"),
            ({"SIGNER_PIN": pins[0]}, (), {}, "pin"),
            ({}, ("--note", pins[1]), {}, "pin"),
            ({"SOFTHSM2_CONF": str(s.conf)}, (), {}, "location"),
            ({}, (), {"op": "open-token-file", "path": str(token_file)}, "token_file")]
    for i, (env, args, q, what) in enumerate(holding):
        c = Checker({**cfg, "log": str(base / f"holding-{i}" / "r01.log")}, env, args)
        c.ask(**(q or {"op": "decide", "grant": h, "n": 1, "at_s": 5}))
        look = look_inside(c.p.pid, pins, s.tokens)
        found.append(look == {k: k == what for k in look})
        c.close()
    out["B5"] = all(found)
    return out


def speeds(s: Site) -> dict[str, Any]:
    def timed(f: Any) -> dict[str, Any]:
        ms = []
        t0 = time.perf_counter()
        for i in range(SPEED_N):
            t = time.perf_counter()
            f(i)
            ms.append((time.perf_counter() - t) * 1000)
        q = statistics.quantiles(ms, n=100)
        return {"signatures": SPEED_N, "per_s": round(SPEED_N / (time.perf_counter() - t0)), "ms_p50": round(statistics.median(ms), 3), "ms_p99": round(q[98], 3)}

    ev, rk, hk = s.key("evidence"), s.key("revoker"), harness_private_key("signer:speed")
    return {"about": "one caller, one signature at a time, same laptop",
            "through_the_signer": timed(lambda i: rk.sign(C.message("revocation", revocation_body(10 + i)))),
            "through_the_signer_with_journal_flush": timed(lambda i: ev.sign(C.message("period", period_statement(s.public["evidence"], HOUR + 86_400 + 60 * i)))),
            "harness_key_in_process": timed(lambda i: hk.sign(C.message("revocation", revocation_body(10 + i))))}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checker")
    ap.add_argument("--helper", choices=("create", "attack"))
    ap.add_argument("--note", help="ignored; the run plants a PIN here to show it would be found")
    ap.add_argument("--out", type=Path, default=ROOT / "build" / "custody")
    a = ap.parse_args(argv)
    if a.checker:
        return checker(json.loads(a.checker))
    if a.helper:
        return helper(a.helper)
    if not hsm.available():
        print("make custody needs python-pkcs11 and a PKCS#11 library: see docs/custody.md")
        return 2
    expected = json.loads(EXPECTED.read_text())
    a.out.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="run-", dir=a.out)).resolve()
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="anu-") as d:  # a socket path must be short
        try:
            r = run(base, Path(d))
        finally:
            for site in SITES:
                for p in list(site.live):
                    site.kill(p)
    want = [c["id"] for part in ("accepted", "refused_by_signer", "nothing_signed", "refused_by_token", "checker_process") for c in expected[part]]
    what = {c["id"]: c["what"] for part in expected.values() if isinstance(part, list) for c in part if "id" in c}
    cases = [{"id": i, "what": what[i], "as_expected": bool(r["cases"].get(i))} for i in want]
    broke = [{"id": c["id"], "what": c["what"], "caught": bool(r["broken"].get(c["id"]))} for c in expected["broken_setups"]]
    ok = all(c["as_expected"] for c in cases) and all(c["caught"] for c in broke) and set(r["cases"]) == set(want)
    report = {"schema": SCHEMA, "label": expected["label"], "expectations": leaf_hash(expected), "cases": cases, "broken": broke, "pass": ok,
              "token": r["library"], "receipts": r["receipts"], "speed": r["speed"], "public_keys": r["public_keys"],
              "hardware": {"machine": platform.machine(), "system": platform.system(), "load_average_at_end": [round(x, 2) for x in os.getloadavg()]},
              "seconds": round(time.perf_counter() - t0, 1)}
    (a.out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    for c in cases:
        print(f"{c['id']} {'ok    ' if c['as_expected'] else 'WRONG '} {c['what']}")
    for c in broke:
        print(f"{c['id']}  {'caught' if c['caught'] else 'MISSED'} {c['what']}")
    print("speed:", json.dumps(r["speed"]))
    print(f"{expected['label']}\ncustody: {sum(c['as_expected'] for c in cases)}/{len(cases)} as frozen, {sum(c['caught'] for c in broke)}/{len(broke)} broken setups caught -> {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
