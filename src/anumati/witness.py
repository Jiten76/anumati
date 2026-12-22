"""A witness: co-signs a log checkpoint only if it extends the last one it signed (M8, decision 0012).

Runs as its own process, with its own key and its own state file, and imports
nothing from Anumati but the standalone verifier. One process serves one log.

    PYTHONPATH=src python3 -m anumati.witness --name witness:w1 --state DIR/w1.json --pins keys/witness-pins.json \\
        --log NAME --first S --period 3600 --init     # once; refuses if state exists
    ... the same without --init                        # serve: one JSON request per line on stdin, one reply on stdout

The key comes from the environment variable ANUMATI_WITNESS_KEY_HEX.

Requests: ``{"op":"last"}`` returns the last checkpoint signed (size 0 before the
first). ``{"op":"cosign","checkpoint","signature","proof"}`` returns
``{"ok":true,"cosignature"}`` or ``{"ok":false,"reason"}``.

The new state is on disk and flushed before the signature exists, so a crash
leaves the witness remembering at least everything it ever signed. Missing or
unreadable state stops it: a witness that forgets can be shown a second history.
What it cannot know: its first checkpoint is taken on trust, and an old copy of
its state file put back by whoever runs it would look valid.

``--weaken`` exists for the harness, to show that a bad witness is caught.
The key is a harness key; a real witness would be run, and its key held, by someone else.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from anumati import verify as V

STATE_SCHEMA = "anumati.witness-state/0"
KEY_ENV = "ANUMATI_WITNESS_KEY_HEX"  # not an argument: process listings show those
WEAKEN = ("no-check", "forgets")


class NoState(Exception):
    pass


class Witness:
    def __init__(self, key: Ed25519PrivateKey, pins: V.Pins, log: dict[str, Any], state: Path, init: bool = False, weaken: str | None = None) -> None:
        self.key, self.pins, self.log, self.path, self.weaken = key, pins, log, state, weaken
        self.key_id = hashlib.sha256(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
        if self.key_id not in pins.witnesses:
            raise NoState("this witness's key is not pinned")
        self.last: dict[str, Any] | None = None  # {"checkpoint", "signature"}
        if init:
            if state.exists():
                raise NoState(f"state already exists at {state.name}; refusing to forget it")
            self._save(None)
        elif weaken != "forgets":
            self.last = self._load()

    def _load(self) -> dict[str, Any] | None:
        if not self.path.exists():
            raise NoState("no state: refusing to start, since a witness that forgets can be shown a second history")
        try:
            doc = json.loads(self.path.read_bytes())
            body = doc["state"]
            if doc["sha256"] != hashlib.sha256(V.canonical(body)).hexdigest() or body["schema"] != STATE_SCHEMA:
                raise ValueError("hash mismatch")
            if body["witness"] != self.key_id or body["log"] != self.log:
                raise ValueError("state belongs to another witness or log")
            last = body["last"]
            if last is not None and V.checkpoint_errors(last["checkpoint"], last["signature"], self.pins, self.log):
                raise ValueError("last checkpoint does not verify")
            return dict(last) if last is not None else None
        except (V.Bad, KeyError, TypeError, ValueError) as e:
            raise NoState(f"state is unreadable, refusing to start: {e}") from e

    def _save(self, last: dict[str, Any] | None) -> None:
        body = {"schema": STATE_SCHEMA, "witness": self.key_id, "log": self.log, "last": last}
        tmp = self.path.with_suffix(".tmp")
        with tmp.open("wb") as f:
            f.write(V.canonical({"state": body, "sha256": hashlib.sha256(V.canonical(body)).hexdigest()}))
            f.flush()
            _flush(f.fileno())
        os.replace(tmp, self.path)
        d = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)

    def refusal(self, cp: Any, sig: Any, proof: Any) -> str | None:
        """Why this checkpoint must not be co-signed, or None."""
        errs = V.checkpoint_errors(cp, sig, self.pins, self.log)
        if errs:
            return errs[0]
        if self.weaken == "no-check" or self.last is None:
            return None
        old = self.last["checkpoint"]
        if cp["size"] < old["size"]:
            return f"log of {cp['size']} is smaller than the last one signed ({old['size']})"
        if cp["size"] == old["size"]:
            return None if cp["root"] == old["root"] else "same size, different root"
        try:
            ok = isinstance(proof, list) and V.extends(old["size"], bytes.fromhex(old["root"]), cp["size"], bytes.fromhex(cp["root"]), proof)
        except V.Bad:
            ok = False
        return None if ok else f"log of {cp['size']} does not extend the last one signed ({old['size']})"

    def cosign(self, cp: Any, sig: Any, proof: Any) -> dict[str, Any]:
        why = self.refusal(cp, sig, proof)
        if why:
            return {"ok": False, "reason": why}
        new = {"checkpoint": cp, "signature": sig}
        if self.weaken != "forgets" and new != self.last:
            self._save(new)  # before the signature exists
        self.last = new
        signature = self.key.sign(self.pins.cosignature_context + V.canonical(cp)).hex()
        return {"ok": True, "cosignature": {"witness": self.key_id, "signature": signature}}

    def handle(self, line: str) -> dict[str, Any]:
        try:
            q = json.loads(line)
            if q["op"] == "last":
                return {"ok": True, "last": self.last}
            if q["op"] == "cosign":
                return self.cosign(q["checkpoint"], q["signature"], q["proof"])
            return {"ok": False, "reason": "unknown op"}
        except (KeyError, TypeError, ValueError) as e:
            return {"ok": False, "reason": f"malformed request: {type(e).__name__}"}


def _flush(fd: int) -> None:
    if sys.platform == "darwin":
        import fcntl

        fcntl.fcntl(fd, fcntl.F_FULLFSYNC)  # fsync there leaves data in the drive's cache
    else:
        os.fsync(fd)


def compare(
    views: Sequence[dict[str, Any]], prove: Callable[[int, int], list[str] | None], pins: V.Pins, log: dict[str, Any], names: dict[str, str] | None = None
) -> list[str]:
    """The split-view detector: everything wrong between checkpoints collected from different holders.

    Each view is ``{"holder", "checkpoint", "signature", "cosignatures"}``. ``prove(m, n)`` asks the
    operator for the proof that its log of ``n`` extends its log of ``m`` (None if it offers none).
    Two different roots at one size are conclusive, so every witness that signed both is named. At two
    sizes a failed proof means two histories or a wrong proof, and the operator has to explain it.
    """
    findings, seen = [], []
    for v in views:
        errs = V.checkpoint_errors(v["checkpoint"], v["signature"], pins, log)
        if errs:
            findings.append(f"{v['holder']}: {errs[0]}")
        else:
            seen.append(v)
    seen.sort(key=lambda v: int(v["checkpoint"]["size"]))
    for i, a in enumerate(seen):
        for b in seen[i + 1:]:
            ca, cb = a["checkpoint"], b["checkpoint"]
            who = f"{a['holder']} (size {ca['size']}) and {b['holder']} (size {cb['size']})"
            if ca["size"] == cb["size"]:
                if ca["root"] != cb["root"]:
                    findings.append(f"two histories: {who} hold different roots signed by the operator")
                    both = V.cosigners(ca, a["cosignatures"], pins) & V.cosigners(cb, b["cosignatures"], pins)
                    findings += [f"witness {(names or {}).get(w, w[:16])} signed both" for w in sorted(both)]
                continue
            proof = prove(ca["size"], cb["size"])
            if proof is None:
                findings.append(f"{who}: the operator offers no proof that one extends the other")
                continue
            try:
                ok = V.extends(ca["size"], bytes.fromhex(ca["root"]), cb["size"], bytes.fromhex(cb["root"]), proof)
            except (V.Bad, TypeError):
                ok = False
            if not ok:
                findings.append(f"two histories, or a wrong proof: {who} do not join")
    return findings


def serve(w: Witness, lines: Iterable[str]) -> None:
    for line in lines:
        print(json.dumps(w.handle(line), sort_keys=True), flush=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="A witness for one Anumati statement log (harness key).")
    ap.add_argument("--name", required=True)
    ap.add_argument("--state", type=Path, required=True)
    ap.add_argument("--pins", type=Path, required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--first", type=int, required=True)
    ap.add_argument("--period", type=int, required=True)
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--weaken", choices=WEAKEN)
    a = ap.parse_args(argv)
    if KEY_ENV not in os.environ:
        ap.error(f"set {KEY_ENV} to the witness key (64 hex characters)")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ[KEY_ENV]))
    log = {"log": a.log, "first_s": a.first, "period": a.period}
    try:
        w = Witness(key, V.Pins(json.loads(a.pins.read_text())), log, a.state, a.init, a.weaken)
    except NoState as e:
        print(f"REFUSED {a.name}: {e}", file=sys.stderr)
        return 3
    if not a.init:
        serve(w, sys.stdin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
