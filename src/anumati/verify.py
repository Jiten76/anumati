r"""Offline proof verifier. Self-contained on purpose.

This file imports nothing from the rest of Anumati: it re-implements the
encoding rule in docs/receipt-encoding.md, the RFC 9162 inclusion check and the
signature check from scratch, using only the Python standard library and the
``cryptography`` package for Ed25519. A stranger can read this one file,
check the published rule against it, and verify proofs without trusting the
code that produced them. ``make verify`` runs it with ``python -I`` so it
cannot import the package even by accident.

Usage:
    python -I src/anumati/verify.py PROOFS.jsonl --key keys/hour-signer.json
    python -I src/anumati/verify.py PROOFS.jsonl --key keys/period-signer.json --period 60
    python -I src/anumati/verify.py STATEMENTS.jsonl --key keys/period-signer.json --period 60 \
        --chain --from START_S --to END_S [--after PREV_HASH]

For each proof it checks, in order:
  1. the receipt's id is the leaf hash of its body (any edit changes it);
  2. the receipt climbs its region tree to the region root;
  3. that region root, bound to its region, second and count, climbs the
     cross-region tree to the second's root;
  4. that second root, bound to its second, climbs the hour tree to the root
     in the signed hour statement;
  5. the statement was signed by the pinned key.
The signing period is the caller's to state (default 3600). A proof signed at
any other period fails, so nobody can promise one-second signing and hand over
hourly proofs. ``--chain`` checks the faster periods' statements themselves:
each is signed, starts where the last one ended, carries the last one's hash,
and together they cover exactly the time asked about (decision 0011).

Exit status 0 only if every proof passes. Failures are also reported per
region and hour, since a failed proof fails its region's hour (scenario F10).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DERIVED = ("receipt_id", "leaf_hash", "root_ref")
SAFE = 2**53 - 1
HOUR_S = 3600
RAILS = {"anumati.receipt/1": ("order", "wallet_spend", "ach"), "anumati.receipt/2-draft": ("card",)}
PERIODS = (HOUR_S, 60, 1)
GENESIS_PREV = "0" * 64


class Bad(Exception):
    pass


def _check_value(v: Any) -> None:
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return
    if isinstance(v, int):
        if abs(v) > SAFE:
            raise Bad("integer outside +/-(2^53 - 1)")
        return
    if isinstance(v, list):
        for x in v:
            _check_value(x)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                raise Bad("non-string key")
            _check_value(x)
        return
    raise Bad(f"unsupported type {type(v).__name__}")  # floats included: the rule allows none


def canonical(v: Any) -> bytes:
    _check_value(v)
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def leaf(v: Any) -> bytes:
    return hashlib.sha256(b"\x00" + canonical(v)).digest()


def node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def climb(h: bytes, index: int, size: int, path: list[str], root: bytes) -> bool:
    """RFC 9162 section 2.1.3.2."""
    if not (isinstance(index, int) and isinstance(size, int) and 0 <= index < size):
        return False
    fn, sn, r = index, size - 1, h
    for p_hex in path:
        p = _hex32(p_hex)
        if sn == 0:  # RFC step 4a. Only a SHA-256 preimage could make skipping it matter.
            return False
        if fn & 1 or fn == sn:
            r = node(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _hex32(s: Any) -> bytes:
    if not (isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)):
        raise Bad("expected 64 lowercase hex characters")
    return bytes.fromhex(s)


def load_key(doc: dict[str, Any]) -> tuple[Ed25519PublicKey, str, bytes]:
    if doc.get("alg") != "ed25519":
        raise Bad("pinned key must be ed25519")
    raw = _hex32(doc["public_key_hex"])
    kid = hashlib.sha256(raw).hexdigest()
    if doc.get("key_id") != kid:
        raise Bad("pinned key id does not match its public key")
    return Ed25519PublicKey.from_public_bytes(raw), kid, bytes.fromhex(doc["signing_context_hex"])


def verify_proof(proof: dict[str, Any], key: Ed25519PublicKey, kid: str, context: bytes, period: int = HOUR_S) -> list[str]:
    """Every reason the proof fails; empty means it verifies. ``period`` is the signing period the caller expects."""
    if period not in PERIODS:
        raise ValueError(f"period must be one of {PERIODS}")
    try:
        return _verify(proof, key, kid, context, period)
    except (Bad, KeyError, TypeError, ValueError, AttributeError) as e:
        return [f"malformed: {type(e).__name__}: {e}"]


def _verify(proof: dict[str, Any], key: Ed25519PublicKey, kid: str, context: bytes, period: int) -> list[str]:
    errs: list[str] = []
    hourly = period == HOUR_S
    if proof.get("schema") not in ("anumati.proof/0", "anumati.proof/1"):
        return ["unknown proof schema"]
    if proof["schema"] != ("anumati.proof/0" if hourly else "anumati.proof/1") or (not hourly and proof["statement"]["seconds"] != period):
        return [f"signing period differs from the one expected ({period} s)"]
    name = "hour" if hourly else "period"
    receipt, st, cross, top = proof["receipt"], proof["statement"], proof["cross"], proof[name]
    ref = receipt["root_ref"]

    body = {k: v for k, v in receipt.items() if k not in DERIVED}
    rail = body.get("action", {}).get("rail") if isinstance(body.get("action"), dict) else None
    if body.get("schema") not in RAILS:
        errs.append("unknown receipt schema")
    elif rail not in RAILS[body["schema"]]:
        errs.append(f"rail {rail!r} does not belong to receipt schema {body['schema']}")
    aid = body.get("action", {}).get("action_id") if isinstance(body.get("action"), dict) else None
    if not (isinstance(aid, str) and len(aid) == 64 and all(c in "0123456789abcdef" for c in aid)):
        errs.append("action_id is not 64 lowercase hex")
    if (body.get("decision") == "allow") != (body.get("reason_code") == "ok"):
        errs.append("decision and reason code disagree")
    rid = leaf(body)
    if receipt.get("receipt_id") != rid.hex() or receipt.get("leaf_hash") != rid.hex():
        errs.append("receipt id is not the leaf hash of its body (receipt edited?)")

    second = body["decided_at"]["t_us"] // 1_000_000
    if ref["region"] != body["region"]:
        errs.append("root_ref region differs from the receipt's region")
    if ref["second"] != second:
        errs.append("root_ref second differs from the receipt's decision time")
    region_root = _hex32(ref["root"])
    if not climb(rid, ref["index"], ref["size"], ref["path"], region_root):
        errs.append("receipt does not climb to the region root")

    if st.get("schema") != f"anumati.{name}/0":
        errs.append(f"unknown {name} statement schema")
    if hourly and st["seconds"] != HOUR_S:
        errs.append(f"hour statement does not cover {HOUR_S} seconds")
    regions = st["regions"]
    if ref["region"] not in regions or cross["index"] != regions.index(ref["region"]) or cross["size"] != len(regions):
        errs.append("cross-region position does not match the region")
    rr_leaf = leaf({"schema": "anumati.region-root/0", "region": ref["region"], "second": ref["second"], "root": ref["root"], "count": ref["size"]})
    second_root = _hex32(cross["root"])
    if not climb(rr_leaf, cross["index"], cross["size"], cross["path"], second_root):
        errs.append("region root does not climb to the second's cross-region root")

    t0 = st["hour_start_s" if hourly else "start_s"]
    if t0 % period:
        errs.append(f"{name} does not start on a {period} s boundary")
    if not (t0 <= ref["second"] < t0 + st["seconds"]) or top["index"] != ref["second"] - t0 or top["size"] != st["seconds"]:
        errs.append(f"{name} position does not match the second")
    sr_leaf = leaf({"schema": "anumati.second-root/0", "second": ref["second"], "root": cross["root"]})
    if not climb(sr_leaf, top["index"], top["size"], top["path"], _hex32(st["root"])):
        errs.append(f"second root does not climb to the signed {name} root")
    return errs + _signed(st, proof["signature"], key, kid, context, name)


def _signed(st: dict[str, Any], sig: Any, key: Ed25519PublicKey, kid: str, context: bytes, name: str) -> list[str]:
    errs: list[str] = []
    if st.get("signer") != kid:
        errs.append(f"{name} statement names a different signer than the pinned key")
    if not _sig_shape(sig):
        errs.append(f"{name} signature is not 128 lowercase hex characters")  # one spelling only, like every hash
    elif not _signature_ok(key, sig, context + canonical(st)):
        errs.append(f"{name} signature does not verify against the pinned key")
    return errs


PERIOD_FIELDS = {"schema", "start_s", "seconds", "regions", "root", "receipts", "prev", "signer"}


def verify_chain(
    signed: list[dict[str, Any]], key: Ed25519PublicKey, kid: str, context: bytes, period: int, from_s: int, to_s: int, after: str = GENESIS_PREV
) -> list[str]:
    """Every reason these period statements are not one unbroken signed chain over [from_s, to_s).

    ``after`` is the hash of the statement before the first (64 zeros at the very start). Whoever holds
    the signing key can still rewrite a chain through to its end; only an outside copy of an earlier
    statement shows that (decision 0011, known limits).
    """
    if period not in PERIODS or period == HOUR_S:
        raise ValueError("only the faster signing periods are chained; hourly statements carry no link")
    errs: list[str] = []
    if not signed:
        return ["chain is empty"]
    want_start, want_prev = from_s, after
    for n, one in enumerate(signed):
        try:
            st = one["statement"]
            if set(one) != {"statement", "signature"} or set(st) != PERIOD_FIELDS or st["schema"] != "anumati.period/0":
                errs.append(f"statement {n}: not a period statement")
                continue
            start = st["start_s"]
            if type(start) is not int or type(st["seconds"]) is not int or type(st["receipts"]) is not int or st["receipts"] < 0:
                raise Bad("start_s, seconds and receipts must be whole numbers")
            _hex32(st["root"])
            if st["seconds"] != period:
                errs.append(f"statement {n}: signing period differs from the one expected ({period} s)")
            if start != want_start:
                errs.append(f"chain starts at {start}, not {from_s}" if n == 0 else f"statement {n}: gap, expected start {want_start}, got {start}")
            if st["prev"] != want_prev:
                errs.append(f"statement {n}: prev does not match the statement before it")
            errs += [f"statement {n}: {e}" for e in _signed(st, one["signature"], key, kid, context, "period")]
            want_start, want_prev = start + period, leaf(st).hex()
        except (Bad, KeyError, TypeError, ValueError, AttributeError) as e:
            errs.append(f"statement {n}: malformed: {type(e).__name__}: {e}")
    if want_start < to_s:
        errs.append(f"chain ends before {to_s} (at {want_start})")
    elif want_start > to_s:
        errs.append(f"chain runs past {to_s} (to {want_start})")
    return errs


# ---------------------------------------------------------------- the witnessed log (decision 0012)

CHECKPOINT_FIELDS = {"schema", "log", "first_s", "period", "size", "root", "signer"}
WITNESSED_FIELDS = {"schema", "statement_hash", "index", "path", "checkpoint", "signature", "cosignatures"}


class Pins:
    """The operator's and the witnesses' pinned public keys, and how many witnesses are needed."""

    def __init__(self, doc: dict[str, Any]) -> None:
        if doc.get("schema") != "anumati.witness-pins/0" or doc.get("alg") != "ed25519":
            raise Bad("not a witness pin document")
        self.operator_id, self.operator = self._key(doc["operator"])
        self.witnesses = dict(self._key(w) for w in doc["witnesses"])
        self.checkpoint_context = bytes.fromhex(doc["checkpoint_context_hex"])
        self.cosignature_context = bytes.fromhex(doc["cosignature_context_hex"])
        self.needed = doc["needed"]
        if len(self.witnesses) != len(doc["witnesses"]) or type(self.needed) is not int or not 0 < self.needed <= len(self.witnesses):
            raise Bad("witnesses must be distinct and at least as many as are needed")
        if self.operator_id in self.witnesses:
            raise Bad("the operator cannot be its own witness")

    @staticmethod
    def _key(d: dict[str, Any]) -> tuple[str, Ed25519PublicKey]:
        raw = _hex32(d["public_key_hex"])
        kid = hashlib.sha256(raw).hexdigest()
        if d["key_id"] != kid:
            raise Bad("pinned key id does not match its public key")
        return kid, Ed25519PublicKey.from_public_bytes(raw)


def extends(m: int, old: bytes, n: int, new: bytes, path: list[str]) -> bool:
    """RFC 9162 section 2.1.4.2: the tree of size ``n`` starts with the tree of size ``m``."""
    if not 0 < m <= n:
        return False
    if m == n:
        return not path and old == new
    hashes = [_hex32(p) for p in path]
    if m & (m - 1) == 0:
        hashes.insert(0, old)
    if not hashes:
        return False
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = hashes[0]
    for c in hashes[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node(c, fr), node(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old and sr == new


def checkpoint_errors(cp: Any, sig: Any, pins: Pins, log: dict[str, Any]) -> list[str]:
    """Every reason a checkpoint is not the operator's for this log. ``log`` is the pinned {log, first_s, period}."""
    try:
        if set(cp) != CHECKPOINT_FIELDS or cp["schema"] != "anumati.checkpoint/0":
            return ["not a checkpoint"]
        if any(type(cp[k]) is not int for k in ("first_s", "period", "size")) or cp["size"] < 1:
            return ["checkpoint numbers must be whole and the size at least 1"]
        _hex32(cp["root"])
        if {k: cp[k] for k in ("log", "first_s", "period")} != log:
            return ["checkpoint is for another log"]
        if cp["signer"] != pins.operator_id or not _sig_shape(sig) or not _signature_ok(pins.operator, sig, pins.checkpoint_context + canonical(cp)):
            return ["checkpoint signature does not verify against the operator's key"]
    except (Bad, KeyError, TypeError, ValueError, AttributeError) as e:
        return [f"malformed checkpoint: {type(e).__name__}: {e}"]
    return []


def cosigners(cp: dict[str, Any], cosignatures: Any, pins: Pins) -> set[str]:
    """Key ids of the distinct pinned witnesses whose co-signature on this exact checkpoint verifies."""
    out = set()
    for c in cosignatures if isinstance(cosignatures, list) else []:
        if not isinstance(c, dict) or set(c) != {"witness", "signature"} or not isinstance(c["witness"], str):
            continue
        key = pins.witnesses.get(c["witness"])
        if key is not None and _sig_shape(c["signature"]) and _signature_ok(key, c["signature"], pins.cosignature_context + canonical(cp)):
            out.add(c["witness"])
    return out


def verify_witnessed(bundle: Any, statement: dict[str, Any], pins: Pins, log: dict[str, Any]) -> list[str]:
    """Every reason ``statement`` is not at its proper place in a log state that enough witnesses co-signed.

    The statement's own signature is checked with its receipt proof (verify_proof), not here.
    """
    try:
        if set(bundle) != WITNESSED_FIELDS or bundle["schema"] != "anumati.witnessed/0":
            return ["not a witnessed statement"]
        cp = bundle["checkpoint"]
        errs = checkpoint_errors(cp, bundle["signature"], pins, log)
        if errs:
            return errs
        h = leaf(statement)
        if bundle["statement_hash"] != h.hex():
            errs.append("log proof is for a different statement")
        if not climb(h, bundle["index"], cp["size"], bundle["path"], _hex32(cp["root"])):
            errs.append("statement does not climb to the checkpoint root")
        start = statement["hour_start_s" if log["period"] == HOUR_S else "start_s"]
        if type(bundle["index"]) is not int or statement["seconds"] != log["period"] or start != log["first_s"] + bundle["index"] * log["period"]:
            errs.append("statement's place in the log does not match its time (a period is missing or moved)")
        got = len(cosigners(cp, bundle["cosignatures"], pins))
        if got < pins.needed:
            errs.append(f"co-signed by {got} of {pins.needed} needed witnesses")
        return errs
    except (Bad, KeyError, TypeError, ValueError, AttributeError) as e:
        return [f"malformed: {type(e).__name__}: {e}"]


def _sig_shape(sig: Any) -> bool:
    return isinstance(sig, str) and len(sig) == 128 and all(c in "0123456789abcdef" for c in sig)


_SIG_CACHE: dict[tuple[bytes, str, bytes], bool] = {}


def _signature_ok(key: Ed25519PublicKey, sig_hex: str, message: bytes) -> bool:
    """Ed25519 check, remembered per (key, signature, exact message): an hour's
    proofs all carry the same signed statement, so it is checked once."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    ck = (key.public_bytes(Encoding.Raw, PublicFormat.Raw), sig_hex, message)
    if ck not in _SIG_CACHE:
        try:
            key.verify(bytes.fromhex(sig_hex), message)
            _SIG_CACHE[ck] = True
        except (InvalidSignature, ValueError):
            _SIG_CACHE[ck] = False
    return _SIG_CACHE[ck]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify Anumati inclusion proofs offline.")
    ap.add_argument("proofs", help="JSON Lines file, one proof per line")
    ap.add_argument("--key", required=True, help="pinned public key document (keys/hour-signer.json)")
    ap.add_argument("--period", type=int, choices=PERIODS, default=HOUR_S, help="signing period you were promised, in seconds (default 3600)")
    ap.add_argument("--chain", action="store_true", help="the file holds period statements, not proofs: check they are one unbroken chain")
    ap.add_argument("--from", dest="from_s", type=int, help="--chain: first second covered")
    ap.add_argument("--to", dest="to_s", type=int, help="--chain: end of the time covered, exclusive")
    ap.add_argument("--after", default=GENESIS_PREV, help="--chain: hash of the statement before the first (default: start of the chain)")
    ap.add_argument("--witnessed", help="JSON Lines file of witnessed statements: also require every proof's statement to be in the co-signed log")
    ap.add_argument("--pins", help="--witnessed: pinned operator and witness keys (keys/witness-pins.json)")
    ap.add_argument("--log", help="--witnessed: the log's name")
    ap.add_argument("--first", type=int, help="--witnessed: start of the log's first period, in seconds")
    args = ap.parse_args(argv)
    if args.witnessed and (args.pins is None or args.log is None or args.first is None or args.chain):
        ap.error("--witnessed needs --pins, --log and --first, and is for proofs")
    if args.chain and (args.from_s is None or args.to_s is None or args.period == HOUR_S):
        ap.error("--chain needs --from, --to and --period 60 or 1")
    with open(args.key, encoding="ascii") as f:
        key, kid, context = load_key(json.load(f))
    if args.chain:
        with open(args.proofs, encoding="ascii") as f:
            try:
                signed = [json.loads(line) for line in f if line.strip()]
            except json.JSONDecodeError as e:
                print(f"FAIL: not JSON ({e})")
                return 1
        problems = verify_chain(signed, key, kid, context, args.period, args.from_s, args.to_s, args.after)
        for p in problems:
            print(f"FAIL {p}")
        print(f"{len(signed)} statements, {'one unbroken chain' if not problems else 'NOT an unbroken chain'} signed every {args.period} s")
        return 1 if problems else 0
    bundles: dict[str, Any] = {}
    pins, log = None, {"log": args.log, "first_s": args.first, "period": args.period}
    if args.witnessed:
        with open(args.pins, encoding="ascii") as f:
            pins = Pins(json.load(f))
        with open(args.witnessed, encoding="ascii") as f:
            for line in f:
                try:
                    b = json.loads(line)
                    bundles[b["statement_hash"]] = b
                except (json.JSONDecodeError, KeyError, TypeError):
                    continue  # a proof that needed this line then fails as not in the witnessed log
    passed, total = 0, 0
    failed_hours: dict[str, int] = {}
    with open(args.proofs, encoding="ascii") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            total += 1
            try:
                proof = json.loads(line)
            except json.JSONDecodeError as e:
                print(f"FAIL line {n}: not JSON ({e})")
                continue
            errs = verify_proof(proof, key, kid, context, args.period)
            if pins and not errs:
                bundle = bundles.get(leaf(proof["statement"]).hex())
                errs = verify_witnessed(bundle, proof["statement"], pins, log) if bundle else ["statement is not in the witnessed log"]
            if errs:
                where = _where(proof)
                failed_hours.setdefault(where, 0)
                failed_hours[where] += 1
                print(f"FAIL line {n} ({where}): " + "; ".join(errs))
            else:
                passed += 1
    print(f"{passed}/{total} proofs verify against key {kid[:16]}" + (f", co-signed by at least {pins.needed} witnesses" if pins else ""))
    for where, k in sorted(failed_hours.items()):
        print(f"HOUR FAILED {where}: {k} proof(s) do not verify")
    return 0 if total and passed == total else 1


def _where(proof: Any) -> str:
    try:
        st = proof["statement"]
        when = f"period starting {st['start_s']}" if "start_s" in st else f"hour starting {st['hour_start_s']}"
        return f"region {proof['receipt']['root_ref']['region']}, {when}"
    except (KeyError, TypeError):
        return "unknown region and hour"


if __name__ == "__main__":
    sys.exit(main())
