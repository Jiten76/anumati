"""Offline proof verifier. Self-contained on purpose.

This file imports nothing from the rest of Anumati: it re-implements the
encoding rule in docs/receipt-encoding.md, the RFC 9162 inclusion check and the
signature check from scratch, using only the Python standard library and the
``cryptography`` package for Ed25519. A stranger can read this one file,
check the published rule against it, and verify proofs without trusting the
code that produced them. ``make verify`` runs it with ``python -I`` so it
cannot import the package even by accident.

Usage:
    python -I src/anumati/verify.py PROOFS.jsonl --key keys/hour-signer.json

For each proof it checks, in order:
  1. the receipt's id is the leaf hash of its body (any edit changes it);
  2. the receipt climbs its region tree to the region root;
  3. that region root, bound to its region, second and count, climbs the
     cross-region tree to the second's root;
  4. that second root, bound to its second, climbs the hour tree to the root
     in the signed hour statement;
  5. the statement was signed by the pinned key.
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


def verify_proof(proof: dict[str, Any], key: Ed25519PublicKey, kid: str, context: bytes) -> list[str]:
    """Every reason the proof fails; empty means it verifies."""
    try:
        return _verify(proof, key, kid, context)
    except (Bad, KeyError, TypeError, ValueError, AttributeError) as e:
        return [f"malformed: {type(e).__name__}: {e}"]


def _verify(proof: dict[str, Any], key: Ed25519PublicKey, kid: str, context: bytes) -> list[str]:
    errs: list[str] = []
    if proof.get("schema") != "anumati.proof/0":
        return ["unknown proof schema"]
    receipt, st, cross, hour = proof["receipt"], proof["statement"], proof["cross"], proof["hour"]
    ref = receipt["root_ref"]

    body = {k: v for k, v in receipt.items() if k not in DERIVED}
    if body.get("schema") != "anumati.receipt/1":
        errs.append("unknown receipt schema")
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

    if st.get("schema") != "anumati.hour/0":
        errs.append("unknown hour statement schema")
    regions = st["regions"]
    if ref["region"] not in regions or cross["index"] != regions.index(ref["region"]) or cross["size"] != len(regions):
        errs.append("cross-region position does not match the region")
    rr_leaf = leaf({"schema": "anumati.region-root/0", "region": ref["region"], "second": ref["second"], "root": ref["root"], "count": ref["size"]})
    second_root = _hex32(cross["root"])
    if not climb(rr_leaf, cross["index"], cross["size"], cross["path"], second_root):
        errs.append("region root does not climb to the second's cross-region root")

    h0 = st["hour_start_s"]
    if not (h0 <= ref["second"] < h0 + st["seconds"]) or hour["index"] != ref["second"] - h0 or hour["size"] != st["seconds"]:
        errs.append("hour position does not match the second")
    sr_leaf = leaf({"schema": "anumati.second-root/0", "second": ref["second"], "root": cross["root"]})
    if not climb(sr_leaf, hour["index"], hour["size"], hour["path"], _hex32(st["root"])):
        errs.append("second root does not climb to the signed hour root")

    if st.get("signer") != kid:
        errs.append("hour statement names a different signer than the pinned key")
    sig = proof["signature"]
    if not (isinstance(sig, str) and len(sig) == 128 and all(c in "0123456789abcdef" for c in sig)):
        errs.append("hour signature is not 128 lowercase hex characters")  # one spelling only, like every hash
    elif not _signature_ok(key, sig, context + canonical(st)):
        errs.append("hour signature does not verify against the pinned key")
    return errs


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
    args = ap.parse_args(argv)
    with open(args.key, encoding="ascii") as f:
        key, kid, context = load_key(json.load(f))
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
            errs = verify_proof(proof, key, kid, context)
            if errs:
                where = _where(proof)
                failed_hours.setdefault(where, 0)
                failed_hours[where] += 1
                print(f"FAIL line {n} ({where}): " + "; ".join(errs))
            else:
                passed += 1
    print(f"{passed}/{total} proofs verify against key {kid[:16]}")
    for where, k in sorted(failed_hours.items()):
        print(f"HOUR FAILED {where}: {k} proof(s) do not verify")
    return 0 if total and passed == total else 1


def _where(proof: Any) -> str:
    try:
        return f"region {proof['receipt']['root_ref']['region']}, hour starting {proof['statement']['hour_start_s']}"
    except (KeyError, TypeError):
        return "unknown region and hour"


if __name__ == "__main__":
    sys.exit(main())
