"""Evidence trees, signed hour and the self-contained offline verifier (SPEC Part C, F10)."""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from anumati.evidence import HOUR_SCHEMA, build_evidence, build_hour, hour_signer_key, pinned_key_document
from anumati.grants import harness_private_key
from anumati.harness import run_all

ROOT = Path(__file__).resolve().parents[1]
VERIFY_PATH = ROOT / "src" / "anumati" / "verify.py"
KEY_PATH = ROOT / "keys" / "hour-signer.json"

_spec = importlib.util.spec_from_file_location("standalone_verify", VERIFY_PATH)
V = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(V)
KEY, KID, CTX = V.load_key(json.loads(KEY_PATH.read_text()))

RECEIPTS = [o.receipt for o in run_all()]
HOURS = build_evidence(RECEIPTS)
PROOFS = [p for h in HOURS for p in h.proofs]


def _ok(proof: dict) -> bool:
    return V.verify_proof(proof, KEY, KID, CTX) == []


def test_inclusion_proof_verifies_offline() -> None:
    assert len(PROOFS) == len(RECEIPTS)
    bad = [(p["receipt"]["receipt_id"], V.verify_proof(p, KEY, KID, CTX)) for p in PROOFS if not _ok(p)]
    assert not bad, bad


def test_verifier_imports_nothing_from_anumati() -> None:
    tree = ast.parse(VERIFY_PATH.read_text())
    mods = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not any(m.split(".")[0] == "anumati" or m.startswith(".") for m in mods), mods
    assert {m.split(".")[0] for m in mods} <= {"__future__", "argparse", "hashlib", "json", "sys", "typing", "cryptography"}


def test_pinned_key_file_is_the_hour_signer() -> None:
    assert json.loads(KEY_PATH.read_text()) == pinned_key_document()


def test_every_hour_is_signed_over_exactly_3600_seconds_and_12_regions() -> None:
    for h in HOURS:
        st = h.statement
        assert st["schema"] == HOUR_SCHEMA and st["seconds"] == 3600 and len(st["regions"]) == 12
        assert st["receipts"] == len(h.proofs) == sum(h.region_counts.values())
    for p in PROOFS:
        assert len(p["hour"]["path"]) == 12 and len(p["cross"]["path"]) <= 4


def test_evidence_is_deterministic() -> None:
    again = [p for h in build_evidence([o.receipt for o in run_all()]) for p in h.proofs]
    assert json.dumps(again, sort_keys=True) == json.dumps(PROOFS, sort_keys=True)


def test_identical_receipts_get_distinct_positions_and_both_verify() -> None:
    by_id: dict[str, list[dict]] = {}
    for p in PROOFS:
        by_id.setdefault(p["receipt"]["receipt_id"], []).append(p)
    dupes = [ps for ps in by_id.values() if len(ps) > 1]
    assert dupes, "expected F1, P1 and F18 step 0 to share one receipt id"
    for ps in dupes:
        assert len({(p["receipt"]["root_ref"]["second"], p["receipt"]["root_ref"]["index"]) for p in ps}) == len(ps)
        assert all(_ok(p) for p in ps)


def _leaves(v, path=()):
    if isinstance(v, dict):
        for k, x in v.items():
            yield from _leaves(x, path + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _leaves(x, path + (i,))
    else:
        yield path, v


def _set(d, path, value):
    for k in path[:-1]:
        d = d[k]
    d[path[-1]] = value


def _mutations(v):
    if isinstance(v, bool):
        return [not v]
    if isinstance(v, int):
        return [v + 1, v - 1]
    if isinstance(v, str):
        if v and all(c in "0123456789abcdef" for c in v):
            return [("1" if v[0] == "0" else "0") + v[1:], v[:-1] + ("1" if v[-1] == "0" else "0")]
        return [v + "x", v[:-1] if v else "x"]
    if v is None:
        return [0]
    return []


def test_tampered_record_fails_proof() -> None:
    """Change every scalar anywhere in a proof, one at a time: each change must fail."""
    survivors = []
    for proof in (PROOFS[0], PROOFS[-1]):
        for path, value in list(_leaves(proof)):
            for new in _mutations(value):
                p = copy.deepcopy(proof)
                _set(p, path, new)
                if _ok(p):
                    survivors.append((path, value, new))
    assert not survivors, survivors[:5]


def test_editing_any_size_fails() -> None:
    for where in (("receipt", "root_ref", "size"), ("cross", "size"), ("hour", "size"), ("statement", "seconds")):
        p = copy.deepcopy(PROOFS[0])
        _set(p, where, p[where[0]][where[-1]] + 1 if len(where) == 2 else p["receipt"]["root_ref"]["size"] + 1)
        assert not _ok(p), where


def test_byte_level_sweep_over_one_serialized_proof() -> None:
    """Replace each byte of one serialized proof. Anything that still parses to a different proof must fail."""
    line = json.dumps(PROOFS[0], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    original = json.loads(line)
    checked = 0
    for i, c in enumerate(line):
        sub = "1" if c != "1" else "2"
        try:
            p = json.loads(line[:i] + sub + line[i + 1:])
        except json.JSONDecodeError:
            continue
        if p == original:
            continue
        checked += 1
        assert not _ok(p), (i, line[max(0, i - 30): i + 30])
    assert checked > 1000


def test_moved_or_swapped_receipts_fail() -> None:
    a, b = PROOFS[0], PROOFS[1]
    assert a["receipt"]["receipt_id"] != b["receipt"]["receipt_id"]
    swapped = copy.deepcopy(a)
    swapped["receipt"]["root_ref"] = copy.deepcopy(b["receipt"]["root_ref"])
    assert not _ok(swapped)
    relabeled = copy.deepcopy(a)
    relabeled["receipt"]["root_ref"]["region"] = "r05"
    relabeled["cross"]["index"] = 4
    assert not _ok(relabeled)


def test_another_key_or_context_does_not_verify() -> None:
    other = pinned_key_document(harness_private_key("signer:someone-else"))
    k2, kid2, ctx2 = V.load_key(other)
    assert all(V.verify_proof(p, k2, kid2, ctx2) for p in PROOFS)
    assert all(V.verify_proof(p, KEY, KID, b"anumati.grant/0\x00") for p in PROOFS)
    resigned = build_hour([PROOFS[0]["receipt"] | {"root_ref": None}], PROOFS[0]["statement"]["hour_start_s"], harness_private_key("signer:someone-else"))
    assert not _ok(resigned.proofs[0])


def test_build_refuses_bad_input() -> None:
    r = copy.deepcopy(RECEIPTS[0])
    r["action"]["amount_minor"] += 1
    with pytest.raises(ValueError):
        build_hour([r], HOURS[0].hour_start)
    with pytest.raises(ValueError):
        build_hour([RECEIPTS[0]], HOURS[0].hour_start + 3600)
    with pytest.raises(ValueError):
        build_hour([RECEIPTS[0]], HOURS[0].hour_start + 1)


def test_cli_passes_clean_proofs_and_reports_the_failed_hour(tmp_path: Path) -> None:
    good = tmp_path / "good.jsonl"
    good.write_text("".join(json.dumps(p) + "\n" for p in PROOFS))
    r = subprocess.run([sys.executable, "-I", str(VERIFY_PATH), str(good), "--key", str(KEY_PATH)], capture_output=True, text=True)
    assert r.returncode == 0 and f"{len(PROOFS)}/{len(PROOFS)} proofs verify" in r.stdout, r.stdout + r.stderr
    tampered = copy.deepcopy(PROOFS)
    tampered[3]["receipt"]["action"]["amount_minor"] += 1  # F10: a committed receipt edited after its window closed
    bad = tmp_path / "bad.jsonl"
    bad.write_text("".join(json.dumps(p) + "\n" for p in tampered))
    r = subprocess.run([sys.executable, "-I", str(VERIFY_PATH), str(bad), "--key", str(KEY_PATH)], capture_output=True, text=True)
    region = tampered[3]["receipt"]["root_ref"]["region"]
    assert r.returncode == 1 and "receipt edited" in r.stdout and f"HOUR FAILED region {region}" in r.stdout, r.stdout


def test_hour_signer_is_a_harness_key() -> None:
    assert pinned_key_document(hour_signer_key())["name"] == "signer:hour-root"


# Forged-but-signed proofs. The hour key is a public harness key, so the threat
# worth testing is a signer that builds well-formed trees over bad content.
# Each forgery below breaks exactly one rule, so each verifier check is pinned.

from anumati.canonical import canonical_bytes, leaf_hash  # noqa: E402
from anumati.evidence import (  # noqa: E402
    HOUR_SIGNING_CONTEXT,
    REGIONS,
    key_id,
    public_key_hex,
    region_root_leaf,
    second_root_leaf,
)
from anumati.merkle import Tree  # noqa: E402

DERIVED = ("receipt_id", "leaf_hash", "root_ref")


def _forge(body_edits=None, place_region=None, place_second=None, statement_edits=None):
    base = copy.deepcopy(PROOFS[0]["receipt"])
    body = {k: v for k, v in base.items() if k not in DERIVED}
    if body_edits:
        body_edits(body)
    rid = leaf_hash(body)
    region = place_region or body["region"]
    second = place_second if place_second is not None else body["decided_at"]["t_us"] // 1_000_000
    h0 = second - second % 3600
    rt = Tree([bytes.fromhex(rid)])
    cross = Tree([region_root_leaf(r, second, (rt.root if r == region else Tree([]).root).hex(), rt.size if r == region else 0) for r in REGIONS])
    leaves = [second_root_leaf(s, (cross.root.hex() if s == second else Tree([region_root_leaf(r, s, Tree([]).root.hex(), 0) for r in REGIONS]).root.hex())) for s in range(h0, h0 + 3600)]
    hour = Tree(leaves)
    key = hour_signer_key()
    st = {"schema": HOUR_SCHEMA, "hour_start_s": h0, "seconds": 3600, "regions": list(REGIONS), "root": hour.root.hex(), "receipts": 1, "signer": key_id(public_key_hex(key))}
    if statement_edits:
        statement_edits(st)
    ridx = REGIONS.index(region)
    receipt = {**body, "receipt_id": rid, "leaf_hash": rid, "root_ref": {"region": region, "second": second, "index": 0, "size": 1, "root": rt.root.hex(), "path": []}}
    return {
        "schema": "anumati.proof/0", "receipt": receipt,
        "cross": {"index": ridx, "size": 12, "root": cross.root.hex(), "path": [h.hex() for h in cross.path(ridx)]},
        "hour": {"index": second - h0, "size": 3600, "path": [h.hex() for h in hour.path(second - h0)]},
        "statement": st, "signature": key.sign(HOUR_SIGNING_CONTEXT + canonical_bytes(st)).hex(),
    }


def _only(proof, fragment):
    errs = V.verify_proof(proof, KEY, KID, CTX)
    assert len(errs) == 1 and fragment in errs[0], errs


def test_forge_baseline_verifies() -> None:
    assert _ok(_forge())


def test_signed_receipt_with_unknown_schema_fails() -> None:
    _only(_forge(lambda b: b.__setitem__("schema", "anumati.receipt/9")), "unknown receipt schema")


def test_signed_allow_with_a_deny_reason_fails() -> None:
    _only(_forge(lambda b: b.__setitem__("reason_code", "velocity") if b["decision"] == "allow" else b.__setitem__("reason_code", "ok")), "disagree")


def test_receipt_filed_under_another_region_fails() -> None:
    other = "r07" if PROOFS[0]["receipt"]["region"] != "r07" else "r08"
    _only(_forge(place_region=other), "region differs")


def test_receipt_filed_under_another_second_fails() -> None:
    sec = PROOFS[0]["receipt"]["decided_at"]["t_us"] // 1_000_000
    _only(_forge(place_second=sec + 5), "second differs")


def test_statement_with_unknown_schema_fails() -> None:
    _only(_forge(statement_edits=lambda st: st.__setitem__("schema", "anumati.hour/9")), "unknown hour statement schema")


def test_statement_naming_another_signer_fails() -> None:
    _only(_forge(statement_edits=lambda st: st.__setitem__("signer", "0" * 64)), "different signer")


def test_uppercase_or_short_hex_is_rejected() -> None:
    p = copy.deepcopy(PROOFS[0])
    p["hour"]["path"][0] = p["hour"]["path"][0].upper()
    assert not _ok(p)
    p = copy.deepcopy(PROOFS[0])
    p["receipt"]["root_ref"]["root"] = p["receipt"]["root_ref"]["root"][:-2]
    assert not _ok(p)


def test_climb_rejects_an_index_outside_the_tree() -> None:
    leaf = b"\x11" * 32
    assert V.climb(leaf, 0, 1, [], leaf)
    assert not V.climb(leaf, 1, 1, [], leaf)
    assert not V.climb(leaf, -1, 1, [], leaf)


def test_verifier_encoding_guards() -> None:
    for bad in ({"a": 1.5}, {"a": 2**53}, {"a": -(2**53)}, {1: "x"}, {"a": b"x"}, {"a": (1, 2)}):
        with pytest.raises(V.Bad):
            V.canonical(bad)
    assert V.canonical({"b": [1, True, None], "a": "é"}) == b'{"a":"\\u00e9","b":[1,true,null]}'


def test_verifier_key_loading_guards() -> None:
    doc = json.loads(KEY_PATH.read_text())
    with pytest.raises(V.Bad):
        V.load_key({**doc, "alg": "rsa"})
    with pytest.raises(V.Bad):
        V.load_key({**doc, "key_id": "0" * 64})


def test_signature_has_one_spelling() -> None:
    # Found by the tamper sweep: an uppercase hex signature decodes to the same bytes and
    # used to verify. Every hash already had to be lowercase; now the signature does too.
    p = copy.deepcopy(PROOFS[0])
    assert any(c in "abcdef" for c in p["signature"])
    p["signature"] = p["signature"].upper()
    errs = V.verify_proof(p, KEY, KID, CTX)
    assert errs == ["hour signature is not 128 lowercase hex characters"], errs
    p["signature"] = PROOFS[0]["signature"][:-2]
    assert V.verify_proof(p, KEY, KID, CTX) == ["hour signature is not 128 lowercase hex characters"]


def test_tamper_sweep_on_one_proof_has_no_survivors() -> None:
    """Every bit of every byte of one serialized proof; the full sweep is `make tamper`."""
    spec = importlib.util.spec_from_file_location("tamper_tool", ROOT / "tools" / "tamper.py")
    T = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(T)
    line = json.dumps(PROOFS[0], sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    r = T.sweep_line(1, line, 0, len(line))
    assert r["mutations"] == 8 * len(line)
    assert r["survived"] == 0, r["survivors"][:3]
    assert r["rejected_unreadable"] + r["rejected_verify"] + r["unchanged_parse"] == r["mutations"]
