"""The witnessed log (M8, decision 0012). The full run, with real processes, is `make witness`."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from anumati import verify as V
from anumati import witness as W
from anumati import witness_run as R
from anumati.evidence import build_hour
from anumati.grants import harness_private_key
from anumati.harness import run_all
from anumati.log import WITNESSES, StatementLog, pins_document
from anumati.merkle import Tree

ROOT = Path(__file__).resolve().parents[1]
PINS_PATH = ROOT / "keys" / "witness-pins.json"
PINS = V.Pins(json.loads(PINS_PATH.read_text()))
FIRST = 1_797_768_000 // 60 * 60


def st(n: int, root: str = "11") -> dict[str, Any]:
    return {"schema": "anumati.period/0", "start_s": FIRST + 60 * n, "seconds": 60, "root": root * 32}


def log_of(n: int, root: str = "11", name: str = "t/60") -> StatementLog:
    return R.make_log(name, [st(i, root) for i in range(n)], FIRST, 60)


def witness(tmp: Path, who: str = WITNESSES[0], init: bool = True, weaken: str | None = None) -> W.Witness:
    return W.Witness(harness_private_key(who), PINS, log_of(1).identity, tmp / f"{who[-2:]}.json", init, weaken)


def ask(w: W.Witness, log: StatementLog, m: int = 0) -> dict[str, Any]:
    signed, n = log.checkpoint(), len(log.leaves)
    return w.cosign(signed["checkpoint"], signed["signature"], log.consistency(m, n) if 0 < m < n else [])


def test_consistency_proofs_match_the_published_rfc6962_examples() -> None:
    """Certificate Transparency's reference inputs and consistency proofs."""
    data = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43", bytes(range(0x50, 0x58)), bytes(range(0x60, 0x70))]
    leaves = [hashlib.sha256(b"\x00" + d).digest() for d in data]
    known = {
        (1, 8): ["96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7", "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                 "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"],
        (6, 8): ["0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a", "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
                 "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"],
        (2, 5): ["5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e", "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"],
    }
    for (m, n), want in known.items():
        assert [h.hex() for h in Tree(leaves[:n]).consistency(m)] == want
        assert V.extends(m, Tree(leaves[:m]).root, n, Tree(leaves[:n]).root, want)


def test_consistency_every_pair_and_bounds() -> None:
    assert R.consistency_pairs(33) == (33 * 34 // 2, 0)
    t = Tree([bytes(32)] * 4)
    for m in (0, 5):
        with pytest.raises(IndexError):
            t.consistency(m)
    assert not V.extends(0, t.root, 4, t.root, []) and not V.extends(5, t.root, 4, t.root, [])


def test_pins_file_is_current_and_bad_pins_are_refused() -> None:
    doc = json.loads(PINS_PATH.read_text())
    assert doc == pins_document()
    twice = {**doc, "witnesses": [doc["witnesses"][0]] * 3}
    own = {**doc, "witnesses": [*doc["witnesses"][:2], doc["operator"]]}
    wrong_id = {**doc, "operator": {**doc["operator"], "key_id": "0" * 64}}
    for bad in (twice, own, wrong_id, {**doc, "needed": 0}, {**doc, "needed": 4}, {**doc, "schema": "x"}):
        with pytest.raises(V.Bad):
            V.Pins(bad)


def test_witness_signs_growth_and_refuses_everything_else(tmp_path: Path) -> None:
    w = witness(tmp_path)
    assert ask(w, log_of(5))["ok"] and ask(w, log_of(9), 5)["ok"]
    assert ask(w, log_of(9))["ok"]  # the same checkpoint again: a lost reply can be retried
    assert "smaller" in ask(w, log_of(8))["reason"]
    assert ask(w, log_of(9, "22"))["reason"] == "same size, different root"
    assert "does not extend" in ask(w, log_of(12, "22"), 9)["reason"]
    assert "does not extend" in ask(w, log_of(12), 8)["reason"]  # honest log, proof from the wrong size
    assert "another log" in ask(w, log_of(12, name="t/other"), 9)["reason"]
    assert w.last and w.last["checkpoint"]["size"] == 9  # no refusal moved it
    assert ask(w, log_of(12), 9)["ok"]


def test_state_is_on_disk_before_the_signature_exists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = witness(tmp_path)

    def full(_: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(w, "_save", full)
    with pytest.raises(OSError):
        ask(w, log_of(5))
    assert w.last is None
    monkeypatch.undo()
    assert ask(w, log_of(5))["ok"]
    again = witness(tmp_path, init=False)
    assert again.last == w.last


def test_a_witness_never_forgets_quietly(tmp_path: Path) -> None:
    w = witness(tmp_path)
    ask(w, log_of(5))
    with pytest.raises(W.NoState, match="already exists"):
        witness(tmp_path)
    raw = w.path.read_bytes()
    for i in range(0, len(raw), 7):  # any damaged byte stops it
        w.path.write_bytes(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:])
        with pytest.raises(W.NoState, match="unreadable"):
            witness(tmp_path, init=False)
    w.path.write_bytes(b"")
    with pytest.raises(W.NoState, match="unreadable"):
        witness(tmp_path, init=False)
    with pytest.raises(W.NoState, match="no state"):
        witness(tmp_path, WITNESSES[1], init=False)
    with pytest.raises(W.NoState, match="not pinned"):
        W.Witness(harness_private_key("witness:stranger"), PINS, log_of(1).identity, tmp_path / "s.json", True)


def test_malformed_requests_get_a_refusal(tmp_path: Path) -> None:
    w = witness(tmp_path)
    for line in ("", "[]", "{", '{"op":"sign"}', '{"op":"cosign"}', '{"op":"cosign","checkpoint":3,"signature":null,"proof":7}'):
        assert w.handle(line)["ok"] is False


def test_the_log_refuses_a_statement_out_of_place() -> None:
    log = log_of(3)
    with pytest.raises(ValueError):
        log.append(st(4))
    with pytest.raises(ValueError):
        log.checkpoint(4)


def test_a_statement_needs_its_place_and_two_witnesses(tmp_path: Path) -> None:
    log = log_of(9)
    cos = [ask(witness(tmp_path, w), log)["cosignature"] for w in WITNESSES]
    b = log.witnessed(4, log.checkpoint(), cos)
    assert V.verify_witnessed(b, st(4), PINS, log.identity) == []
    junk = {"witness": WITNESSES[0], "signature": "zz"}
    assert V.verify_witnessed({**b, "cosignatures": [junk, *cos[:2]]}, st(4), PINS, log.identity) == []  # junk counts for nothing
    assert V.verify_witnessed({**b, "cosignatures": [junk, cos[0]]}, st(4), PINS, log.identity)
    assert V.verify_witnessed(b, st(5), PINS, log.identity)
    for i in (True, 4.0, -1, 9):
        assert V.verify_witnessed({**b, "index": i}, st(4), PINS, log.identity)
    for other in (None, {}, {**b, "extra": 1}):
        assert V.verify_witnessed(other, st(4), PINS, log.identity)


def test_detector_reports_an_unsigned_view_and_accepts_growth() -> None:
    log = log_of(9)
    views = [{"holder": f"h{n}", **log.checkpoint(n), "cosignatures": []} for n in (2, 9, 5, 5)]
    assert W.compare(views, log.consistency, PINS, log.identity) == []
    forged = copy.deepcopy(views)
    forged[0]["checkpoint"]["size"] = 3
    assert any(x.startswith("h2: checkpoint signature") for x in W.compare(forged, log.consistency, PINS, log.identity))


def test_witness_imports_only_the_standalone_verifier() -> None:
    tree = ast.parse((ROOT / "src" / "anumati" / "witness.py").read_text())
    own = {(n.module, a.name) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("anumati") for a in n.names}
    own |= {(a.name, "") for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names if a.name.startswith("anumati")}
    assert own == {("anumati", "verify")}


def test_command_line_requires_the_witnessed_log(tmp_path: Path) -> None:
    receipts = [o.receipt for o in run_all()]
    start = receipts[0]["decided_at"]["t_us"] // 1_000_000 // 3600 * 3600
    hour = build_hour(receipts, start)
    log = R.make_log("cli/3600", [hour.statement], start, 3600)
    w = [W.Witness(harness_private_key(n), PINS, log.identity, tmp_path / n[-2:], True) for n in WITNESSES[:2]]
    bundle = log.witnessed(0, log.checkpoint(), [ask(x, log)["cosignature"] for x in w])
    (tmp_path / "proofs").write_text("".join(json.dumps(p) + "\n" for p in hour.proofs[:3]))

    def run(b: dict[str, Any], *drop: str) -> subprocess.CompletedProcess[str]:
        (tmp_path / "w").write_text(json.dumps(b) + "\n")
        args = {"--witnessed": str(tmp_path / "w"), "--pins": str(PINS_PATH), "--log": "cli/3600", "--first": str(start)}
        flat = [x for k, v in args.items() if k not in drop for x in (k, v)]
        return subprocess.run([sys.executable, "-I", str(ROOT / "src/anumati/verify.py"), str(tmp_path / "proofs"), "--key", str(ROOT / "keys/hour-signer.json"), *flat],
                              capture_output=True, text=True, env={**os.environ})

    good = run(bundle)
    assert good.returncode == 0 and "co-signed by at least 2 witnesses" in good.stdout
    assert "1 of 2 needed" in run({**bundle, "cosignatures": bundle["cosignatures"][:1]}).stdout
    assert "not in the witnessed log" in run({**bundle, "statement_hash": "0" * 64}).stdout
    assert run(bundle, "--pins").returncode == 2
