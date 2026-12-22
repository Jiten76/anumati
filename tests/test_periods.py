"""Signing every minute or second (M7, decision 0011). The full run is `make periods`."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from anumati import evidence as E
from anumati import periods as P
from anumati import verify as V
from anumati.canonical import leaf_hash
from anumati.harness import run_all

ROOT = Path(__file__).resolve().parents[1]
EXP = json.loads((ROOT / "expectations" / "signing-periods.json").read_text())
KEY_PATH = ROOT / "keys" / "period-signer.json"
KEY, KID, CTX = V.load_key(json.loads(KEY_PATH.read_text()))
RECEIPTS = [o.receipt for o in run_all()]
START = E.receipt_second(RECEIPTS[0]) // 3600 * 3600
CLOSED = {p: E.close_periods(RECEIPTS, START, 3600, p) for p in (60, 1)}
PROOFS = {p: [x for _, x in c.proofs()] for p, c in CLOSED.items()}
MINUTES = CLOSED[60].signed


def chain(signed: list[dict[str, Any]], a: int = START, b: int = START + 3600, after: str = E.GENESIS_PREV) -> list[str]:
    return V.verify_chain(signed, KEY, KID, CTX, 60, a, b, after)


def test_pinned_period_key_is_separate_from_the_hour_key() -> None:
    assert json.loads(KEY_PATH.read_text()) == E.pinned_period_key_document()
    assert KID != json.loads((ROOT / "keys" / "hour-signer.json").read_text())["key_id"]


@pytest.mark.parametrize("period", [60, 1])
def test_every_receipt_proves_and_the_counts_are_the_frozen_ones(period: int) -> None:
    want, signed = EXP["periods"][str(period)], CLOSED[period].signed
    assert len(PROOFS[period]) == len(RECEIPTS) and len(signed) == want["statements_in_the_frozen_hour"]
    assert not [e for p in PROOFS[period] for e in V.verify_proof(p, KEY, KID, CTX, period)]
    assert max(len(p["period"]["path"]) for p in PROOFS[period]) == want["period_path_hashes"]
    assert not V.verify_chain(signed, KEY, KID, CTX, period, START, START + 3600)
    assert sum(x["statement"]["receipts"] for x in signed) == len(RECEIPTS)


def test_planted_failures_are_caught_for_the_frozen_reason() -> None:
    hourly = E.build_hour(RECEIPTS, START).proofs
    got = P.planted({3600: hourly, **PROOFS}, MINUTES, START)
    assert set(got) == set(EXP["planted"]) | set(EXP["must_not_be_caught_yet"])
    for name, reason in EXP["planted"].items():
        assert any(reason in e for e in got[name]), (name, got[name])
    for name in EXP["must_not_be_caught_yet"]:
        assert got[name] == [], name


@pytest.mark.parametrize("how", P.WEAKEN)
def test_a_weakened_signer_fails_the_chain_check(how: str) -> None:
    assert chain(P.weakened(MINUTES, how))


def spread() -> list[dict[str, Any]]:
    """The frozen receipts resealed across the whole hour: as frozen they all fall in its first minute."""
    out = []
    for i, r in enumerate(RECEIPTS):
        body = {k: copy.deepcopy(v) for k, v in r.items() if k not in V.DERIVED}
        body["decided_at"]["t_us"] = (START + (i * 71 + 59) % 3600) * 1_000_000 + 5
        rid = leaf_hash(body)
        out.append(body | {"receipt_id": rid, "leaf_hash": rid, "root_ref": None})
    return out


@pytest.mark.parametrize("period", [60, 1])
def test_receipts_across_the_hour_prove_in_their_own_period(period: int) -> None:
    receipts = spread()
    closed = E.close_periods(receipts, START, 3600, period)
    proofs = [p for _, p in closed.proofs()]
    assert len({p["statement"]["start_s"] for p in proofs}) > 40
    assert not [e for p in proofs for e in V.verify_proof(p, KEY, KID, CTX, period)]
    if period == 60:
        assert len({p["period"]["index"] for p in proofs}) > 20
        moved = {**proofs[0], "statement": proofs[-1]["statement"], "signature": proofs[-1]["signature"]}
        assert "period position does not match the second" in V.verify_proof(moved, KEY, KID, CTX, 60)


def test_a_chain_continues_from_an_earlier_statement() -> None:
    receipts, mid = spread(), START + 1800
    whole = E.close_periods(receipts, START, 3600, 60).signed
    head = leaf_hash(whole[29]["statement"])
    late = [r for r in receipts if E.receipt_second(r) >= mid]
    more = E.close_periods(late, mid, 1800, 60, prev=head).signed
    assert late and more == whole[30:]
    assert not chain(more, mid, after=head)
    assert any("prev does not match" in e for e in chain(more, mid))


def test_chain_bounds_and_shape() -> None:
    assert chain([]) == ["chain is empty"]
    assert any("runs past" in e for e in chain(MINUTES, b=START + 60))
    extra = copy.deepcopy(MINUTES)
    extra[2]["statement"]["note"] = "x"
    assert any("not a period statement" in e for e in chain(extra))
    odd = copy.deepcopy(MINUTES)
    odd[2]["statement"]["start_s"] = float(odd[2]["statement"]["start_s"])
    assert any("whole numbers" in e for e in chain(odd))
    for bad in (None, 3, "x", {}):
        assert chain([*MINUTES[:-1], bad])  # type: ignore[list-item]


def test_bad_arguments_are_refused() -> None:
    for args in ((START, 3600, 3600), (START, 3600, 30), (START + 1, 60, 60), (START, 90, 60), (START, 0, 60)):
        with pytest.raises(ValueError):
            E.close_periods([], *args)
    with pytest.raises(ValueError):
        E.close_periods(RECEIPTS, START + 60, 60, 60)  # receipts outside the time covered
    with pytest.raises(ValueError):
        V.verify_proof(PROOFS[60][0], KEY, KID, CTX, 30)
    with pytest.raises(ValueError):
        V.verify_chain(MINUTES, KEY, KID, CTX, 3600, START, START + 3600)


def test_command_line(tmp_path: Path) -> None:
    def run(name: str, lines: list[Any], *args: str) -> subprocess.CompletedProcess[str]:
        f = tmp_path / name
        f.write_text("".join(json.dumps(x) + "\n" for x in lines))
        return subprocess.run([sys.executable, "-I", str(ROOT / "src" / "anumati" / "verify.py"), str(f), "--key", str(KEY_PATH), *args],
                              capture_output=True, text=True)

    span = ("--period", "60", "--chain", "--from", str(START), "--to", str(START + 3600))
    assert run("p", PROOFS[60], "--period", "60").returncode == 0
    promised_seconds = run("p1", PROOFS[60], "--period", "1")
    assert promised_seconds.returncode == 1 and "period starting" in promised_seconds.stdout
    assert run("c", MINUTES, *span).returncode == 0
    broken = run("c1", MINUTES[:9] + MINUTES[10:], *span)
    assert broken.returncode == 1 and "gap" in broken.stdout and "NOT an unbroken chain" in broken.stdout
    assert run("c2", MINUTES, "--chain").returncode == 2
