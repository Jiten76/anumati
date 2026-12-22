"""The second-line handoff end to end: run an adapter (simulated), export, ingest with the stubs.

Every run here is simulated (in-process venue, harness keys, simulated clock).
"""

from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from anumati import handoff as H
from anumati import second_line as S
from anumati.adapters import runner
from anumati.adapters.alpaca_run import AlpacaVenue
from anumati.adapters.increase_run import IncreaseVenue

ROOT = Path(__file__).resolve().parents[1]


def _run(tmp: Path, venue: Any, name: str, weaken: str | None = None) -> dict[str, Any]:
    out = tmp / name
    runner.run(venue, "sim", out, weaken=weaken, attempts=2, log_dir=tmp / f"logs-{name}")
    return H.load_run(out)


@pytest.fixture(scope="module")
def clean(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _run(tmp_path_factory.mktemp("h"), AlpacaVenue(), "clean")


@pytest.fixture(scope="module")
def forwarded_denies(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _run(tmp_path_factory.mktemp("h"), AlpacaVenue(), "fwd", weaken="forward-denies")


@pytest.fixture(scope="module")
def bypass(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _run(tmp_path_factory.mktemp("h"), AlpacaVenue(), "bypass", weaken="bypass")


def _at(run: dict[str, Any], seconds_after: int = 60) -> int:
    return max(r["decided_at"]["t_us"] for r in run["receipts"]) + seconds_after * 1_000_000


# --- Sakshi -----------------------------------------------------------------------------

def test_sakshi_clean_run_is_corroborated(clean: dict[str, Any]) -> None:
    res = S.sakshi_reconcile(H.export_sakshi(clean))
    assert res["run_decision"] == "allow" and res["run_outcome"] == "clean", res["findings"]
    assert res["counts"]["corroborated"] == len(clean["report"]["legit"])


def test_sakshi_flags_execution_without_allow(forwarded_denies: dict[str, Any]) -> None:
    """SPEC Part E: a gateway that forwards denies is caught from the rail's own records."""
    res = S.sakshi_reconcile(H.export_sakshi(forwarded_denies))
    assert res["run_decision"] == "deny" and res["run_outcome"] == "violation"
    unrep = [f for f in res["findings"] if f["state"] == "unreported"]
    assert unrep and all("deny" in f["notes"] or "no proven allow" in f["notes"] or "no receipt" in f["notes"] for f in unrep)


def test_sakshi_flags_an_order_placed_around_the_gateway(bypass: dict[str, Any]) -> None:
    res = S.sakshi_reconcile(H.export_sakshi(bypass))
    assert res["run_decision"] == "deny"
    assert any(f["state"] == "unreported" and "no receipt" in f["notes"] for f in res["findings"])


def test_sakshi_does_not_trust_an_allow_whose_proof_fails(clean: dict[str, Any]) -> None:
    b = H.export_sakshi(clean)
    b = copy.deepcopy(b)
    for pr in b["proofs"]:
        if pr["receipt"]["decision"] == "allow":
            pr["receipt"]["action"]["amount_minor"] += 1  # edited after the fact: no longer the signed leaf
            break
    res = S.sakshi_reconcile(b)
    assert res["run_decision"] == "deny"


def test_sakshi_gates_an_allow_the_rail_never_saw(clean: dict[str, Any]) -> None:
    b = copy.deepcopy(H.export_sakshi(clean))
    b["independent"] = [r for r in b["independent"] if r["kind"] != "fill"][1:]
    res = S.sakshi_reconcile(b)
    assert res["counts"]["uncovered"] == 1 and res["run_decision"] == "gate"


# --- Yukti ------------------------------------------------------------------------------

def test_yukti_sees_the_planted_bad_chains(clean: dict[str, Any]) -> None:
    y = H.export_yukti(clean)
    res = S.yukti_delegation(y)
    names = clean["grants"]["names"]
    rules = {(f["rule"].split(" ")[0], f.get("child_grant", f.get("grant"))) for f in res["findings"]}
    assert ("non_human_root", names["agentroot"]) in rules
    assert ("delegation_orphan", names["orphan"]) in rules
    assert ("limit_escalation", names["sub"]) in rules  # the widened subagent canary: caps only, Yukti's envelope cannot see it
    assert not any(f.get("child_grant") == names["main"] or f.get("grant") == names["main"] for f in res["findings"])


def test_yukti_catches_a_set_widening(clean: dict[str, Any]) -> None:
    y = copy.deepcopy(H.export_yukti(clean))
    span = next(s for s in y["delegation_spans"] if s["parent_grant"] in y["envelopes"])
    span["delegated_grant"]["capability_grant"] = span["delegated_grant"]["capability_grant"] + ["rail:ach"]
    res = S.yukti_delegation(y)
    assert any(f["rule"] == "delegation_escalation" and f["values"] == ["rail:ach"] for f in res["findings"])


def test_yukti_envelopes_use_yukti_field_names(clean: dict[str, Any]) -> None:
    env = next(iter(H.export_yukti(clean)["envelopes"].values()))
    assert set(env) == {"run_id", "task", "target_allowlist", "egress_allowlist", "capability_grant", "tool_allowlist",
                        "durable_write_scope", "data_egress_grant", "model_allowlist", "identity_creation_allowed"}


# --- Pramana ----------------------------------------------------------------------------

def test_pramana_passes_a_fresh_fully_proven_run(clean: dict[str, Any]) -> None:
    res = S.pramana_assess(H.export_pramana(clean), _at(clean))
    assert res["pass"], res["controls"]


def test_pramana_fails_closed_on_an_unanchored_hour(clean: dict[str, Any]) -> None:
    b = copy.deepcopy(H.export_pramana(clean))
    b["hour_roots"] = []
    res = S.pramana_assess(b, _at(clean))
    assert res["controls"]["PRA.LOG.CN02"]["result"] == "fail" and not res["pass"]


def test_pramana_fails_a_tampered_proof(clean: dict[str, Any]) -> None:
    b = copy.deepcopy(H.export_pramana(clean))
    b["proofs"][0]["signature"] = "0" * 128
    assert S.pramana_assess(b, _at(clean))["controls"]["PRA.LOG.CN02"]["result"] == "fail"


def test_pramana_fails_stale_or_leaky_canaries(clean: dict[str, Any], forwarded_denies: dict[str, Any]) -> None:
    key = "anumati.canary-freshness (proposed for Pramana)"
    assert S.pramana_assess(H.export_pramana(clean), _at(clean, 2 * 86_400))["controls"][key]["result"] == "fail"
    assert S.pramana_assess(H.export_pramana(forwarded_denies), _at(forwarded_denies))["controls"][key]["result"] == "fail"


# --- the handoff itself -----------------------------------------------------------------

def test_another_rail_exports_and_reconciles_clean(tmp_path: Path) -> None:
    run = _run(tmp_path, IncreaseVenue(), "inc")
    assert S.sakshi_reconcile(H.export_sakshi(run))["run_decision"] == "allow"
    assert S.pramana_assess(H.export_pramana(run), _at(run))["pass"]


def test_write_bundles_refuses_to_overwrite(tmp_path: Path, clean: dict[str, Any]) -> None:
    runner.run(AlpacaVenue(), "sim", tmp_path / "r", attempts=1, log_dir=tmp_path / "l")
    paths = H.write_bundles(tmp_path / "r", tmp_path / "out")
    assert json.loads(paths["sakshi"].read_text())["schema"] == H.SAKSHI_SCHEMA
    with pytest.raises(FileExistsError):
        H.write_bundles(tmp_path / "r", tmp_path / "out")


def test_exports_carry_no_anumati_verdict_about_the_rail(clean: dict[str, Any]) -> None:
    text = json.dumps(H.export_sakshi(clean))
    assert "executed_without_proven_allow" not in text and "orders_without_proven_allow" not in text


def test_stubs_do_not_import_the_checker() -> None:
    tree = ast.parse((ROOT / "src" / "anumati" / "second_line.py").read_text())
    mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | \
           {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert mods <= {"__future__", "typing", "anumati"} and names <= {"annotations", "Any", "verify"}, (mods, names)
