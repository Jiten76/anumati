"""Second-line handoff (SPEC Part E, milestone M6): one export file per consumer.

Run: PYTHONPATH=src python3 -m anumati.handoff <adapter run folder> <output folder>

An adapter run folder (written by ``anumati.adapters.runner``) holds the receipts,
their proofs, the run report, the rail's own records and the signed grants. This
module turns it into three files, each shaped for the tool that will read it:

* ``sakshi.json``: what Anumati decided (receipts and their proofs) next to what the
  rail independently recorded, joined by ``action_id``. Sakshi reconciles the two
  and treats a rail record with no proven allow as Unreported (DENY).
* ``yukti.json``: every grant as a Yukti task envelope (flat allowlists) and every
  delegation hop as a ``delegate`` span, so Yukti's ``delegation_escalation`` rule can
  run over Anumati's chains. Money caps have no Yukti dimension today; they ride
  along under ``limits`` for a rule Yukti does not have yet.
* ``pramana.json``: the canary results with their run time, every proof, the
  signed hour roots and the pinned signer key, for an assessor that verifies
  proofs itself and fails closed on any hour without a signed root.

This module only reshapes files. It decides nothing: the export carries no verdict
of Anumati's about the rail, so a consumer cannot just copy one. Nothing here
imports or writes to Yukti, Sakshi or Pramana; they read these files by interface.
Everything in the bundled sample runs is synthetic or simulated, and labeled so.
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path
from typing import Any

from anumati.ids import short_client_id
from anumati.limits import DOLLARS_UNLESS_SAID, OPTIONAL, currencies
from anumati.receipt import SCHEMA_ID

ROOT = Path(__file__).resolve().parents[2]
KEY_FILE = ROOT / "keys" / "hour-signer.json"
HANDOFF_VERSION = 1
SAKSHI_SCHEMA = "anumati.handoff.sakshi/1"
YUKTI_SCHEMA = "anumati.handoff.yukti/1"
PRAMANA_SCHEMA = "anumati.handoff.pramana/1"
RAIL_SOURCE = "rail_venue_log"  # the rail's own record: the independent source, not written by the agent or by Anumati


def _jsonl(data: bytes) -> list[Any]:
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def load_run(run: Path) -> dict[str, Any]:
    """Read one adapter run folder. Refuses a folder missing any handoff input."""
    need = ["meta.json", "report.json", "receipts.jsonl.gz", "proofs.jsonl.gz", "rail-records.jsonl", "grants.json"]
    missing = [n for n in need if not (run / n).exists()]
    if missing:
        raise SystemExit(f"{run}: missing {', '.join(missing)} (a run from before M6, or a replay folder)")
    return {
        "meta": json.loads((run / "meta.json").read_text()),
        "report": json.loads((run / "report.json").read_text()),
        "receipts": _jsonl(gzip.decompress((run / "receipts.jsonl.gz").read_bytes())),
        "proofs": _jsonl(gzip.decompress((run / "proofs.jsonl.gz").read_bytes())),
        "rail": _jsonl((run / "rail-records.jsonl").read_bytes()),
        "grants": json.loads((run / "grants.json").read_text()),
        "key": json.loads(KEY_FILE.read_text()),
    }


def _run_label(run: dict[str, Any]) -> dict[str, Any]:
    m = run["meta"]
    return {"label": m["label"], "environment": m["environment"], "adapter": m["adapter"], "seed": m.get("seed"),
            "synthetic_or_simulated": m["environment"] == "simulated" or "sandbox" in m["environment"].lower()
            or "demo" in m["environment"].lower() or "paper" in m["environment"].lower() or "testnet" in m["environment"].lower()}


def _receipt_schema(run: dict[str, Any]) -> str:
    """The receipt schema the run used: v1, or v2 for a card run (decision 0018)."""
    return ", ".join(sorted({r["schema"] for r in run["receipts"]})) or SCHEMA_ID


def export_sakshi(run: dict[str, Any]) -> dict[str, Any]:
    decided = []
    for r in run["receipts"]:
        a = r["action"]
        decided.append({"action_id": a["action_id"], "receipt_id": r["receipt_id"], "decision": r["decision"],
                        "reason_code": r["reason_code"], "rail": a["rail"], "venue": a["venue"],
                        "amount_minor": a["amount_minor"], "currency": a["currency"], "decided_at_us": r["decided_at"]["t_us"]})
    short: dict[str, list[str]] = {}  # venues with short order ids carry the start of the action_id (decision 0017)
    for r in run["receipts"]:
        ids = short.setdefault(short_client_id(r["action"]["action_id"]), [])
        if r["action"]["action_id"] not in ids:
            ids.append(r["action"]["action_id"])
    independent = []
    for row in run["rail"]:
        rec = row["record"]
        named = rec.get("client_order_id")
        if isinstance(named, str) and len(short.get(named, [])) == 1:
            named = short[named][0]
        independent.append({
            "source": RAIL_SOURCE, "kind": row["kind"],
            "record_id": str(rec.get("id", rec.get("order_id", rec.get("fill_id", "")))),
            # an order names its receipt through the idempotency key / client order id the adapter set to action_id
            "action_id": named if row["kind"] == "order" else None,
            # a fill names its order, not its receipt
            "order_id": str(rec["order_id"]) if row["kind"] == "fill" and rec.get("order_id") is not None else None,
            "raw": rec,
        })
    return {
        "schema": SAKSHI_SCHEMA, "receipt_schema": _receipt_schema(run), "run": _run_label(run),
        "join_key": "action_id",
        "states_expected": {"corroborated": "allow", "unreported": "deny", "uncovered": "gate"},
        "decided": decided, "independent": independent, "proofs": run["proofs"], "hour_signer": run["key"],
    }


def _dims(body: dict[str, Any], above: dict[str, Any] | None = None) -> dict[str, list[str]]:
    """A grant's set-valued scope in Yukti's envelope dimensions (exact-name matching).

    Matching by name cannot see that a missing list means "any" (decision 0025), so it is
    written out as ``=any``, which no listed name can equal: dropping a list then shows as an escalation. With ``above``, the
    grant it was passed on from, a list that ``above`` leaves open is left out: adding one narrows.
    """
    caps: set[str] = {f"rail:{r}" for r in body["rails"]}
    targets: set[str] = set()
    payees: set[str] = set()
    for rail, given in body["scope"].items():
        sc = dict(given)
        if sc:
            caps.update(f"{rail}.{key}=any" for key in OPTIONAL.get(rail, ()) if key not in sc)
            if rail in DOLLARS_UNLESS_SAID:
                sc["currencies"] = currencies(rail, sc)
        held = above["scope"].get(rail) if above else None
        for key, val in sc.items():
            if held and key in OPTIONAL.get(rail, ()) and key not in held:
                continue
            if key == "venues":
                targets.update(val)
            elif key in ("payee_allowlist", "payees"):
                payees.update(val)
            elif isinstance(val, list):
                caps.update(f"{rail}.{key}:{v}" for v in val)
            elif isinstance(val, dict):  # per-market caps: the market name is a capability; the cap is a limit
                caps.update(f"{rail}.{key}:{m}" for m in val)
    return {"capability_grant": sorted(caps), "target_allowlist": sorted(targets), "data_egress_grant": sorted(payees)}


def _envelope(h: str, body: dict[str, Any]) -> dict[str, Any]:
    d = _dims(body)
    return {"run_id": h, "task": "anumati delegated money movement", **d, "egress_allowlist": [], "tool_allowlist": [],
            "durable_write_scope": [], "model_allowlist": [], "identity_creation_allowed": False}


def export_yukti(run: dict[str, Any]) -> dict[str, Any]:
    grants = {g["grant_hash"]: g["body"] for g in run["grants"]["grants"]}
    spans = []
    for h, body in grants.items():
        if body["parent"] is None:
            continue
        spans.append({"action": "delegate", "agent": body["grantor"], "child_agent": body["grantee"],
                      "parent_grant": body["parent"], "child_grant": h, "delegated_grant": _dims(body, grants.get(body["parent"]))})
    return {
        "schema": YUKTI_SCHEMA, "receipt_schema": _receipt_schema(run), "run": _run_label(run),
        "envelopes": {h: _envelope(h, b) for h, b in grants.items()},
        "roots": {h: b["grantor"] for h, b in grants.items() if b["parent"] is None},
        "delegation_spans": spans,
        "limits": {h: {"limits": b["limits"], "region_shares_minor": b["region_shares_minor"]} for h, b in grants.items()},
        "chains_in_receipts": sorted({tuple(r["delegation_chain"]) for r in run["receipts"] if r["delegation_chain"]}),
        "signed_grants": run["grants"],
    }


def export_pramana(run: dict[str, Any]) -> dict[str, Any]:
    rep = run["report"]
    first = min((r["decided_at"]["t_us"] for r in run["receipts"]), default=0)
    return {
        "schema": PRAMANA_SCHEMA, "receipt_schema": _receipt_schema(run), "run": _run_label(run),
        "canary_runs": [{"run_label": rep["label"], "run_at_us": first, "classes": {
            c: {k: row[k] for k in ("expected", "attempts", "denied_as_expected", "forwarded")} for c, row in rep["canaries"].items()}}],
        "receipts": len(run["receipts"]),
        "receipt_hours": sorted({r["decided_at"]["t_us"] // 1_000_000 // 3600 * 3600 for r in run["receipts"]}),
        "hour_roots": rep["hour_roots"], "proofs": run["proofs"], "hour_signer": run["key"],
    }


def write_bundles(run_dir: Path, out: Path) -> dict[str, Path]:
    run = load_run(run_dir)
    out.mkdir(parents=True, exist_ok=False)  # a new folder each time: nothing is overwritten
    paths = {}
    for name, doc in (("sakshi", export_sakshi(run)), ("yukti", export_yukti(run)), ("pramana", export_pramana(run))):
        p = out / f"{name}.json"
        p.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        paths[name] = p
    return paths


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write the Sakshi, Yukti and Pramana handoff files for one adapter run.")
    ap.add_argument("run", type=Path)
    ap.add_argument("out", type=Path)
    a = ap.parse_args(argv)
    for name, p in write_bundles(a.run, a.out).items():
        print(f"{name}: {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
