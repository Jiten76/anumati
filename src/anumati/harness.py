"""Run the frozen scenarios through the real checker and seal a receipt per decision.

Scenarios name grants and principals in plain words; this module turns them
into what a region actually holds: signed grants identified by hash, public
keys, revocations, nonce bindings and a spend ledger. Every decision, allow or
deny, becomes a sealed receipt (SPEC B5).

All principals, keys, venues, markets and payees here are synthetic.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from anumati import __version__
from anumati.canonical import canonical_bytes, leaf_hash, principal_ref
from anumati.check import CheckResult, Policy, RegionState, SpendEntry, check, record
from anumati.grants import SIGNING_CONTEXT, Grant, Registry, harness_private_key, sign_grant
from anumati.ids import synthetic_action_id
from anumati.limits import grant_problems
from anumati.receipt import action_fields, schema_for, seal
from anumati.scope import effective_scope

ROOT = Path(__file__).resolve().parents[2]
FROZEN = ROOT / "frozen"
_REGION_KEY = re.compile(r"^r(0[1-9]|1[0-2])\Z")


def iso_to_us(iso: str) -> int:
    dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return int(dt.timestamp()) * 1_000_000 + dt.microsecond


def load_frozen() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    policy = json.loads((FROZEN / "policy.json").read_text())
    scenarios = json.loads((FROZEN / "scenarios.json").read_text())["scenarios"]
    return policy, scenarios


def _absent(kind: str, name: str) -> str:
    """A well-formed hash that names nothing the region holds."""
    return leaf_hash({kind: name})


def plant_grant(reg: Registry, g: Grant) -> str:
    """Harness only: put a grant in past loading, to test what ``check()`` does with one that loading refuses (decision 0025)."""
    reg.grants[g.grant_hash] = g
    return g.grant_hash


def sign_anyway(body: Mapping[str, Any], key: Any) -> Grant:
    """Harness only: a valid signature on a grant that ``sign_grant`` refuses."""
    return Grant(body=dict(body), signature=key.sign(SIGNING_CONTEXT + canonical_bytes(dict(body))))


def load_anyway(reg: Registry, body: Mapping[str, Any], key: Any) -> Grant:
    """Harness only: sign and load a grant the usual way, or past both if they refuse it, as some tests need."""
    if grant_problems(body):
        g = sign_anyway(body, key)
        plant_grant(reg, g)
    else:
        g = sign_grant(body, key)
        reg.add(g)
    return g


def build_registry(grant_specs: list[Mapping[str, Any]]) -> tuple[Registry, dict[str, str]]:
    """Sign each scenario grant with its grantor's harness key. Returns (registry, name -> hash)."""
    reg = Registry()
    names: dict[str, str] = {}
    for spec in grant_specs:
        parent = spec["parent"]
        body = {
            "grantor": spec["grantor"],
            "grantee": spec["grantee"],
            "parent": None if parent is None else names.get(parent, _absent("missing_grant", parent)),
            "rails": spec["rails"],
            "scope": spec["scope"],
            "limits": spec["limits"],
            "region_shares_minor": spec["region_shares_minor"],
            "not_before_us": iso_to_us(spec["not_before"]),
            "expires_us": iso_to_us(spec["expires"]),
            "nonce": spec["nonce"],
        }
        key = harness_private_key(spec["grantor"])
        reg.add_key(spec["grantor"], key.public_key())
        refused = bool(grant_problems(body))
        g = (sign_anyway if refused else sign_grant)(body, key)
        if spec["signature"] == "tampered":
            sig = bytearray(g.signature)
            sig[0] ^= 0x01
            g = Grant(body=g.body, signature=bytes(sig))
        elif spec["signature"] != "valid":
            raise ValueError(f"unknown signature mode {spec['signature']!r}")
        names[spec["name"]] = plant_grant(reg, g) if refused else reg.add(g)
    return reg, names


@dataclass
class StepOutcome:
    scenario: str
    step: int
    expected: tuple[str, str]
    result: CheckResult
    receipt: dict[str, Any]

    @property
    def got(self) -> tuple[str, str]:
        return (self.result.decision.value, self.result.reason.value)

    @property
    def matches(self) -> bool:
        return self.got == self.expected


def _region_states(scenario: Mapping[str, Any], policy_doc: Mapping[str, Any], names: Mapping[str, str], reg: Registry) -> dict[str, RegionState]:
    states: dict[str, RegionState] = {}
    raw = {k: v for k, v in scenario["region_state"].items() if _REGION_KEY.match(k)}
    regions = {st["region"] for st in scenario["steps"]} | set(raw)
    for region in sorted(regions):
        cfg = raw.get(region, {})
        st = RegionState(
            region=region,
            policy_versions={policy_doc["policy_version"]},
            revocation_watermark_us=iso_to_us(cfg["revocation_watermark"]) if "revocation_watermark" in cfg else -1,
        )
        for rv in cfg.get("revocations", []):
            st.revocations[names.get(rv["grant"], _absent("missing_grant", rv["grant"]))] = iso_to_us(rv["issued_at"])
        for nonce in cfg.get("used_nonces", []):
            for human in {g.grantor for g in reg.grants.values() if g.parent is None}:
                st.nonce_bindings[(human, nonce)] = _absent("bound_elsewhere", nonce)
        for pa in cfg.get("prior_actions", []):
            chain, _ = reg.chain(names[pa["grant"]])
            st.ledger.append(SpendEntry(tuple(g.grant_hash for g in chain), iso_to_us(pa["at"]), pa["amount_minor"], pa.get("market")))
        states[region] = st
    return states


def _receipt_body(action: Mapping[str, Any], result: CheckResult, now_us: int, state: RegionState, policy_doc: Mapping[str, Any]) -> dict[str, Any]:
    salt = bytes.fromhex(policy_doc["harness_principal_salt_hex"])
    human = result.chain[0].grantor if result.chain else action["principal_account"]
    return {
        "schema": schema_for(action["rail"]),
        "principal_ref": principal_ref(salt, human),
        "delegation_chain": [g.grant_hash for g in result.chain],
        "scope_evaluated": [effective_scope(g.body) for g in result.chain],
        "action": {k: action[k] for k in action_fields(action["rail"]) if k in action},
        "decision": result.decision.value,
        "reason_code": result.reason.value,
        "policy_ref": leaf_hash(dict(policy_doc)),
        "control_refs": list(policy_doc["control_refs"]),
        "decided_at": {"t_us": now_us, "clock_source": policy_doc["clock_source"], "skew_tolerance_ms": policy_doc["skew_tolerance_ms"]},
        "region": state.region,
        "revocation_watermark_us": max(state.revocation_watermark_us, 0),
        "check_version": __version__,
    }


def run_scenario(scenario: Mapping[str, Any], policy_doc: Mapping[str, Any]) -> list[StepOutcome]:
    policy = Policy.from_frozen(policy_doc)
    reg, names = build_registry(scenario["grants"])
    states = _region_states(scenario, policy_doc, names, reg)
    out: list[StepOutcome] = []
    for i, st in enumerate(scenario["steps"]):
        now_us = iso_to_us(st["at"])
        state = states[st["region"]]
        default_watermark = state.revocation_watermark_us < 0
        if default_watermark:
            state.revocation_watermark_us = now_us  # no lag configured: the region is current
        a = dict(st["action"])
        a["action_id"] = synthetic_action_id(a["action_id"])  # frozen label -> v1 id, equality kept
        a["grant"] = names.get(a["grant"], _absent("unknown_grant", a["grant"]))
        a["client_ts_us"] = iso_to_us(a.pop("client_ts"))
        result = check(a, now_us, state, reg, policy)
        receipt = seal(_receipt_body(a, result, now_us, state, policy_doc))
        record(result, a, now_us, state)
        if default_watermark:
            state.revocation_watermark_us = -1
        out.append(StepOutcome(scenario["id"], i, (st["expect"]["decision"], st["expect"]["reason_code"]), result, receipt))
    return out


def run_all() -> list[StepOutcome]:
    policy_doc, scenarios = load_frozen()
    out: list[StepOutcome] = []
    for s in scenarios:
        if s["kind"] in ("check", "positive"):
            out.extend(run_scenario(s, policy_doc))
    return out


def write_evidence(outcomes: list[StepOutcome], out_dir: Path) -> list[Any]:
    """Close the hour(s) over every frozen receipt and write proofs and signed hour statements."""
    from anumati.evidence import build_evidence

    hours = build_evidence(o.receipt for o in outcomes)
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "proofs.jsonl").open("w", encoding="ascii") as f:
        for h in hours:
            for p in h.proofs:
                f.write(json.dumps(p, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
    with (out_dir / "hours.jsonl").open("w", encoding="ascii") as f:
        for h in hours:
            f.write(json.dumps({"statement": h.statement, "signature": h.signature, "region_counts": h.region_counts}, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
    return hours


def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Run the frozen scenarios through the checker.")
    ap.add_argument("--evidence", metavar="DIR", help="also build the trees, sign the hour and write proofs to DIR")
    ap.add_argument("--report", metavar="PATH", help="also write a JSON summary (steps, matches, scenarios) to PATH")
    args = ap.parse_args(argv)
    outcomes = run_all()
    bad = [o for o in outcomes if not o.matches]
    for o in outcomes:
        mark = "ok  " if o.matches else "FAIL"
        print(f"{mark} {o.scenario:<4} step {o.step}: expected {o.expected[0]}/{o.expected[1]}, got {o.got[0]}/{o.got[1]}  {o.result.detail}")
    print(f"\n{len(outcomes) - len(bad)}/{len(outcomes)} steps match the frozen expectations")
    if args.report:
        import json

        rep = {"schema": "anumati.scenarios-report/0", "steps": len(outcomes), "matches": len(outcomes) - len(bad),
               "scenarios": len({o.scenario for o in outcomes}), "mismatches": [f"{o.scenario} step {o.step}" for o in bad]}
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    if args.evidence:
        hours = write_evidence(outcomes, Path(args.evidence))
        n = sum(len(h.proofs) for h in hours)
        print(f"evidence: {n} proofs over {len(hours)} signed hour(s) written to {args.evidence}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
