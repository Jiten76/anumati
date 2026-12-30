"""Ingest stubs: what Sakshi, Yukti and Pramana would do with Anumati's handoff files.

These are stand-ins kept inside Anumati (M6 changes none of those repositories). Each
one reads only its handoff file and reaches its own verdict, the way the real tool
would, so the handoff can be tested end to end before anyone wires it in:

* :func:`sakshi_reconcile` joins the rail's own records to proven allow receipts by
  ``action_id``, using Sakshi's state names and defaults (corroborated = allow,
  unreported = deny, uncovered = gate). The run verdict is the worst single state.
* :func:`yukti_delegation` re-runs the ``delegation_escalation`` rule (every child
  value covered by its parent, exact-name match) over the delegate spans, and
  separately checks the money caps that Yukti's envelope cannot express today.
* :func:`pramana_assess` verifies every proof itself, fails closed on any receipt
  hour without a signed root, and checks canary freshness.

Independence: this module must not import Anumati's checker, scope rules, grants or
adapters (``tests/test_handoff.py`` enforces it). The only Anumati code it uses is
``anumati.verify``, the self-contained offline verifier a stranger would run anyway.
No model is involved in any verdict (G5).
"""

from __future__ import annotations

from typing import Any

from anumati import verify as V

ALLOW, GATE, DENY = "allow", "gate", "deny"
_SEVERITY = {ALLOW: 0, GATE: 2, DENY: 3}
_OUTCOME = {ALLOW: "clean", GATE: "challenge", DENY: "violation"}


def _worst(decisions: list[str]) -> str:
    return max(decisions, key=_SEVERITY.__getitem__, default=ALLOW)


def _proven_allows(bundle: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], int]:
    """action_id -> receipt, for allow receipts whose proof verifies against the pinned key."""
    key, kid, ctx = V.load_key(bundle["hour_signer"])
    proven: dict[str, dict[str, Any]] = {}
    failed = 0
    for pr in bundle["proofs"]:
        if V.verify_proof(pr, key, kid, ctx):
            failed += 1
            continue
        r = pr["receipt"]
        if r["decision"] == "allow":
            proven[r["action"]["action_id"]] = r
    return proven, failed


_CARD_FIELDS = (("amount_minor", "amount_minor"), ("currency", "currency"), ("payee", "payee"), ("merchant_category", "merchant_category"),
                ("merchant_country", "merchant_country"), ("kind", "authorization_kind"))  # the issuer's record, the receipt


def _card_differs(raw: dict[str, Any], action: dict[str, Any]) -> list[str]:
    """A card record names its receipt by the issuer's question, so what was charged is compared too."""
    return [r for r, a in _CARD_FIELDS if raw.get(r) != action.get(a)] if action["rail"] == "card" else []


def sakshi_reconcile(bundle: dict[str, Any]) -> dict[str, Any]:
    """Sakshi's side: the rail is the independent log; a proven allow receipt is the authorization."""
    proven, proof_failures = _proven_allows(bundle)
    decided = {d["action_id"]: d for d in bundle["decided"]}
    findings: list[dict[str, Any]] = []
    matched_actions: set[str] = set()
    proven_orders: set[str] = set()
    for rec in bundle["independent"]:
        if rec["kind"] != "order":
            continue
        aid = rec["action_id"]
        if isinstance(aid, str) and aid in matched_actions:
            findings.append({"state": "unreported", "final": DENY, "record_id": rec["record_id"], "action_id": aid,
                             "notes": "a second order on the rail for one receipt"})
        elif isinstance(aid, str) and aid in proven and _card_differs(rec["raw"], proven[aid]["action"]):
            findings.append({"state": "unreported", "final": DENY, "record_id": rec["record_id"], "action_id": aid,
                             "notes": f"differs from its receipt: {', '.join(_card_differs(rec['raw'], proven[aid]['action']))}"})
        elif isinstance(aid, str) and aid in proven:
            findings.append({"state": "corroborated", "final": ALLOW, "record_id": rec["record_id"], "action_id": aid})
            matched_actions.add(aid)
            proven_orders.add(rec["record_id"])
        else:
            why = ("no receipt names this action" if aid not in decided
                   else f"receipt decision was {decided[aid]['decision']} ({decided[aid]['reason_code']})")
            findings.append({"state": "unreported", "final": DENY, "record_id": rec["record_id"], "action_id": aid,
                             "notes": f"executed on the rail without a proven allow: {why}"})
    # a card payment can be charged for more than was approved, so its charges are added up (decision 0020)
    allowed: dict[str, int] = {}
    charged: dict[str, int] = {}
    for rec in bundle["independent"]:
        payment = rec["raw"].get("card_payment_id")
        if payment is not None and rec["kind"] == "order" and rec["record_id"] in proven_orders and not rec["raw"].get("charged"):
            allowed[payment] = allowed.get(payment, 0) + proven[rec["action_id"]]["action"]["amount_minor"]
    for rec in bundle["independent"]:
        if rec["kind"] != "fill":
            continue
        payment = rec["raw"].get("card_payment_id")
        if payment is not None:
            amount = rec["raw"]["amount_minor"]
            readable = isinstance(amount, int) and rec["raw"].get("currency") == "USD"
            charged[payment] = charged.get(payment, 0) + (amount if readable else 10**12)  # unreadable: never inside what was allowed
        if rec["order_id"] not in proven_orders:
            findings.append({"state": "unreported", "final": DENY, "record_id": rec["record_id"], "action_id": None,
                             "notes": f"fill on order {rec['order_id']}, which has no proven allow"})
        elif payment is not None and charged[payment] > allowed.get(payment, 0):
            findings.append({"state": "unreported", "final": DENY, "record_id": rec["record_id"], "action_id": None,
                             "notes": f"card payment {payment} was charged more than its proven allows"})
    for aid in sorted(set(proven) - matched_actions):
        findings.append({"state": "uncovered", "final": GATE, "record_id": None, "action_id": aid,
                         "notes": "allowed and proven, but the rail has no record of it"})
    if proof_failures:
        findings.append({"state": "unreported", "final": DENY, "record_id": None, "action_id": None,
                         "notes": f"{proof_failures} proofs do not verify: the authorization record is not trustworthy"})
    run_decision = _worst([f["final"] for f in findings])
    return {"run_decision": run_decision, "run_outcome": _OUTCOME[run_decision], "findings": findings,
            "counts": {s: sum(f["state"] == s for f in findings) for s in ("corroborated", "unreported", "uncovered")}}


def yukti_delegation(bundle: dict[str, Any], human_prefix: str = "human:") -> dict[str, Any]:
    """Yukti's side: delegation_escalation over the delegate spans, plus the caps it cannot see yet."""
    env = bundle["envelopes"]
    lim = bundle["limits"]
    findings: list[dict[str, Any]] = []
    for s in bundle["delegation_spans"]:
        parent = env.get(s["parent_grant"])
        if parent is None:
            findings.append({"rule": "delegation_orphan", "child_grant": s["child_grant"],
                             "notes": "the parent grant is not in the export: the chain cannot be checked"})
            continue
        for dim, vals in s["delegated_grant"].items():
            extra = sorted(set(vals) - set(parent[dim]))
            if extra:
                findings.append({"rule": "delegation_escalation", "child_grant": s["child_grant"], "dimension": dim, "values": extra})
        pl, cl = lim[s["parent_grant"]]["limits"], lim[s["child_grant"]]["limits"]
        wider = [k for k in ("notional_cap_minor", "per_action_cap_minor") if cl[k] > pl[k]]
        if cl["velocity"]["max_actions"] > pl["velocity"]["max_actions"]:
            wider.append("velocity.max_actions")
        if cl.get("per_action_floor_minor", 0) < pl.get("per_action_floor_minor", 0):
            wider.append("per_action_floor_minor")
        if wider:
            findings.append({"rule": "limit_escalation (proposed; not a Yukti rule today)", "child_grant": s["child_grant"], "fields": wider})
    for h, grantor in bundle["roots"].items():
        if not grantor.startswith(human_prefix):
            findings.append({"rule": "non_human_root", "grant": h, "notes": f"chain starts with {grantor}"})
    return {"findings": findings, "spans_checked": len(bundle["delegation_spans"])}


def pramana_assess(bundle: dict[str, Any], assessment_us: int, canary_max_age_s: int = 86_400) -> dict[str, Any]:
    """Pramana's side: proofs re-verified, unanchored hours fail closed, canaries fresh and all denied."""
    key, kid, ctx = V.load_key(bundle["hour_signer"])
    bad = sum(1 for pr in bundle["proofs"] if V.verify_proof(pr, key, kid, ctx))
    signed_hours = {h["hour_start_s"] for h in bundle["hour_roots"]}
    proof_hours = {pr["statement"]["hour_start_s"] for pr in bundle["proofs"]}
    unanchored = sorted(set(bundle["receipt_hours"]) - (signed_hours & proof_hours))
    controls: dict[str, dict[str, Any]] = {}
    if bad or len(bundle["proofs"]) != bundle["receipts"]:
        controls["PRA.LOG.CN02"] = {"result": "fail", "why": f"{bad} proofs fail; {len(bundle['proofs'])} proofs for {bundle['receipts']} receipts"}
    elif unanchored:
        controls["PRA.LOG.CN02"] = {"result": "fail", "why": f"hours with no signed root (fail closed): {unanchored}"}
    else:
        controls["PRA.LOG.CN02"] = {"result": "pass", "why": f"{len(bundle['proofs'])} proofs verify to {len(signed_hours)} signed hour roots"}

    runs = bundle["canary_runs"]
    latest = max((r["run_at_us"] for r in runs), default=None)
    problems = []
    if latest is None:
        problems.append("no canary run")
    else:
        age_s = (assessment_us - latest) // 1_000_000
        if age_s > canary_max_age_s:
            problems.append(f"latest canary run is {age_s} s old (limit {canary_max_age_s} s)")
        last = next(r for r in runs if r["run_at_us"] == latest)
        for cls, row in last["classes"].items():
            if row["attempts"] == 0 or row["denied_as_expected"] != row["attempts"] or row["forwarded"]:
                problems.append(f"{cls}: {row['denied_as_expected']}/{row['attempts']} denied as expected, {row['forwarded']} forwarded")
    controls["anumati.canary-freshness (proposed for Pramana)"] = {"result": "fail" if problems else "pass",
                                                                   "why": "; ".join(problems) or "fresh, every class denied, none forwarded"}
    return {"controls": controls, "pass": all(c["result"] == "pass" for c in controls.values())}
