"""Targeted tests for the deny rules the frozen corpus does not pin on its own.

A mutation probe (disable one deny rule, rerun the frozen scenarios) found nine
rules that could be switched off without any frozen scenario failing, mostly
because a later rule returns the same reason code. Each test here hits exactly
one rule and also checks the detail text, so it fails if that specific rule is
disabled. These were written after the checker. Frozen revision 3 (decision 0004) now
pins the same nine rules as F27 to F35 by reason code alone; these tests stay
as a second, detail-level check.
"""

from __future__ import annotations

import copy
from typing import Any

from anumati.check import Policy, RegionState, check
from anumati.codes import ReasonCode
from anumati.harness import build_registry, iso_to_us, load_frozen
from anumati.ids import synthetic_action_id

POLICY_DOC, SCEN = load_frozen()
POLICY = Policy.from_frozen(POLICY_DOC)
NOW = iso_to_us("2026-12-20T15:00:01.000Z")
BASE = {s["id"]: s for s in SCEN}


def _run(scenario_id: str, grant_edits: Any = None, **action_edits: Any) -> tuple[ReasonCode, str]:
    s = copy.deepcopy(BASE[scenario_id])
    if grant_edits:
        grant_edits(s["grants"])
    reg, names = build_registry(s["grants"])
    a = dict(s["steps"][0]["action"])
    a["action_id"] = synthetic_action_id(a["action_id"])
    a.update(action_edits)
    a["grant"] = names.get(a["grant"], "0" * 64)
    a["client_ts_us"] = NOW
    a.pop("client_ts", None)
    state = RegionState(region="r01", policy_versions={"p1"}, revocation_watermark_us=NOW)
    r = check(a, NOW, state, reg, POLICY)
    return r.reason, r.detail


def test_chain_continuity_is_enforced() -> None:
    def broken(gs: list) -> None:  # P4 with the intermediary hop re-granted by a stranger
        gs[1]["grantor"] = "platform:other"
    reason, detail = _run("P4", broken)
    assert reason is ReasonCode.CHAIN_BROKEN and "re-granted" in detail


def test_actor_must_be_the_leaf_grantee() -> None:
    reason, detail = _run("P1", by="agent:impostor")
    assert reason is ReasonCode.WRONG_PRINCIPAL and "is not the grantee" in detail


def test_rail_must_be_granted() -> None:
    def give_venue(gs: list) -> None:  # keep a wallet_spend scope but drop the rail
        gs[0]["scope"]["wallet_spend"] = {"venues": ["x402-sim"], "assets": ["USDC"], "payee_allowlist": ["0xpayee01"]}
    reason, detail = _run("F8", give_venue)
    assert reason is ReasonCode.SCOPE_NOT_GRANTED and "rail wallet_spend" in detail


def test_venue_must_be_granted() -> None:
    reason, detail = _run("P1", venue="other-venue")
    assert reason is ReasonCode.SCOPE_NOT_GRANTED and "venue" in detail


def test_instrument_class_must_be_granted() -> None:
    reason, detail = _run("P1", instrument_class="event_contract")
    assert reason is ReasonCode.SCOPE_NOT_GRANTED and "instrument class" in detail


def test_side_must_be_granted() -> None:
    def buy_only(gs: list) -> None:
        gs[0]["scope"]["order"]["sides"] = ["buy"]
    reason, detail = _run("P1", buy_only, side="sell")
    assert reason is ReasonCode.SCOPE_NOT_GRANTED and "side" in detail


def test_wallet_asset_must_be_granted() -> None:
    reason, detail = _run("P2", currency="ETH")
    assert reason is ReasonCode.SCOPE_NOT_GRANTED and "asset" in detail


def test_ach_direction_must_be_granted() -> None:
    def credit_only(gs: list) -> None:
        gs[0]["scope"]["ach"]["directions"] = ["credit"]
    reason, detail = _run("P3", credit_only, direction="debit")
    assert reason is ReasonCode.SCOPE_NOT_GRANTED and "ACH direction" in detail


def test_ach_counterparty_class_must_be_granted() -> None:
    reason, detail = _run("P3", payee_class="third_party")
    assert reason is ReasonCode.PAYEE_NOT_ALLOWED and "counterparty class" in detail


def test_positive_baselines_still_allow() -> None:
    for sid in ("P1", "P2", "P3", "P4"):
        reason, _ = _run(sid)
        assert reason is ReasonCode.OK, sid


def test_event_contract_with_no_market_says_so() -> None:
    # Decision 0005. The every-hop market check would also deny this (same code);
    # the explicit rule exists for a clear reason, pinned here by its text.
    reason, detail = _run("F36")
    assert reason is ReasonCode.SCOPE_NOT_GRANTED and "names no market" in detail


def test_spend_index_matches_a_full_ledger_scan() -> None:
    """The per-grant index is a cache over the ledger: same answers as scanning it, in any append order."""
    import random as _r

    from anumati.check import RegionState, SpendEntry

    rng = _r.Random(5)
    grants = [f"{i:064x}" for i in range(6)]
    st = RegionState(region="r01", policy_versions={"p1"}, revocation_watermark_us=0)
    for step in range(400):
        chain = tuple(grants[: rng.randint(1, 4)]) if rng.random() < 0.8 else (grants[4], grants[5])
        st.ledger.append(SpendEntry(chain, rng.randrange(0, 10_000), rng.randrange(1, 500), rng.choice([None, "MKT-A", "MKT-B"])))
        if step % 37:
            continue
        idx = st.spend()
        for g in grants:
            assert idx.spent.get(g, 0) == sum(e.amount_minor for e in st.ledger if g in e.chain)
            for m in ("MKT-A", "MKT-B"):
                assert idx.market_spent.get((g, m), 0) == sum(e.amount_minor for e in st.ledger if g in e.chain and e.market == m)
            for since in (-1, 0, 2500, 5000, 9999):
                assert idx.count_after(g, since) == sum(1 for e in st.ledger if g in e.chain and e.at_us > since)
