# 0005: An event-contract order can skip per-market caps

Status: **DECIDED 2026-12-20: option 1, with the allowlist rule.** Sealed once the owner signs the revision-5 tag on the revision-5 commit.

## The conflict

SPEC A6: an agent trading event contracts "carries a per-market exposure cap, so one runaway agent cannot pile into a single outcome."

The checker (`src/anumati/check.py`, the `over_market_cap` step) applies a cap only when the action names a market **and** that market has a cap in the grant. So:

| Order | Today |
|---|---|
| F15 as frozen: 6,000 more into MKT-A, already near its 20,000 cap | DENY `over_market_cap` |
| The same order with the `market` field left out | ALLOW |
| The same order naming a market the grant does not cap | ALLOW |

Reproduce: `tests/test_attenuation.py::test_a6_event_contract_must_name_a_capped_market` (a strict expected failure until this is decided; it starts passing, and so fails as an unexpected pass, the moment the checker is fixed).

The per-action, notional, region-share and velocity limits still bound the order, so this is not unlimited spend. It does defeat A6's purpose: concentration in one outcome.

This is not an attenuation defect. Every hop still narrows, and the 100,000-chain property suite passes. It is about what a single grant permits.

## Options

1. **Event-contract orders must name a market, and the market must carry a cap in every hop that holds `event_contract`** (the caps list becomes the list of markets the agent may trade). Missing or uncapped market: DENY `scope_not_granted`. No new reason code. **Recommended**: it is what A6 says.
2. Event-contract orders must name a market (missing: DENY `scope_not_granted`); markets without a cap stay allowed. Closes the missing-field route only.
3. Keep today's behavior and say so in the SPEC.

Options 1 and 2 need frozen revision 4 (new scenarios for the missing-market and uncapped-market cases, written before the checker change), re-lock, and an owner-signed tag.

## Outcome

**Owner chose option 1.** Frozen revision 4 (`8d3d842`) added F36 (no market), F37 (uncapped market), F38 (a market only the subagent's grant caps) and positive P5, committed while the checker still allowed F36 to F38.

**Correction found by the attenuation oracle.** This record first said option 1 "needs no change" to the narrowing rule. That was wrong. Once the caps list means "the markets this agent may trade", adding a cap for a market the parent does not cap widens (the old rule called it a narrowing), and dropping a market narrows (the old rule called it a widening). The independent semantic check (P3) flagged 1,524 such hops in 20,000 chains. Runtime never leaked: the every-hop market check refused those orders (P1 held). But the subagent's grant claimed a market the human never gave, against the subset rule (PRA.PM.CN02).

**Owner chose the allowlist rule:**

- A child may cap only markets its parent caps, at or below the parent's value. Dropping a market is a narrowing.
- Market caps apply only to event-contract orders. Otherwise, once dropping is allowed, an equity order that happens to name a market could escape a parent's cap when a grant is judged on its own.
- The every-hop market check at decision time stays, as a second layer behind the narrowing rule.

**Frozen revision 5**, committed before any signature and while the checker still failed it, supersedes revision 4. F38 now expects `scope_widened`, since the subagent's grant widens before any market check. P6 (a subagent drops a market and trades one it kept: ALLOW) and P7 (an equity order with a market field over that market's cap: ALLOW) are added. Revision 4 stays in history, unsigned and superseded.
