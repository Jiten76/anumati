# 0005: An event-contract order can skip per-market caps

Status: **DECIDED 2026-12-20: option 1.** The owner chose option 1. Frozen revision 4 (F36, F37, F38, P5) is committed first, while the checker still allows F36 to F38; the checker change follows in a separate commit. Sealed once the owner signs the revision-4 tag on the revision-4 commit.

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

Options 1 and 2 need frozen revision 4 (new scenarios for the missing-market and uncapped-market cases, written before the checker change), re-lock, and an owner-signed tag. The narrowing rule already treats dropping a cap as a widening, so option 1 needs no change there.
