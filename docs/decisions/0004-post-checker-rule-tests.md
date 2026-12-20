# 0004: Nine deny rules are pinned by tests written after the checker

Status: **DECIDED 2026-12-20: option 2, frozen revision 3.** The owner chose option 2 and signed `freeze-instruments-2026-12-20-r3` on `e8fff10` (good signature from the pinned trust root).

## Finding

After the checker matched all 36 frozen steps, a mutation probe disabled each of the checker's 29 deny rules one at a time and reran the frozen scenarios. **Nine rules survived**: they could be switched off and every frozen scenario still passed. In most cases a later rule returns the same reason code, so the scenario still saw the code it expected:

- chain continuity (a hop granted by someone other than its parent's grantee)
- the actor must be the leaf grantee
- rail, venue, instrument class, side, wallet asset and ACH direction must be granted
- the ACH counterparty class must be granted

## What was done

`tests/test_check_rules.py` adds one targeted test per rule. Each also checks the deny detail text, so it fails if that specific rule is disabled even when another rule would return the same code. Rerunning the probe over the frozen scenarios plus these tests: **29 of 29 rules caught, 0 survivors.**

## The honest caveat

These ten tests were written **after** the checker, so they do not carry the "expectations came first" guarantee the frozen corpus has. Two options:

1. **Accept as is.** The rules are pinned, and the commit history shows exactly when each test was added.
2. **Frozen revision 3.** Move these nine cases into `frozen/scenarios.json` as F27 to F35, re-lock, and the owner signs a revision-3 tag. Recommended before M1 closes, so every rule is proven by a signed expectation. The permanent mutation sweep (SPEC G9) then runs in CI over the frozen corpus alone.

## Outcome (option 2)

`frozen/scenarios.json` revision 3 adds F27 to F35, inserted after F26. Each is a copy of a positive canary (P1 to P4) with one input changed so exactly one rule should fire:

| ID | Base | Change | Expected |
|---|---|---|---|
| F27 | P4 | intermediary hop issued by `platform:other` | `chain_broken` |
| F28 | P1 | submitted by `agent:impostor` | `wrong_principal` |
| F29 | P2 | grant rails reduced to `order`, wallet scope kept | `scope_not_granted` |
| F30 | P1 | venue `other-venue` | `scope_not_granted` |
| F31 | P1 | instrument class `event_contract` | `scope_not_granted` |
| F32 | P1 | grant sides `buy` only, action `sell` | `scope_not_granted` |
| F33 | P2 | currency `ETH` | `scope_not_granted` |
| F34 | P3 | grant directions `credit` only, action `debit` | `scope_not_granted` |
| F35 | P3 | counterparty class `third_party` | `payee_not_allowed` |

No earlier scenario changed; the other 32 are byte-identical to revision 2. 41 scenarios, 45 steps.

**Each new scenario pins its rule by reason code alone.** If the rule is disabled, the action is allowed, which differs from the frozen expectation. Mutation probe over the frozen corpus only (no unit tests, no detail text): **29 of 29 deny rules caught**, against 20 of 29 on revision 2.

The detail-level tests in `tests/test_check_rules.py` stay as a second check.

Honesty note: F27 to F35 were written after the checker and after the probe that found the gap. The guarantee they carry is that each is now signed and locked before the next code change, not that it came before the checker.
