# 0004: Nine deny rules are pinned by tests written after the checker

Status: **PROPOSED 2026-12-20.** For the owner to accept, or to ask for a frozen revision 3.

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
