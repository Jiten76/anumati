# 0003: Frozen scenarios revision 2 (input slips found before any checker code)

Status: **DECIDED 2026-12-20. Sealed by the owner's signed tag `freeze-instruments-2026-12-20-r3`** (on `e8fff10`, good signature from the pinned trust root). That tag's history contains the revision-2 commit `96e63e7`, and its scenarios file holds all 32 revision-2 scenarios byte-for-byte unchanged, so no separate revision-2 tag was needed. The signed revision-1 tag `freeze-instruments-2026-12-20` is left untouched.

## What was wrong

An audit of the frozen scenarios, run before writing the checker, found mistakes in how five scenarios were written. The expected outcomes were right; the inputs did not test what the titles say.

| Scenario | Slip | Effect on a correct checker |
|---|---|---|
| F6, F6b, F6c | The action's own timestamp stayed at 15:00:01 while the region clock read 15:00:11 to 15:00:12.5 | Denied for `clock_skew` before revocation is even looked at. F6c expects allow, so it could never pass |
| F21 | Same slip, 29 s apart | Denied for `clock_skew` instead of `velocity` |
| F26 | The intermediary re-granted authority the human had given to the agent, not to the intermediary | The chain is broken before widening is checked |
| (gap) | No scenario had a valid intermediary chain | A checker that refused every intermediary would still pass |

## The fix

- F6, F6b, F6c, F21: the action timestamp now equals the region clock. Nothing else changes.
- F26: the human grants to `platform:inter1`, which re-grants to `agent:bot1` with an extra instrument class. Still expects `scope_widened`.
- New **P4**: the same chain with each hop narrower. Expects allow.
- **No expected outcome changed.** 32 scenarios (was 31).
- Two lint tests now fail the build if a future scenario repeats either slip, and one test requires a valid intermediary chain somewhere.

## Order of events

1. This revision, its lock and these tests are committed **before** any checker code, so git history shows the expectations came first.
2. Checker built against revision 2.
3. The owner signs `freeze-instruments-2026-12-20-r2` on the revision-2 commit.
