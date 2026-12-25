# 0023: Second reconciliation with the addendum, after M15

Status: **DECIDED 2026-12-24.** The owner confirmed it as written, with every recommendation below. The details of conflict 1 are in [decision 0024](0024-limits-across-regions.md). The owner sent the addendum again with the M15 sign-off and asked for a review against it. The first reconciliation is [decision 0001](0001-addendum-reconciliation.md). As the addendum asks, conflicts are listed here before any code changes. No code was changed for this record.

## The four questions

| The addendum asks for proof that | Today |
|---|---|
| a live human delegation authorized the action | Yes, on synthetic people and simulated venues |
| it stayed inside that delegation's limits | **Only region by region. See conflict 1** |
| every hop only narrowed authority | Yes: 0 violations in 100,000 generated chains |
| a revocation reached every region in time, and nothing was allowed after it | 0 allows after the effective time in every run. The 2-second target depends on how busy the machine is |

By the addendum's own rule ("anything less is not done"), the set is not done.

## Conflicts that need the owner

**1. A limit can be exceeded by using several regions.** SPEC B4 says a grant's total limit and its number of payments are both split across regions, so that the total cannot be exceeded. `check()` does neither:

| Grant, spent in all 12 regions through the real `check()` | Written limit | Allowed |
|---|---|---|
| Full share in every region | 1,200 | 14,400 |
| Shares that add up exactly, 5 payments an hour | 5 an hour | 60 an hour |

Limits on a single market and a card merchant are counted the same way. No receipt is wrong by itself, which is why no harness noticed: no frozen grant has shares that add up to more than its limit. The M15 page shows the real total, but it does not stop anything.

Recommended: deny a grant whose shares add up to more than its limit, and give each region its own part of the payment count and of each market's limit. This needs new frozen scenarios written first, a freeze tag from the owner, and a check with the gateway project, which pins the contract.

**2. Work outside the addendum's scope.** It excludes crypto beyond the x402 testnet adapter, and portals and dashboards. M10 to M12 (settlement watcher, withdrawals, crypto spot) and M15 (review page) are built. The owner asked for each on 2026-12-22 and signed each off. Recommended: keep them as approved exceptions, all offline or on testnets, and add nothing more.

**3. A missed target does not fail the build.** The addendum says it must. Proof checking and decision latency are measured by `make bench`, outside `make verify`, and both missed their targets on the last run. `make verify` over 10 minutes is a warning in CI, by owner decision of 2026-12-22. Recommended: keep the full-scale run, and make the time limit and the bench fail once the first runs on GitHub show what is reachable.

**4. The controls are not tested "all the time".** The canaries run when someone runs `make canaries`, over one simulated hour. A class with no result in that hour does count as broken. Recommended: say so in the README now; a canary loop beside a running gateway is later work.

## Measures

| Measure | Target | Now |
|---|---|---|
| Money moved without a valid allow | 0 | Met offline: 0 |
| Canaries | 100%, 10,000 a class | Met: 510,000 of 510,000, all ten named classes among them |
| Canaries in each live sandbox | 100 a class | **Not run** |
| False denies | 0 | Met: 0 of 88,837 |
| Attenuation | 100,000 chains, 0 | Met |
| Tamper sweep | 1,000,000 | Met: 1,445,496, none survived |
| Proof size | 32 x ceil(log2 n) | Met |
| One proof checked | p99 1 ms | **Not met: 1.17 ms** on the last run, 0.31 ms on an earlier one |
| Decision latency | p99 5 ms, p99.9 20 ms | **Not met: 188.6 and 248.6 ms**, on a busy laptop, without the flush to disk |
| Throughput | published | 4,223 a second (synthetic); the 50,000 is arithmetic |
| Revocation in all regions | p99 2 s | Met when run alone: p99 1,098 ms (simulated delays). **Missed in the M15 full verify: 2,791 ms, with other steps running and the load average near 77.** The code before M15 gives the same figures as the code after it |
| Allows after revocation | 0 | Met: 0 |
| `make verify` | 10 minutes on a GitHub runner | **Not run there.** The steps take about 10 minutes side by side on the laptop, and well over 20 added up |

## Definition of done

| Item | State |
|---|---|
| M1 to M5, each with recorded runs and green CI | **Open.** Built and tested against simulated venues. No live run, no recording, nothing pushed, so CI has never run |
| `make verify` green on a clean clone | **Open.** Run only in the working folder and parts of it in copies |
| README table, one row a measure | Done |
| `docs/reperform.md`: Tier A in 10 minutes, B and C in an hour | Written, **never timed**. B and C are in the adapter pages |
| A fresh reviewer reruns Tier A from that page alone | **Open.** Reviews so far read the code |
| Terms of each environment read | **Open** for Kalshi and Alpaca: the owner's step |

## Settled without the owner

- **Pramana still has no scope model to import.** Its catalog was read again at `2f35d59`. The two controls Anumati refers to have not changed.
- **Receipt fields, encoding, the ten canary classes and the evidence arithmetic** match the addendum. Extra reason codes and `control_refs` follow decision 0001. Receipt v2 is used for cards only, and v1 is unchanged.
- **The README said decisions come "in milliseconds".** The last measured p99 does not support that, so the words are removed.
- **SPEC names 19 tests or benches that exist under other names or not at all.** `test_partitioned_cap_never_exceeded_under_partition`, for conflict 1, does not exist. The list has to be matched to real tests.

## Progress since

- **1. Limits across regions:** fixed ([decision 0024](0024-limits-across-regions.md)).
- **2. SPEC test names:** matched. Fifteen claims had no test under the name given (the count of 19 above included a few that were not claims). Twelve now have a direct test in `tests/test_spec_claims.py`. B2, B3 and the unit-economics table point to what already proved them. A test keeps the names matched.
- **3. Tier A by an outsider:** done 2026-12-24, by a session that had only `docs/reperform.md`. It failed: a fresh install brought `cryptography` 51, which the signer client did not work with, and running section 4 spoiled section 5. Both are fixed, with the page's other errors, and `constraints.txt` now fixes the versions. A second outsider, a new session on 2026-12-25 at `711ee1f`, reproduced every offline step from the page alone and could check 30 of the 45 README rows; the other 15 need a benchmark, a token, a live sandbox or a GitHub runner. `make verify` took it 16 minutes 25 seconds, not the addendum's 10. What it still found (unclear wording, and broken runs replacing the good run's log files) is fixed. Same laptop and Python both times; Linux is untested.

## Proposed order

1. Fix conflict 1, with expectations frozen first.
2. Match the SPEC's test names to real tests.
3. Rerun Tier A in a fresh clone by a session that has only `docs/reperform.md`. It needs a `pip install` in that clone.
4. The owner's steps: a first push so CI runs, then terms, accounts and the live runs.
