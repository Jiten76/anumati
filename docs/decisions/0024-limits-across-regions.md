# 0024: How a grant's limits hold across regions

Status: **DECIDED 2026-12-24.** Confirmed by the owner, and sealed by the signed tag `freeze-instruments-2026-12-24-r6` on `0d8129f`. Follows from [decision 0023](0023-second-addendum-reconciliation.md), conflict 1, which the owner confirmed. The scenarios (revision 6) and `expectations/region-limits.json` were committed before any checker change.

## The rule

A region decides without asking the others, so each may use only a part of every limit, and the parts may never add up to more than the whole.

1. **Shares may not add up to more than the grant's limit.** If they do, or if any share is negative, every action under the grant is denied, in every region.
2. **A region's part of the other limits follows its share of the money.** With 40% of the shares, it gets 40% of the payment count, 40% of each market's limit, and 40% of what may be spent at one card merchant.
3. **Parts are rounded down.** Half of 5 payments is 2 in each region, and the fifth is not used.
4. **It holds for every grant in the chain,** not only the agent's own.
5. **The reason is `region_share_exhausted`.** It comes last, after all the existing tests, so a limit broken inside one region keeps the reason it has today.

The cap on a single payment is not split. It applies to one payment, and one payment happens in one region.

## Why this way

- **Nothing signed changes shape.** Parts are worked out from fields every grant already has. The grant format, both receipt schemas, the reason codes and the gateway contract stay as they are.
- **A grant held by one region behaves exactly as before.** That is every contract grant and every earlier scenario except F9, whose outcomes also stay the same.
- **Rounding down needs no agreement between regions.** Handing out the leftover payment would need a rule about which region gets it, and a person reading the grant would have to know that rule.

## What it costs

- **Small limits do not split well.** 5 payments an hour over 12 equal regions gives each region none. Such a grant should live in one region, or have a higher count.
- **Card purchases shrink with the split.** A 100.00 cap over two equal regions allows 50.00 at one merchant in each, even as a single purchase. Otherwise the same merchant could be paid 100.00 in both.
- **An unused part stays unused.** SPEC B4 also describes moving unspent share between regions with a signed record. That is not built, and it is not part of this change.

## What the checker did before the change

It failed 11 of the 80 steps, all in F39 to F45, each time by allowing what should be denied. The other 69 matched, including all 51 from revision 5. A throwaway patched copy, kept outside this repository, matched all 80, so the scenarios can be met together.

## Settled while building

- **Narrowing still compares grants as written.** An agent may pass on a grant whose split differs from its own, so that on paper the new grant has a larger part of a count in one region. It gains nothing: every grant in the chain is held to its own parts at each decision. The rule for `scope_widened` is unchanged.
- **Rule 1 also applies to a grant held by one region.** If its share is above its limit, everything under it is now denied. Before, it could be spent up to the limit. That is the one case where a one-region grant does not behave as before.
- **A share that is not a whole number is treated like a negative one:** everything is denied.
- **The page shows the per-payment cap as the most in one go for cards,** even when the grant is split. A region's part limits one merchant in one time window. An increase in a later window can still take one authorization up to the cap.
- **An independent review found what the first version of the run missed.** Grants passed on never had a tighter market or merchant limit than the grant above, so a checker that split only the first grant's would have passed. The run now narrows them, adds card increases and agents that share a parent, and has a seventh broken checker for it.
- **The revocation run now requires some allows.** Its test grants gave every region the full limit, so under the new rule every action was denied, and "nothing allowed after a revocation" would have passed without showing anything. The grants are fixed, and a run with no allows before the effective time now fails.
- **SPEC B4 names `test_partitioned_cap_never_exceeded_under_partition`.** It exists now.

## How it is checked

`make region-limits`, part of `make verify`, spends 20,000 generated grant chains in twelve simulated regions that share nothing. One judge adds up what all regions allowed and compares it with the limits as written. The other works out each region's part from this text and looks for needless denies. Neither calls the code under test. Six checkers broken on purpose, and a seventh added after the review, must each let a written limit be passed. That run checks each grant's signature once, when the grant is made, and not at every action.
