# 0024: How a grant's limits hold across regions

Status: **PROPOSED 2026-12-24.** Follows from [decision 0023](0023-second-addendum-reconciliation.md), conflict 1, which the owner confirmed. The scenarios (revision 6) and `expectations/region-limits.json` are committed before any checker change. They are sealed once the owner signs the freeze tag.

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

## What the current checker does

It fails 11 of the 80 steps, all in F39 to F45, each time by allowing what should be denied. The other 69 match, including all 51 from revision 5. A throwaway patched copy, kept outside this repository, matched all 80, so the scenarios can be met together.

## After the tag

1. Change the checker, then build the partition run and its six broken checkers.
2. Correct the review page. It must refuse a grant whose shares add up to more than its limit, and show the real totals.
3. Fix the test data that breaks the new rule: the revocation harness and one sample request give every region the full limit.
4. Tell the gateway project. Its pinned contract does not change, but the checker behind it does.
5. Run everything again and stamp the results.
