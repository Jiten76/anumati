# 0025: A signed limit is enforced or refused, never ignored

Status: **DECIDED 2026-12-25, built and signed off the same day** (`0402dc5`). Confirmed by the owner, including the split of the gateway contract's grant. The owner had rejected the first wording of rule 1 as a blocker; rule 1 below is the replacement. The expected results are frozen in `frozen/scenarios.json` revision 7 and `expectations/no-silent-limits.json`, sealed by the signed tag `freeze-instruments-2026-12-25-r7` on `c2638b2`.

## What is wrong

`check()` reads the rules it knows and ignores the rest. A person can sign "bank transfers only to the electricity company" and the checker pays anyone in the allowed class. Tested against the real checker on 2026-12-25, each of these was allowed and its receipt sealed: a payee list on ACH, a stock list, a daily or per-payee cap, a cap on one stock, any currency on orders and ACH, a list written as plain text (parts of the text match), and a velocity window of zero or fewer seconds (no velocity limit at all). An unknown kind of payment and a negative amount are allowed by `check()` too and stopped only when the receipt is sealed.

The approval page refuses nearly all of these grants, but a grant signed another way never meets the page. No frozen scenario, canary or generated chain covered it: they test that known rules hold, not that unknown ones are noticed.

## Why not simply deny everything unknown

That was the first proposal. It puts the cost on the wrong moment and on good payments: an agent is stopped in the middle of its work for a mistake made at signing, and one odd rule for bank transfers would stop its stock orders as well. As worded it would also have blocked the only grant in the gateway contract, which holds event-market caps beside ordinary stock orders. And zero amounts are real (some card checks are for zero), so they must not be refused as malformed.

## The rules

1. **A limit is checked once, when the grant is signed or loaded, not discovered at payment time.**
   - A grant with a limit nobody enforces, or a value that cannot be read, is refused there, with a plain message naming the limit and what to use instead. The person fixes it before any agent depends on it.
   - A grant that was accepted is never stopped later for this reason, so legitimate payments see no new denials.
   - `check()` keeps the same test as a backstop for a grant that got in another way. It denies only the kind of payment the unread limit is about; the grant's other kinds of payment carry on. An unread limit in `limits` is about all of them.
   - Market caps beside stock orders stay valid: they are enforced for the event contracts they are about.
   - Zero amounts stay allowed. A negative or non-whole amount is not a payment: it is refused as a malformed call, before any decision, as a malformed `action_id` is today.
2. **Money is counted in one currency.** Orders and bank transfers take a `currencies` list, as cards do; without one it is US dollars, so today's grants keep working. A payment in another currency is denied. Amounts in different units never share one limit.
3. **Limits people expect are enforced.** ACH takes a `payee_allowlist`. Orders take a list of the instruments that may be traded. Both are optional: without them a grant means what it means today. With them, an agent passing the grant on can shorten the list, not drop it.
4. **A test invents limits.** Generated grants get unknown limits at every level and must be refused at signing; put past signing, they must be denied for that kind of payment and allowed for the others.
5. **An independent reviewer tries to break it** before sign-off.

## What it must cost: nothing for legitimate use

These are pass conditions, frozen before the code:

- 0 false denies in the 88,837 legitimate actions, as now.
- All 80 frozen steps keep their outcome, and valid grants of every adapter load unchanged.
- The refusal message names the limit, for every case in rule 4.

## The gateway contract changes

Rule 2 conflicts with the gateway contract: its single grant covers USDC and dollars under one limit. Keeping units apart means splitting that grant in two, which changes the contract file and its hash, so the gateway must re-pin. The receipt formats do not change. The alternative, leaving mixed grants valid, would keep the hole; the owner chose the split.

## What the checker did with the frozen steps before the change

It failed 22 of the 118 steps, all of them new. In 20 it allowed what must be denied. In the other two (P11) it denied what should be allowed: an agent that added a stricter list than the grant above it was told it widened. All 80 steps of revision 6 matched. A throwaway patched copy, kept outside this repository, matched all 118, so the expected results do not contradict each other.

## Details fixed with the expected results

- No reason code is added, because the receipt formats are frozen. An unread limit, a currency or an instrument that is not granted is `scope_not_granted`; a bank payee who is not listed is `payee_not_allowed`; dropping a list is `scope_widened`.
- The instrument is the action's `market` field, where the adapters already put the symbol ([decision 0008](0008-alpaca-order-mapping.md)). The rule is named `instruments`.
- Every hop is read. An agent cannot get rid of an unread limit by leaving it out of the grant it passes on.
- A grant that also names an unknown kind of payment is refused at signing; if one gets in another way, the kinds that are understood carry on (P13).
- Market caps in a grant that does not cover event contracts are refused at signing, because nothing enforces them there.

## As built

- `src/anumati/limits.py` is the one test. Signing (`sign_grant`), loading (`Registry.add`), the approval page and `check()` all use it, so they cannot disagree.
- `make silent-limits`, part of `make verify`, generates 20,000 grant chains, puts an invented limit into each, and runs the written cases and the eight broken checkers. What should happen is worked out from where the limit was put, not by asking `limits.py`.
- The 100,000 generated chains of `make attenuation` now also vary the currency, the payee list and the instrument list, with two more kinds of widening.
- A child grant that leaves out `currencies` under a euro grant would mean dollars, so it counts as a widening.
- In a batch, a malformed call is refused before any call in the batch is decided.

**After an independent review (2026-12-25).** A reviewer who had not written the change tried to break it: about 302,000 payments under 4,800 random grant chains, compared with their own rules written from this text, gave no wrong allow. These points were found and fixed:

- What a caller sends is not ignored either. A payment with a field the receipt would not hold, a missing required field, or a value of the wrong type is refused as a malformed call. Before, an unknown field was dropped without a word, and a list sent as `market` stopped the region for everybody.
- A grant or a call that a region will not take no longer stops the region. It is reported, and the page says so at the top.
- An invented limit at the top of a grant, beside `rails` and `scope`, is named in the refusal. The generated test now puts limits there too, and also lengthens lists.
- The advice in a refusal names only rules that kind of payment has.
- A grant is read again on loading, in case its body was edited after it was made.
- The page shows 0 where a rule lets nothing through, "No list: any is allowed" where there is no list, and "and any merchant in" beside a card payee list that is not the whole answer.

Known, and not changed:

- A card grant may list payees and also allow any merchant in every category it lists. The payee list then narrows nothing. [Decision 0020](0020-card-authorizations.md) allows that on purpose, so refusing it was a decision for the owner, who decided to: [decision 0026](0026-card-payee-list.md).
- The kind of instrument is the caller's word. An event contract sent as `us_equity` is not held to its market cap, so a caller must take the kind from the venue, as the Kalshi adapter does.
- A log written under a grant that is now refused cannot be reopened ([durability](../durability.md)).
- The receipts, their schemas and the reason codes did not change. The gateway contract did: its 17 cases keep their action id, decision and reason, and its grant is split by currency.
- The export for Yukti marks a missing optional list as `=any`, because Yukti compares names and could not otherwise see that a list was dropped.
