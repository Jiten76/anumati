# 0025: A signed limit is enforced or refused, never ignored

Status: **proposed**, 2026-12-25. Nothing is built. The owner agreed to rules 2 to 5 and rejected the first wording of rule 1 as a blocker; rule 1 below is the replacement and needs confirming.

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

## One conflict to settle

Rule 2 conflicts with the gateway contract: its single grant covers USDC and dollars under one limit. Keeping units apart means splitting that grant in two, which changes the contract file and its hash, so the gateway must re-pin. The receipt formats do not change. The alternative, leaving mixed grants valid, keeps the hole.

## Until this is built

No publishing and no live runs.
