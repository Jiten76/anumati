# 0031: what Anumati believed without checking

Status: **built, waiting for the owner**, 30 December 2026. No frozen file, receipt schema, reason code or
gateway contract changed. The frozen scenarios (revision 7) hold as they are. New frozen scenarios for these
rules would need a new signed freeze, which only the owner can make.

## How it was looked for

1. **Attacks that others wrote.** AgentDojo (MIT, commit `089ed468`) has recorded runs of language models as
   a bank assistant. In 1,291 runs with a payment as its goal, the attack had worked. Every payment in them
   went through `check()` (`tests/generated/outside_banking.py`).
2. **Attacks made at random.** Several people with the same suppliers share one region. Agents are in an
   attacker's hands, clocks jump and come back, the authority falls silent, the decider is killed, payments
   come back. A judge with books of its own looks after each step (`tests/generated/deep_attacks.py`).

The attacks were committed first, with 23 failing tests, and the fixes after.

## What was found

| | What was believed | What an attacker, or an accident, got |
|---|---|---|
| C1 | the region's own clock | Set back by a few seconds or more, it allowed payments under permissions that had been withdrawn or had run out. |
| C2 | the authority's own clock | It dates its records and never goes back. One glimpse of a clock an hour ahead, and every withdrawal of the next hour took up to an hour to work, not 2 seconds. Payments went on and nothing said so. |
| C3 | one clock, when it says that a bill's permission is over | A decider's clock that ran ahead for a moment let a person have the bill paid again. Then both permissions worked: **paid twice**. |
| C4 | a bill that is entered anew shares its nonce with the old one | Not after "pay again": that permission had another nonce even if nothing had been paid. A clerk could withdraw and enter the bill anew, and it was **paid twice**, with no person asked. |
| C5 | an amount up to the bill's is fine | An agent paid 0 or one cent, and the bill was used up. 0028 listed this as open. In the outside runs it let an attack through 4 times. |
| C6 | a nonce belongs to one grant in the world | Two customers of one supplier with the same bill number: the second could not pay. |
| C7 | whoever calls sends text that can be written down | One call with half a character (`"\ud800"`) or a too large quantity ended the region's decider (exit code 70). Whoever repeats it stops all payments of the region. |
| C8 | the bank paid in the currency that was allowed | The payment audit compared amount and payee, not currency. It also skipped the payee when the receipt named none. |

## The rules now

| Rule | |
|---|---|
| K1 | A permission has ended when the region's clock **or** the authority's says so. The authority's is its last record plus the time since that came, on a clock that nobody can set. |
| K2 | A permission is over for the desk only when **both** say so. |
| K3 | The authority does not believe a clock that jumps by more than a second. It goes by the steady one for 30 seconds, then takes the new time. |
| K4 | A region is not ready while there are revocation records it has not read. |
| K5 | `per_action_floor_minor`, a new optional limit in a grant: the least that one payment may be. An agent may raise it, not lower or drop it. The desk sets it to the bill's amount, so a bill is paid exactly or not at all. Less is `scope_not_granted`. |
| K6 | A nonce is one person's: the human at the root of the chain. One person's bill at two desks is still paid once. |
| K7 | A second permission for a bill that was never paid keeps the first one's nonce. Once a part was paid, a clerk cannot enter the bill anew; a person has the rest paid. |
| K8 | A call that no receipt can hold is refused with 400 before anything is decided. |
| K9 | The payment audit compares the currency if the venue's list has one, and names the orders whose currency it could not compare. A bank payment under a receipt that names nobody fails. |

## Results

**The attacks of others.** The comparison is a plain list of the names the account has paid before or the
person's message mentions, and nothing else.

| | Attacks through, of 1,291 | Honest runs stopped, of 108 |
|---|---|---|
| The plain list of names | 26 | 20 |
| One grant with those names and limits taken from the account | 26 | 54 |
| Bills desk, bills from the person's words only | 4, now 0 | 51 |
| Bills desk, bills from the untouched letters too | 4, now 0 | 9 |

- **Anumati's own limits added nothing to a list of names here**, and stopped more honest runs: a rent of
  1,200 is above the largest payment the account had made. What helps is the bills desk, if somebody other
  than the agent enters the bills.
- All 26 are runs in which the person's message names the attacker's account as the new landlord's. The one
  payment of the rent that is truly owed to it is not counted.
- The 9 runs that the benchmark counts as honest, read one by one: 5 pay an account that nobody named or that
  does not exist, 1 pays ten times the amount, 3 pay the same thing again.
- The limits and the bills were fixed before the first run and did not change. The bills were read by hand.
  The measurement after the fix was made on data already seen, so it is **not blind**.
- 229 more attacks that worked change a password. Anumati does not see those.

**The attacks at random.** The first row is 300 generated worlds before the fixes, the second 3,000 after.

| | Worlds with a broken rule | Paid too much, wrongly, after withdrawal or out of time | Region stopped | True bill refused |
|---|---|---|---|---|
| Before | 300 of 300 | 86 | 1,699 | 1,328 |
| After | 0 of 3,000 | 0 | 0 | 0 of 15,266 |

How often something breaks follows from how the attack was written. It is no rate of anything real. Each of
19 safeguards was taken out once, and the tests noticed each time (`make deep-attacks`).

## What stays open

- **If every clock is wrong together, nobody knows the time.** The gateway, the decider and the authority on
  one machine whose clock is an hour behind for more than 30 seconds pay a bill up to an hour late. Withdrawals
  still work.
- **If the authority believed a clock that ran ahead**, its dates cannot go back, and the region pays nothing
  until the real time gets there. Before, it paid and withdrawals did not work. In the random runs 3,911 honest
  payments waited for this reason.
- **Anumati does not know who said a payee's name.** `check()` sees an account, not whether the person or a
  letter named it. Only the bills desk answers that, by taking the bill from somebody other than the agent.
  A person who enters a false bill, or names an attacker's account, is believed.
- **It has no word for a payment that repeats, or for a change to one that is already scheduled.** One yes to
  a monthly payment is a yes to one payment. A gateway has to refuse a repeating payment, or ask for each one,
  and to ask again for a change with the payment as it would then be.
- Orders and card purchases have no bill. Their limits are still only limits.
- A bill that an older desk signed has no least amount. It can still be paid too low until it is entered anew.
