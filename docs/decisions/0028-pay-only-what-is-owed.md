# 0028: an agent pays only what is owed

Status: approved by the owner, 28 December 2026.

## The hole

An agent reads mail, documents and web pages, and any of them can talk it into a payment. Its
grant says who may be paid and how much in total. It does not say what is owed. So a tricked
agent can pay the right supplier twice, too much, too early, or for nothing, up to the limit
of the grant, and every receipt says `ok`. If a bank grant names no payees, anyone in the
allowed class can be paid.

No check of the agent's words can close this. The agent here is taken to be wholly in the
attacker's hands: it makes any call it can, with every grant it holds.

## What must hold, written before anything was built

| Rule | |
|---|---|
| T1 | Money goes only to the payee of a bill that was entered by somebody other than the agent. |
| T2 | Never more than the bill says. |
| T3 | One bill is paid at most once, whatever keys, regions, repeats or restarts. |
| T4 | Nothing is paid before the bill may be paid, after it runs out, or once it is withdrawn (after the 2 seconds a revocation takes). |
| T5 | The agent cannot enter or change a bill, or turn its permission into a wider one. |
| T6 | A payee the person did not sign for, a changed account included, cannot be entered as a bill. |
| T7 | The same bill entered twice is paid once, also if its number is written a little differently. A bill that only looks the same (same payee, same amount) waits until a person says it is another one. |
| T8 | The person's own limit holds over all bills together. |
| T9 | Every true bill can be paid, once, in full. |

## The idea

Nothing new in a receipt or in `check()`. The person grants to a bills desk (`platform:payables`),
not to the agent. The desk signs one grant per bill for the agent: one payee, one payment, the
bill's amount, its dates. A chain that starts with the person and narrows at every step is what
Anumati already checks. What is missing is the desk, and a way to give a running decider a new
grant: today it reads grants only when it starts.

## How it is checked

A generated agent that tries everything, with the grants as they are used today and then with
the desk. The judge holds the true bills and looks only at the money. Then real processes, and
each safeguard removed once.

## What was built

- `src/anumati/bills.py`: the desk. The books enter bills with a token the agent does not have.
- The authority hands out grants signed by others, and a decider asks for one it does not know
  before it judges the payment. It checks the signature itself.
- A decider refuses an agent's grant for bank transfers or wallet payments that lets the agent
  choose whom to pay, or pay more than once. `--allow-open-grants` turns that off. **This is the
  one change for existing users.**

## What it showed

300 simulated companies, about 42,000 calls by an agent wholly in the attacker's hands
(`make tricked-agent`):

| The agent holds | Money allowed | Of it, not owed |
|---|---|---|
| one grant that names the suppliers, as today | $329,147 | $264,055 |
| one grant without names | $353,827 | $318,701 |
| one grant for each bill | $136,570 | $0 |

The share lost depends on how the attack was written and says nothing about real attackers. That
it is zero with the desk is the point, and every true bill could still be paid.

Found on the way: the payment audit compared the amount of a venue's record with the receipt, but
not who was paid. A bank that paid another account would have passed. It now compares both.

## What stays open

- **A false bill in the books.** The desk cannot tell whether a bill is true. If the books are
  fooled, a payee the person named is paid for nothing. An account the person did not name is not.
- **Paying too little.** Closed by [decision 0031](0031-what-was-believed-unchecked.md); it was: a tricked agent can pay one cent of a bill. The bill then counts as paid,
  and a person has to enter the rest as another bill.
- **Not paying, or paying in a bad order.** Nothing here makes the agent pay.
- **Orders and card purchases.** They have no bill. A tricked agent can still place a bad order in
  a market it may trade, within its caps.
- **The desk's key and the books' token.** Whoever holds either can create bills for the payees the
  person named, up to the person's limit.
