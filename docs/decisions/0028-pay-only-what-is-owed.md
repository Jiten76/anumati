# 0028: an agent pays only what is owed

Status: proposed, 28 December 2026. Waiting for the owner's sign-off.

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
