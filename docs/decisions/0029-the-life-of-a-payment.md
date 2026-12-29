# 0029: a payment is followed until it is finished

Status: proposed, 28 December 2026. Waiting for the owner's sign-off.

## The hole

Anumati says yes, and never looks again. What happens next is part of the payment too:

- the gateway dies between the yes and the sending: nothing was paid, and the bill counts as paid;
- the bank takes the payment and its answer is lost: nobody knows;
- the bank returns the money days later, all or part of it: the bill counts as paid;
- the bank cancels it, or pays only a part;
- somebody looks, finds nothing, pays again, and then the first one arrives after all.

The audit after a run compares orders with receipts once. It does not know any of these states.

## What must hold, written before anything was built

| Rule | |
|---|---|
| V1 | A bill never has more than its amount paid out, less what came back, at any moment. |
| V2 | "The bank does not know it" is no proof that nothing was paid. Nothing is paid again on that ground. |
| V3 | A payment that was approved and may not have left can be finished by asking again with the same key. It is paid once, however often it is asked. |
| V4 | Asking again pays nothing once the permission was withdrawn or ran out. |
| V5 | What failed, was cancelled or came back can be paid again: only that amount, only when the bank's own record says that it is final, and only when a person says so. |
| V6 | The agent's word changes no payment's state. |
| V7 | A payment that is not finished in time is named. None stays open in silence. |
| V8 | A contradiction is named: paid twice, another payee, more than allowed, money that moves after the end, a return that is taken back. |
| V9 | At the end every true bill is paid in full, or it is named with what is missing. |

## What is assumed of the bank

Payments with the same id are one payment, for a time the bank states. Without that promise no
payment is sent a second time, and a person has to look. The bank's list of transfers is read
with a credential the agent does not have.

## How it is checked

A simulated bank that loses answers, acts late, pays in parts, cancels, returns, and takes a
return back. The judge looks at the bank's books, not at Anumati's. The same is done with
Anumati as it is today, to show the difference. Then real processes, and each safeguard removed
once.
