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
| V5a | Added while building, because a payment that never reached the bank had no end: a person may bring the bank's own statement that it never came. It counts only while the bank does not list the payment, after its permission is over, and ten days after the yes. If the payment comes after all, it is named. |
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

## What was built

- **Asking again.** The verdict stays `replayed`, as in the receipt schema. Beside it the decider now
  gives back the first receipt, if that was a yes to exactly this payment, and says whether its
  permission still stands. A gateway may then send the same payment once more, but only if its tool
  table says for how long the bank takes two payments with one id as one
  (`same_id_is_one_payment_s`). Without that entry it never does. No entry is set in the stack.
- **Following.** `python -m anumati.life` reads the decision log, the desk's bills and the bank's
  list, prints every bill with what is missing, and names all that is not in order.
- **Paying again.** `POST /v1/again` at the desk, for a person only. The desk asks the decider what
  was allowed for the bill, and the bank what became of it, and signs a grant for the rest.

## Results

200 simulated runs of five bills each (`make payment-life`). The person in the first line acts as
people had to: a payment that is not there, or came back, is entered once more. Nobody was given a
report, because there was none.

| | Runs where more than a bill's amount was paid | Runs with a wrong bill nobody was told of | Bills paid in full |
|---|---|---|---|
| As it was | 19 of 200 | 152 of 200 paid too little, 27 paid too much | 722 of 1,000 |
| Followed | 0 | 0 | 691, and 1,000 after a person worked through the report |

These numbers come from how often the simulated bank fails, which was chosen. They are no rates of a
real bank. Twenty safeguards were removed one at a time, and each was noticed.

## What stays open

- No real bank was connected. The list of transfers is a format that an adapter has to fill, and none does yet.
- A bank can take back a return that it had called final. If the bill was paid again by then, too much
  is out. That is named, not prevented.
- The report has to be run. Nothing here watches by itself.
- Orders, cards and wallets are not followed this way. A partly filled order is only compared at the end of a run.
- The bank's statement that a payment never came is a person's word. It is kept with the bill, not verified.
- The gateway sends a payment again only when the agent asks again.
