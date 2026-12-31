# 0036: somebody calls back before a new account is paid

Status: built, 31 December 2026. The rules were written before the code. The owner asked for it after three outside reviews named it as the next gap.

## The hole

Whoever fools the person gets everything the other parts protect. A mail says that a supplier has a new account, or a voice that sounds
like the director asks for a payment. The person then signs for the thief's account themselves. Every check after that says yes, because
the account was named by a person. Decision 0028 says so: "if the books are fooled".

The known remedy is to call the supplier back, at a number known before the request. It fails in practice in four ways: the number in the
mail is called, the number was changed a week earlier, the caller reads the account out and hears "yes", or nobody calls and a box is ticked.

| Rule | |
|---|---|
| C1 | No bill is signed for an account until a call about that account is recorded. It does not matter who enters the bill, or that the person's grant names the account. |
| C2 | Whoever asked for the account cannot record the call. A bookkeeper's login can ask, only a person's can record. |
| C3 | The number to call is the one on record before the request. A number that comes with the request is not used, and is named as such. |
| C4 | The caller types the account that the supplier read out. The desk does not show the one that was asked for, and says only whether the two are the same. After three wrong ones the request is over, and that is an alarm. |
| C5 | A changed number is an account change in advance: it needs the same call, to the old number. For 30 days afterwards an account needs two callers. |
| C6 | A supplier without a number on record needs two people, who each look the number up and say where. The two numbers have to be the same, and the second person is not told the first one's. |
| C7 | If the supplier knows nothing of it, the request is over and it is an alarm that names the login that asked. |
| C8 | A request about one supplier holds up nobody else, and a supplier's old account goes on being paid until the new one is confirmed. |
| C9 | Every step is in a log that shows a changed or missing line. A restart forgets nothing. |
| C10 | A second supplier with the name of one on record, or an account that another supplier has, is refused. |
| C11 | The daily planted cases try C1 (decision 0035). |
| C12 | Added after the first version: only the bills desk signs a bank or wallet payment for an agent, not even the person. Otherwise the call is asked for at one door and not at the other. |

## What it will not do

- It cannot hear the call. A caller who copies the account from the mail defeats C4, and two people who agree to cheat defeat C6. The log says who it was.
- It does not help if the supplier's own telephone, or a person at the supplier, is in the thief's hands.
- Somebody who holds a bookkeeper's login and a person's token can ask with one and record the call with the other. The alarm that a call is due still
  reaches the people.
- A supplier written a little longer, "Power Co Ltd" beside "Power Co", counts as a new one. It needs two people, and it is for them to notice.
- The suppliers in `--known` are believed as they are at the first start. A false account already among them is not found.
- Bills signed before an account was closed are not stopped by closing it. A block on that payee does that (decision 0034).

## What was built

`src/anumati/payees.py`, inside the bills desk, switched on with `--payees`. Without it the desk says at its start that nobody has to call.
`POST /v1/payees/ask`, `/called` and `/close`, and `GET /v1/payees` for the people. The desk asks it before it signs any bill, also when a payment is made again
(decision 0029). An open request is an alarm `call_back_due`, so it goes on to the next person if nobody calls.
A failed one is `call_back_failed`, from which the desk offers to stop the bills of the login that asked.

## How it was checked

- 400 generated companies. The thief has the books, and a person who believes every mail and asks on the thief's behalf. The people who call follow the rules. Of 2,864
  requests of the thief that were taken, none was confirmed. 2,308 true changes were. The judge keeps its own list of whose account is whose.
- Against the running desk, with kills between the steps.
- In the theft replay (reference-stack, `prodlab/theft`), stage 0: the person signs for the thief's account after a mail.
- 33 safeguards taken out one at a time, in `tests/removals_people.py`. At first three were not noticed: paying again to a closed account, a bookkeeper recording a call, and a bill that
  waits for a call counting as odd. The code was right, the tests did not look.

## What the first version got wrong

Read again the same day, against the rules above. Each was tried on the running code first, and each worked:

- **A person who signed a permission for one payment straight to the agent went past the desk.** The thief's account was paid and nobody was called. The decider now has
  `--only-desk platform:payables` (C12). It is not on by itself, and a decider without it says so at its start.
- **A number said to be lost was hidden from the callers.** They were told that none was on record. If both then called the number from the mail, the thief was confirmed, against C3.
  The callers and the alarm now name the number on record, and the number from the request is refused. If it truly is the supplier's only one, somebody has to reach them another way.
- **A crash right after the third wrong answer gave one more try** (C4). The third line in the log now ends the request.
- **Callers did not see that a request also closes an old account.** They do now.

Still open: the number from the request is known only if whoever asked wrote it down in `said_number`. An order or a card purchase has no desk, so C12 does not cover it.
An alarm `call_back_due` stays open until somebody answers it, also after the call was recorded.
