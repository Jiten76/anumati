# 0034: a person decides what is stopped, and nothing more is

Status: built, 31 December 2026. The rules were written before the code. The owner decided: a watcher never stops payments by itself. An
alarm goes to a person, who confirms one block with a named scope. A large one needs a second person.

| Rule | |
|---|---|
| H1 | No alarm stops a payment. Only a person's confirmation does. |
| H2 | Before a person confirms, the plan names what it would stop: each bill, the sum, the suppliers, and what was already paid and cannot be stopped. |
| H3 | A person confirms one scope up to a sum they saw. If it would stop more than that by now, nothing happens and the new plan is shown. |
| H4 | A block stops everything in its scope, and nothing outside it. Bills outside are paid while it stands. |
| H5 | A block over a set sum needs two different people. |
| H6 | Lifting it pays every stopped bill that is still owed, once. |
| H7 | Every step is in a log that shows a changed or missing line: the alarm, who looked, the plan, who confirmed, what was stopped, how long it took. |
| H8 | The plan says so when no block here can help, as with a stolen bank key. |
| H9 | An alarm nobody has answered is told again to somebody else after a set time, and is counted until it is answered. |

H3 was changed before any code existed: the first wording asked for an unchanged list, and in an attack the list changes every second.

## What was built

- **`anumati.cases`** keeps every alarm until a person has answered it with what it was and why. One that nobody answers is
  told to the next person after `--answer-within-s`. It opens alarms of its own: a watcher that went silent, a daily test that is late, a rule that did not prove itself.
- **`anumati.blocks`**, inside the bills desk: `POST /v1/blocks/plan` with the alarm answers what each scope would
  stop, smallest first: one bill, one supplier, one login since a time, or everything. `POST /v1/blocks` stops one of them, up to the
  sum the person saw. `/confirm` is for the second person, `/lift` lets it go on. Everything needs two people, and so does any sum over
  `--block-alone-minor`. Small blocks of one person in a day add up.
- **An alarm about a bookkeeper's login** that behaves as no bookkeeper does: three bills in ten minutes that could never
  be right, or thirty of any kind (`--clerk-fast`). Reaching the day's limit is no alarm; then a person enters the rest.
- **One log** for the alarms and one for the blocks. Each line names the one before it. A changed or missing line in the middle
  shows by itself. A missing end shows only to somebody who kept the mark from an answer.

## What the tests found

- **Lifting a block could stop halfway.** `python -m anumati.bills` loads its file twice, so the error "it is paid in full" was of
  a class that the block did not catch. If one bill had been paid after all, the honest ones behind it stayed stopped until somebody asked again. No unit
  test saw it. It showed when the replay ran without the line that withdraws permissions.
- **A block could stand without stopping what was already signed.** If the revocation service missed the one request, the desk answered "ask again", and
  then "it stands". It now says that it is not finished and goes on trying, also after a crash. The crash above had hidden that no test covered this.
- **A thief who had used up the day's limit became invisible.** The desk named the limit first and never got to "an
  account nobody named", so nothing counted as odd. It now gives every reason.
- Restarting the alarm desk set the clock of the daily test back, so a service restarted every day would never have missed one.

`tests/removals_people.py` takes each safeguard out of a copy and fails if no test notices.

## What it does not do

- A withdrawal counts after 2 seconds, and a person needs longer than that. Until then the thief is paid, up to the day's limit.
- New bills of a stopped login are refused too, the honest ones as well. They are entered again after the block is lifted.
- A stolen bank key, or a gateway whose protection was switched off, is beyond any block here. The desk says so. The bank has to act.
- Who the second person is, and whether the two talk to each other, is not checked. They need different tokens, that is all.
