# 0034: a person decides what is stopped, and nothing more is

Status: rules written before the code, 31 December 2026. The owner decided: a watcher never stops payments by itself. An
alarm goes to a person, who confirms one block with a named scope. A large one needs a second person.

| Rule | |
|---|---|
| H1 | No alarm stops a payment. Only a person's confirmation does. |
| H2 | Before a person confirms, the plan names what it would stop: each bill, the sum, the suppliers, and what was already paid and cannot be stopped. |
| H3 | A person confirms one plan. If what it would stop has changed since, nothing happens and the new plan is shown. |
| H4 | A block stops everything in its scope, and nothing outside it. Bills outside are paid while it stands. |
| H5 | A block over a set sum needs two different people. |
| H6 | Lifting it pays every stopped bill that is still owed, once. |
| H7 | Every step is in a log that shows a changed or missing line: the alarm, who looked, the plan, who confirmed, what was stopped, how long it took. |
| H8 | The plan says so when no block here can help, as with a stolen bank key. |
| H9 | An alarm nobody has answered is told again to somebody else after a set time, and is counted until it is answered. |
