# 0035: every rule proves itself every day

Status: built, 31 December 2026. The rules were written before the code; D1 was made stricter afterwards.

A bank supervisor fined a firm in 2025 because monitoring rules had been partly broken for about a year and nobody
noticed. Rules were switched on; they did not look at some payments. So "is it on" is the wrong question.

| Rule | |
|---|---|
| D1 | Every reason for which a payment is refused, and every kind of alarm, has a planted case that runs against the services as they run. One case for each rule, not for each reason: several rules give the same one. A rule without a case is listed with why. |
| D2 | A planted case has to give its own reason. Refused for another one counts as failed. |
| D3 | Each day's cases differ in amounts, names and spelling, so that a rule that has gone blind to some payments shows. |
| D4 | A planted case never moves money, never uses up anybody's limit, and is marked in every record. |
| D5 | Beside each planted case stands an honest twin that must pass: a rule that refuses everything fails too. |
| D6 | The watcher counts what the bank lists and what it judged. A payment it did not look at is an alarm. |
| D7 | If the daily run did not happen, is late, or cannot be read, that is an alarm. |

## What was built

`python -m anumati.drill` runs once a day against the services as they run, for a venue that does not exist, with permissions of its own.
It asks the decider about 45 payments, enters bills at the desk, and gives the watcher a list of wrong and right transfers beside the bank's own.
It reports 31 lines: 20 reasons for a refusal, five about alarms, one about their clock, three about the desk (one of them from decision 0036), and two measurements: how old the list of withdrawals is, and whether the watcher judged all that the bank lists. Beside the planted payments stand ones that must pass.
A run that fails, or that does not come within 25 hours, is an alarm for a person.

## How it was checked

`tests/removals.py` takes out every line of `check.py` that refuses, and the rules of the watcher, the desk and the alarm desk, one at a time: 71.
66 make the planted cases fail. The other 5 cannot be reached with a permission that Anumati would load, and the script says why for each.

The first version had one case for each reason, and 21 rules could vanish without a word, because another rule gave the same reason. That is why D1 changed.

## What it does not do

- It shows that a rule still finds what it was planted with. It cannot show a kind of theft that nobody has thought of.
- It asks Anumati directly. Whether the gateway asks at all is seen by the watcher, not by this.
- The planted transfers reach the watcher in a file, not through the bank. What the bank leaves out of its list is not found.

## Added 31 December 2026

With two deciders the planted cases asked one address, and failed on every day on which the other one was in charge. `--decider` now takes all of them.
The report on bills counted the planted payments as late after two days, since no bank ever lists them. It now counts them apart (`planted`), and names one that a bank does list:
the venue cannot exist, so that would be money.

**The test's own logins were worth something to a thief.** They lie in a service that always runs. With the one for the bills desk somebody could enter real bills up to a
bookkeeper's limits, and calling them planted kept the alarm from the people. With the one for the decider they could use up a real bill's only payment. Now the desk signs nothing for
`--drill-login` and withdraws nothing. A bill that no rule refuses is an alarm there (`drill_login_used`), whatever it says of itself. The decider has a `--drill-login` too: that name may ask
about the test's own permissions only. Give the test a token of its own in `ANUMATI_GATEWAY_TOKENS`, not the gateway's.

It also held the watcher's own credential for alarms, which was worse. The name of an alarm can be worked out. A thief could file it first, as a planted one, and when the watcher
named the theft it counted as known already: nobody was told. The test now files its one alarm, for the clock, with its own token, and that token can file nothing else. An alarm that one
service filed no longer takes the place of another service's.

What stays: whoever controls the test's service can say that a rule passed when it did not. It cannot pay, and it cannot keep an alarm of the watcher or the desk from the people.
