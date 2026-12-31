# 0032: the decider that stands by reads along

Status: built 30 December 2026, waiting for the owner's approval.

## The hole

Decision 0027 says that after one server is lost, payments work again without a person (Q8). It did not say
how soon. A decider standing by did nothing until it took over. Then it read the region's whole log from the
keepers, judged every record's hash again and built the state from the first decision on. After that it read
every record of the revocation authority, which writes two a second, 172,800 a day, whether anybody pays or not.

So the time without a decider grew with the past. On rented machines, with 1.1 million decisions in the
log, the decider in charge was killed, and 75 seconds later nobody was in charge. No payment was lost or
made twice. The tests had never seen it because their logs were short.

## What must hold

| Rule | |
|---|---|
| T1 | How long a takeover takes depends on what the standby has not read yet, not on how long the log is. |
| T2 | What a standby read is a guess until it takes charge. A record that lost its place since is never counted. |
| T3 | Rules Q1 to Q9 of decision 0027 stay as they are. None of them depends on whether a standby read along. |
| T4 | A standby that is behind says so. |

## What was built

- A keeper hands out records without a term, for reading only. It promises nothing by that. A reader names
  the tip of what it has, which is the hash of the whole log up to there. If the keeper's log has another
  tip in that place it says so, and the reader starts again from the first record.
- The standby reads what a majority of the keepers hold, builds the state from it and writes it to its own
  file. It also follows the authority from the start.
- Taking charge is as before: a promise from a majority, then the fullest log among them. New is only that
  the decider asks for what follows its own tip. The last check is unchanged: the tip of what it
  has must be the one the keeper named in its promise.
- Records in its own file that lost their place are moved beside the log, as before, never deleted.
- `/healthz` of a standby says how many decisions it is missing and whether it has read the withdrawals.

## How it is checked

`make one-decider`, which now also has: a standby whose file is complete before the other is killed; a
takeover that reads only the missing records; a record that was read and then replaced; a takeover in the
middle of catching up with one keeper gone; a record that only one keeper holds. Five new safeguards are
removed one at a time, and each time a test fails. `tools/takeover_time.py` measures the time without a
decider on one computer:

| Decisions in the log | Records of the authority | Before | Now |
|---|---|---|---|
| 3,000 | 0 | 2.7 s | 2.2 s |
| 30,000 | 20,000 | 8.2 s | 2.5 s |
| 100,000 | 172,800 (one day) | 28.2 s | 2.5 s |
| 1,100,000 | 0 | not measured | 2.7 s |

These are single runs on a laptop, with all processes on it. They show that the time no longer grows with
the past. They are no promise for other machines.

## What it does not solve

- **If both deciders stop, the first one back reads everything.** The table's last column does not apply then:
  with 1,100,000 decisions the first start took 136 s on that laptop.
  A saved state would shorten that, and would be one more thing to trust. It is not built.
- A decider keeps the whole log in memory, and now the standby does too.
- A standby that was started a moment ago is still reading. `missing` says how much.
