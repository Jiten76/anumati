# 0033: a theft in progress

Status: built, 31 December 2026. The owner answered both questions at the end, and decisions 0034 and 0035 follow from the answers.

## The hole

A payout theft was replayed against the bills desk, Anumati, a gateway and a simulated bank (reference-stack,
`prodlab/theft`). It follows the steps of the thefts that Flare described on 17 December 2026. Two things failed:

- **Whoever steals the bookkeeper's login gets all that the person granted.** The desk refused an account
  that the person had not named. For suppliers it knew, it signed one invented bill after the other: 48,977 of
  50,000 dollars in about a second. The real bills could then not be paid.
- **Nobody was looking.** The payment audit and `anumati.life` name a payment that was made without asking,
  when somebody runs them. Payments with the bank's own key, or through a gateway whose protection was
  switched off, raised nothing.

## What was built

- **`--clerk-alone-minor`** on the bills desk: what all bookkeepers together may enter in 24 hours. A
  bill over that waits for a person, who sees everything that is unusual about it at once. A
  bill that was withdrawn still counts, because it may have been paid.
- **`anumati.payment_watch`** reads the bank's list and then the decisions, every 2 s. A payment is written down
  before it leaves, so one without a decision was made without asking, and there is nothing to wait
  for. It says so when it cannot read one of the two. It stops nothing.

Both are off until they are set. The desk says at its start that it has no such limit.

## What it does not do

- **An alarm does not bring money back.** In the replay 34,010 dollars left in two bursts, each over before
  its first alarm. A block ends only what still asks Anumati. A thief with the bank's key is stopped by the bank: a
  list of allowed payees there, a limit there, or a second approval there.
- Below the limit a thief can take that much every day, from suppliers' bills that look real.
- Nothing looks at the hour, or at a small payment before a large one. The limit holds at any hour.
- The watcher believes the bank's list and the decision log. The outside audit checks the log.
- After a restart it names again what it had named before, and it has forgotten what the bank listed.

## For the owner

1. How much may a bookkeeper enter alone in a day? **Answer: a realistic value.** There is still no default, because it depends
   on the firm. A simulation with published bill sizes (reference-stack, `prodlab/theft/limits.py`) gives 5,000 dollars for one bill
   (`--clerk-bill-minor`) and 25,000 a day for a firm with about ten bills a day: about one bill in nine waits for a person. With
   46 bills a day the same limits hold back more than a third, and 50,000 a day about one in eight. A thief's day is the daily limit.
2. Should a watcher be allowed to stop all payments by itself? **Answer: no.** The first version had `--stop`; it is gone.
