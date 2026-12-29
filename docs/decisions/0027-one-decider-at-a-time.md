# 0027: one decider at a time, across machines and backups

Status: proposed, 28 December 2026. Waiting for the owner's sign-off.

## The hole

The lock on a region's decision log works between processes on one machine. Two machines, each
with a copy of the log, both approve the same payment and both spend the same limit. A decider
started from an old backup forgets what was spent since. `docs/durability.md` said both.

## What must hold, written before anything was built

| Rule | |
|---|---|
| Q1 | All approvals ever released fit in one order: each was decided knowing every one before it. No two deciders approve from different histories. |
| Q2 | A released answer is never lost while a majority of the keepers keep their disks. |
| Q3 | Once another decider has taken over, the old one releases nothing it had not already secured. It finds out and stops. |
| Q4 | A decider that cannot reach a majority releases nothing. |
| Q5 | A decider started from an old copy of its log either catches up from the keepers or refuses to start. |
| Q6 | If the keepers were themselves put back to an older state, a gateway that has seen a later decision is never given an approval that ignores it, and the decider stops for everyone. |
| Q7 | No rule above depends on a clock. Wrong clocks may cost availability only. |
| Q8 | After one server of any kind is lost, payments work again without a person. |
| Q9 | Nothing is deleted: records put aside are kept in a file beside the log. |

## How they are checked

1. **Every order of events.** The rules a keeper and a decider follow are small functions. The
   real servers call them, and so does a program that walks through every order in which
   messages can arrive, be repeated, be delayed or be lost, up to a stated size.
2. **Real processes,** killed, paused, cut off and put back from old copies while payments flow.
3. **Each safeguard is removed once.** The check must then fail.

A rule that fails is written down here with its cause before it is fixed.

## What was built

- `src/anumati/quorum_rules.py`: the rules. A keeper promises each term once and refuses lower
  ones; a decider continues from the fullest log among a majority; a record is secured when a
  majority confirmed it in the decider's own term.
- `src/anumati/keeper.py`, `quorum.py`, and the decider's `--keepers`.
- The gateway sends the last decision it saw with each payment. That is the only thing outside
  the region's own machines that can tell an older copy from the newest one.

## What the checks cover

`make one-decider`. Every order of events was walked for these sizes: 3 keepers with 2
takeovers of 1, 2 and 3 decisions each, 3 keepers with 3 takeovers of 1 decision each, 5
keepers with 2 and 3 takeovers of 1; and with one keeper put back to any earlier state, 3 keepers
with 2 and 3 takeovers. The sizes that take minutes need `python -m anumati.quorum_model`
without `--quick`. Larger sizes are not covered: this is a bound, not a proof.

The real processes run on one computer, with cut links between them, not on separate machines.

## Found on the way

- **Damage in the middle of a log could pass for a cut-off write.** If the damaged bytes were a
  record's length, so that it pointed past the end, recovery put aside that record and every
  whole one after it, and forgot what they had spent. Recovery now looks for a whole record
  behind the damage and refuses to start if there is one.
- **Failures at random are a weak check of the rules.** Four safeguards could be removed, one at a
  time, and the random attack still passed: the majority, the wait for it, the choice of the
  fullest log, and the repair of the decider's own file. The order of events that needs each
  is rare, or a second safeguard hides the loss. Each now has a test that forces its moment
  with real processes. The walk through every order of events had found the first three.
- **After an outage two keepers restored from the same old backup look like a majority.** No
  rule among the servers can see that. It is why the gateway's memory is needed (Q6).
