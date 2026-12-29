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
