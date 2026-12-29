# Durability: no answer before the record is on disk

SPEC B5 says every check writes a decision record before the action proceeds:
no record, no action. Until this step, "record" meant a Python list in memory.
A crash lost it, and a restarted region would allow what it had already allowed:
caps could be exceeded, a resent action id or a reused nonce could pass. This page
is the mechanism that closes that gap and the evidence that it holds against
process crashes. Everything here is local and synthetic.

## What a region must not forget

Three parts of region state change with each decision, and all three must survive
a crash:

| State | Why losing it matters |
|---|---|
| Spend ledger | Notional caps, region shares, market caps and velocity are all sums or counts over it. |
| Decided action ids | A resent action id is denied `replayed`. Without it, a retry after a crash is a second allow. |
| Nonce bindings | A single-use nonce stays bound to its first grant. Without it, a twin grant could spend. |

The revocation view is not in the list on purpose. A restarted region starts with
no watermark, so it denies `stale_revocation_view` until the signed feed reaches it
again (decision 0002). It loses availability for a moment, never correctness. The
crash harness checks this on every restart it probes.

## The mechanism (`src/anumati/decisionlog.py`)

**The receipt is the log record.** Each receipt already holds what the state change
needs: the delegation chain, the action (id, amount, market), the decision and the
decision time. The log stores receipts in decision order and nothing else. Recovery
applies each one with `apply_receipt`, the same function the live path uses.

**Write-ahead order.** For a batch of actions:

1. `check()` decides each action; its receipt is sealed.
2. The receipt is appended to the log (one `write` call per frame).
3. Region state is updated, so later actions in the batch see it.
4. Once per batch the log is flushed to stable storage.
5. Only then are the answers released.

A process that dies before step 5 has given no answers. Each decision either
reached the log, in which case recovery restores it, or did not, in which case it
never happened. A caller that retries the same action id after a crash gets
`replayed` if the first attempt reached the log. That is the conservative choice:
it can deny a retry whose first answer was lost, but it can never allow twice.
Returning the original receipt to an identical retry is a later refinement.

**Group commit.** One flush covers every decision waiting when it starts. On this
machine a real flush costs about 3 ms, so flushing each decision separately would
spend most of the 5 ms p99 budget on the flush alone. Under load, several decisions
share each flush.

**Flush levels.**

| Level | Call | Survives |
|---|---|---|
| `full` (default) | `F_FULLFSYNC` on macOS, `fdatasync` elsewhere | process crash and, if the drive honours the flush, power loss |
| `os` | `fsync` | process crash; on macOS not a power cut, because `fsync` there does not flush the drive's own cache |
| `none` | nothing | process crash only (the bytes are in the OS page cache); exists only to show the flush's cost in the benchmark |

Measured on this machine (Apple M2 internal SSD, 700-byte writes, 300 samples):
`fsync` p50 0.03 ms, p99 0.08 ms; `F_FULLFSYNC` p50 2.9 ms, p99 5.1 ms.

**A failed flush poisons the log.** After a failed `fsync` the kernel may already
have dropped the dirty pages, so a retry can report success for data that is gone.
On any write or flush error the log refuses every later write, and the region must
restart and recover.

**Frames.** Each record is `u32 length || SHA-256 of payload || payload`, where the
payload is JSON (sorted keys, no spaces) of `{"schema": "anumati.decision-log/0", "seq", "receipt"}`. It does not need the canonical encoding: the frame hash covers the exact bytes, and recovery re-checks each receipt's leaf hash, which is computed over the canonical encoding of its body.

**Recovery refuses rather than guesses.**

- A final frame that is cut short, or that fails its hash and runs to the end of
  the file, is a torn tail from an interrupted write. A tail of zero bytes counts
  too: some filesystems leave one after a power cut. The torn bytes are copied to
  `<log>.torn-<offset>` (kept for inspection, never deleted), the log is truncated
  to the last good frame, and the truncation is flushed.
- A bad frame with data after it, a sequence gap, a receipt whose leaf hash does
  not match its body, or a receipt from another region is corruption. The region
  refuses to start. It never skips a record.
- An allowed receipt that names a grant the region does not hold also stops it,
  because the grant's one-time number must be marked as used. A grant signed before
  [decision 0025](decisions/0025-no-silent-limits.md) that is now refused on loading causes
  this too. The log is then not damaged: keep it, since it holds what was spent. Nothing has
  been released, so no such log should exist outside a developer's machine, and there is no
  migration.

## The crash harness (`src/anumati/crash.py`, `make crash`)

A node process recovers region r01 from its log, then decides batches through the
real checker with full flushes. A driver plays the callers. Every life of the node
ends in SIGKILL, never a clean shutdown:

- **timer:** after a random 2 to 60 ms, wherever the node is;
- **after_write:** a frame is written but not yet flushed;
- **torn:** the node writes a random prefix of a frame and kills itself, leaving
  a genuinely torn tail;
- **after_commit:** the flush is done but no answer has been sent;
- **before_ack:** as above, at the batch boundary;
- **budget:** the life's work runs out and the node is killed anyway.

After every life the driver retries some of the actions it never got answers for,
under the same action id, as a real client would. About 3% of actions also resend
an id that was already answered. A final restart repairs any torn tail the last
life left behind.

The workload sits on the limits: tight notional caps and region shares (some
shares below the cap, some equal to it), two-hop chains where the parent's cap binds
first, event-market caps, velocity windows, and twin grants that reuse one human's
nonce. A simulated clock (20 ms per action) keeps the decisions deterministic,
except for where the kills land.

The auditor uses only the log file, the grant bodies and the answers the driver
received:

1. Every answer the driver got is in the log, with the same receipt id and decision.
2. Sequence numbers run from 1 to n, every leaf hash matches, and no torn bytes remain.
3. No action id is allowed twice.
4. Every limit holds, recomputed from the logged allows by code written from the
   SPEC text: per-action caps, notional caps, region shares, market caps, velocity.
5. Every nonce is bound to exactly one grant.
6. Replaying the logged history through a fresh in-memory region, using the
   original `record()` path with no crashes, reproduces every receipt byte for byte.
7. A restarted node fails closed: before the feed reaches it, its decisions are
   `stale_revocation_view`, or a denial from a rule `check()` tests earlier.
8. Every reason code the workload is built to produce occurred at least once.

### Results, 2026-12-21

`make crash` (200 lives, about 16,000 actions offered; Apple M2, macOS, full flush):

| Measure | Result |
|---|---|
| Lives, each ended by SIGKILL | 201 (timer 74, after_write 28, torn 34, after_commit 11, before_ack 24, budget 29, final restart 1) |
| Decisions logged | 7,358 (2,443 allows) |
| Answers the callers received | 6,774 |
| Logged but never answered (killed between flush and answer) | 584 |
| Torn tails repaired | 34 (each kept as a side file) |
| Restarts probed before the feed | 37, all denied |
| Answers lost | **0** |
| Action ids allowed twice | **0** |
| Limits exceeded | **0** |
| Nonces bound to two grants | **0** |
| Receipts that differ from an uncrashed replay | **0** |

Reason codes in the log: ok 2,443; region_share_exhausted 1,706; replayed 1,369;
over_notional 832; over_market_cap 449; ancestor_cap_exhausted 397; velocity 133;
stale_revocation_view 29. Run time 108 s.

Recovery speed: replaying a 5,521-record log (7.7 MB) takes 1.05 s, about 5,300
records per second, dominated by re-validating and re-hashing each receipt. A region
holding a million decisions would take minutes to restart. Snapshots are needed
before that matters (see the last section).

### Switching off one safeguard at a time

Each run: 60 lives, `--weaken <name>`. Every one must fail, and does.

| Safeguard switched off | What the harness found |
|---|---|
| `ack-before-write`: answer, then write | 124 answered decisions missing from the log |
| `no-recovery`: restart with empty state | 194 action ids allowed twice; limits exceeded 879 times (velocity 370, region share 257, notional 173, market 79); 30 nonces bound to two grants; 509 receipts differ from the uncrashed replay |
| `no-repair`: leave torn bytes in place | the next restart refuses the log ("fails its hash and 124,141 bytes follow it"); the region stays down |

The first row is the one a process kill can catch about write order. A kill cannot
catch a missing flush, as the next section says.

## What this does not show

- **Power loss.** After SIGKILL the operating system still holds every byte that
  was written, flushed or not. A kill test cannot tell `full` from `none`. Showing
  that the flush really reaches the drive needs a pull-the-plug or fault-injecting
  block device test (for example a VM whose virtual disk drops unflushed writes).
  That is on the parking lot. Until then, the power-loss claim rests on the
  platform's documented flush semantics, not on a test.
- **Disk full and I/O errors on a real device.** The unit tests check that a failed
  flush poisons the log. They inject the error rather than producing it on a disk.
- **A region without keepers.** One log on one disk: losing the disk loses the region's
  history, and the lock stops only a second process on the same machine. With three
  keepers (decision 0027, [service.md](service.md)) the log survives the loss of one, and
  a second machine cannot answer beside the first.
- **An older log no gateway can tell apart.** A decider that was put back from an older copy
  is found when a gateway sends the last decision it saw. If every gateway lost its memory
  too, nothing finds it.
- **Log growth.** Recovery replays the whole log. Snapshots and compaction are not built.
