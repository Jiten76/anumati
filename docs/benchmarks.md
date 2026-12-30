# Benchmarks

Local harness only. Every number is from a synthetic workload (seed 20261221) on
the machine named with it, never a claim about production. Run with `make bench`;
the raw report is `build/bench/report.json`, which records the hardware and the
load average when the run started.

## What is measured

A **decision** is everything a boundary does per action: `check()`, build the
receipt body, seal it (canonical encoding and leaf hash at decision time), write
it to the region's durable log, apply it to region state, and flush the log
(group commit: one flush for every decision waiting when it starts). Workers are separate processes on one machine
(one node). Each owns a disjoint shard of delegations; every limit Anumati
enforces is scoped to one root human's tree, so shards by root never share state.

Workload per shard: 2,000 human roots; chains of 1 hop (60%), 2 hops (30%) or 3
hops (10%); US equity orders 50%, event-contract orders with market caps 20%,
wallet spend 15%, ACH 15%; about 3% of actions exceed their per-action cap and are
denied. The ledger grows with every allow for the whole run (about 21,000 entries
per worker by the end of a 20 s latency run).

| Measure | Method | Target |
|---|---|---|
| Decision latency | Open loop: Poisson arrivals at 1,000/s per worker on all 8 cores (8,000/s offered, about 43% of measured node capacity). Latency is completion minus *scheduled* arrival, so queueing behind a slow decision counts. | p99 <= 5 ms, p99.9 <= 20 ms |
| Throughput | Closed loop: every worker decides as fast as it can, 20 s after a 2 s warm-up. | Published; no target |
| Proof verification | One region-second of 50,000 receipts closed into a signed hour (32 path hashes per proof). 5,000 proofs each verified by the standalone verifier with its signature cache cleared first. | p99 <= 1 ms |
| Tree build | One 50,000-leaf second tree; reported as the share of one core needed to build one every second. | Published (SPEC unit economics) |

## Current results, 2026-12-30, six latency runs

The figures in the README. One pass under the plan and rule in `docs/cloud-benchmark.md`,
written before it: six latency runs, and the targets count as met only if **all six** meet
both. **Four of six did, so the targets count as missed.**

| Latency run, 8,000/s offered (no flush) | p50 | p99 (target 5 ms) | p99.9 (target 20 ms) | Both met |
|---|---|---|---|---|
| Inside the full run | 0.43 ms | 1.7 ms | 2.9 ms | yes |
| On its own, 1 | 0.45 ms | 2.6 ms | 24.4 ms | **no** |
| On its own, 2 | 0.58 ms | 28.7 ms | 46.8 ms | **no** |
| On its own, 3 | 0.43 ms | 1.8 ms | 3.1 ms | yes |
| On its own, 4 | 0.43 ms | 1.7 ms | 2.6 ms | yes |
| On its own, 5 | 0.43 ms | 1.7 ms | 3.0 ms | yes |

What happened in the two that missed:

- **Run 2:** other programs were using 110% of one core when it started. macOS file
  syncing (`fileproviderd`) used about 0.8 of a core before and during it. The script had
  waited its 5 minutes for quiet and then started anyway, as planned.
- **Run 1:** the slow decisions recorded by all eight workers fall within 0.04 s of each
  other, 0.3 s into the run. The 15 s samples do not show what caused it.

The four that met both started with other programs under 20% of one core, but so did run 1.
So the checker can meet the targets on this laptop, with room to spare, and the laptop
cannot promise it.

**These figures are for version `782aecf`,** before decisions 0027 to 0031. The checker does
more now: it names every record, refuses a call no receipt could hold, and ends a permission
by the later clock. Timed side by side on the same laptop on 2026-12-30 (six runs each, in
alternating order, processor time only, nothing flushed), one decision takes 284 us at
version `55d76d0` and 258 us at `782aecf`, about 10% more; the p99 is 0.50 ms against
0.48 ms. That leaves the good runs well inside the targets by arithmetic, but the six-run
pass itself has not been repeated on the new version. None of these figures include
keepers or notaries, which add a wait on other machines.

**A difference from the plan:** the laptop was not restarted first (its last start was
2026-12-01). Claude, browsers, Docker and Zoom were closed, but an editor, Creative Cloud
and other small programs were open. The rule still applies as written, and there is no
further laptop run.

| Measure | Measured | Target | Status |
|---|---|---|---|
| Proof verification, cold | p50 0.22 ms, p99 0.24 ms | p99 <= 1 ms | meets |
| Tree build, 50,000 leaves | 19.9 ms, 2.0% of one core at 50,000/s | published | |
| Throughput, one process, batches of 32 | 2,974/s (3,727/s written but not flushed) | published | |
| Throughput, one node (8 processes), batches of 32 | 8,228/s, 257 flushes/s | published | |

Durable commit curve (every answer waits for its full flush), the separate run:

| Offered | Answer p50 | p99 | p99.9 | Mean batch |
|---|---|---|---|---|
| 200/s | 8.1 ms | 16 ms | 19 ms | 1.1 |
| 400/s | 10.5 ms | 87 ms | 140 ms | 1.2 |
| 1,000/s | 22.1 ms | 53 ms | 69 ms | 2.0 |
| 2,000/s | 27.8 ms | 72 ms | 92 ms | 4.1 |

## Results on 2026-12-26, other work paused

One pass, planned before it started and published as it came
out: `make bench`, then the latency part and the commit part on their own. The code is
the same as in the section below. The Docker stack and Kubernetes node that used about
one core were paused, no other tests or builds were running, and the laptop was awake,
on mains power and with no heat warning (load average 3.0 to 3.4 at the start of the
three parts). It was still a desktop in use: a browser, other apps and macOS photo
analysis ran, the last at up to about one core in some of the 15 s samples.

| Measure | Measured | Target | Status |
|---|---|---|---|
| Decision latency at 8,000/s offered (no flush), the separate run | p50 0.59 ms, p99 78.8 ms, p99.9 169.6 ms | p99 <= 5, p99.9 <= 20 | **misses both** |
| The same measurement inside the full run, about a minute earlier | p50 0.57 ms, p99 3.7 ms, p99.9 36.7 ms | p99 <= 5, p99.9 <= 20 | meets p99, **misses p99.9** |
| Proof verification, cold | p50 0.22 ms, p99 0.32 ms | p99 <= 1 ms | meets |
| Tree build, 50,000 leaves | 23.4 ms, 2.3% of one core at 50,000/s | published | |
| Throughput, one process, batches of 32 | 2,942/s (3,650/s written but not flushed) | published | |
| Throughput, one node (8 processes), batches of 32 | 7,973/s, 249 flushes/s | published | |

Durable commit curve (every answer waits for its full flush):

| Offered | Answer p50 | p99 | p99.9 | Mean batch |
|---|---|---|---|---|
| 200/s | 9.3 ms | 23 ms | 41 ms | 1.1 |
| 400/s | 10.2 ms | 77 ms | 131 ms | 1.2 |
| 1,000/s | 22.7 ms | 57 ms | 71 ms | 2.1 |
| 2,000/s | 34.5 ms | 96 ms | 121 ms | 5.0 |

The README used the separate latency run, the worse of the two.
Both runs decided the same 159,780 actions with the same outcomes, and their p99 differs
by a factor of 21. In each run the slow decisions recorded by the eight worker processes
fall at about the same moment (about 4.0 s into one, 18.5 s into the other), and the
longest Python garbage collection was 1.3 ms. The workers share no state, so this points
to the whole machine stalling rather than to the checker, but what caused the stalls was
not measured.

What this settles: pausing the other stack does not make this laptop meet the targets
reliably. The p99 target can be met on it, the p99.9 target has not been met in any
run at this load,
and a dependable answer needs a machine with nothing else on it. Until then the targets
count as missed.

## The night before, with the Docker stack running

One pass, planned before it started and published as it came
out: `make bench`, then the latency part and the commit part on their own. The checker
includes decisions 0024 to 0026. Same machine, awake and on mains power with no heat
warning, but **still not quiet**: load average 3.4 to 5.6 at the start of the three parts
(8 to 14 in the runs below), with a Docker stack from other work using about one core.

| Measure | Measured | Target | Status |
|---|---|---|---|
| Decision latency at 8,000/s offered (no flush) | p50 0.65 ms, p99 27.8 ms, p99.9 52.8 ms (in the full run: 25.8 and 56.6 ms) | p99 <= 5, p99.9 <= 20 | **misses** |
| Proof verification, cold | p50 0.22 ms, p99 0.28 ms | p99 <= 1 ms | meets |
| Tree build, 50,000 leaves | 24.3 ms, 2.4% of one core at 50,000/s | published | |
| Throughput, one process, batches of 32 | 2,686/s (3,423/s written but not flushed) | published | |
| Throughput, one node (8 processes), batches of 32 | 7,622/s, 238 flushes/s | published | |

Durable commit curve (every answer waits for its full flush):

| Offered | Answer p50 | p99 | p99.9 | Mean batch |
|---|---|---|---|---|
| 200/s | 8.4 ms | 23 ms | 35 ms | 1.1 |
| 400/s | 9.7 ms | 114 ms | 182 ms | 1.2 |
| 1,000/s | 25.3 ms | 69 ms | 93 ms | 2.2 |
| 2,000/s | 36.3 ms | 129 ms | 183 ms | 5.1 |

The tail of the commit curve moves a lot from run to run: at 400/s the p99 was 32 ms in
the full run and 114 ms in the separate one. The differences from the older figures below
are mostly the machine being less busy, not the code getting faster. The decision
targets are not met here; the section above has the run with the Docker stack paused.

## Results with durable records, 2026-12-21

Since `docs/durability.md`, a decision ends only when its receipt is flushed to the
region's log (`F_FULLFSYNC`, group commit). These are the numbers that count. The
earlier in-memory results are kept below because they show the checker's own cost.

Same machine, again **not quiet** (load average 8 to 15 during the runs).

| Measure | Measured | Target | Status |
|---|---|---|---|
| Throughput, one process, batches of 32 | 1,882/s (2,529/s with the log written but not flushed) | published | |
| Throughput, one node (8 processes), batches of 32 | 4,223/s, 132 flushes/s | published | |
| Latency at 8,000/s offered (8 x 1,000/s) | p50 775 ms, p99 6,458 ms | p99 <= 5, p99.9 <= 20 | **misses: offered load is above durable capacity, so the queue grows for the whole run** |
| Latency at 2,000/s offered (8 x 250/s) | p50 56 ms, p99 1,386 ms, p99.9 1,748 ms; mean batch 7.7, flush-batch service p50 20 ms | p99 <= 5, p99.9 <= 20 | **misses** |
| Latency at 500/s, one process, full flush | p50 21 ms, p99 368 ms; flush-batch service p50 4.5 ms, p99 39 ms | | misses |
| Same, plain `fsync` (not power-safe on macOS; does not gate) | p50 0.9 ms, p99 26 ms | | for comparison only |
| Proof verification, cold | p99 1.17 ms (0.31 ms on the earlier run) | p99 <= 1 ms | misses on this run; it does not touch the log, so this is machine load |

Device flush rate, measured on its own: 349 full flushes/s with one writer, 530/s
in total with eight. A full flush costs 2.9 ms median and 5.1 ms p99 with the machine
otherwise idle. Every decision waits for at least one flush, so on this drive the
5 ms p99 target cannot be met with local full flushes, at any load, even before the
machine noise. This is a property of a consumer SSD without power-loss protection,
not of the checker.

Decision 0006 (owner, 2026-12-21): split. `make bench` now gates the decision (check, seal, log append, state update, no flush) against B3, and publishes a durable commit curve at several offered loads with no frozen target. Replication is the production design, for a later milestone. The options weighed were:

- **A drive with power-loss protection** (enterprise NVMe), where a flush returns
  from the drive's protected cache in tens of microseconds.
- **Replication instead of a local flush**: an answer waits until the record is in
  the memory of a quorum of replicas in separate failure domains (Raft-style), and
  each replica flushes in the background. Durability then means "survives the loss
  of a minority of replicas", which is the usual trade in payment systems.
- **Changing the target**: keep B3 for the decision itself and publish a separate,
  larger budget for the durable commit.

## Results after the split (decision 0006), 2026-12-21

Same machine, load average 9 to 14 during the runs.

| Measure | Measured | Target | Status |
|---|---|---|---|
| Decision latency at 8,000/s offered (check, seal, log append, state update; no flush) | p50 2.6 ms, p99 189 ms, p99.9 249 ms | p99 <= 5, p99.9 <= 20 | **misses on this run** |

The decision now includes writing the log frame, which costs CPU: one process went
from 4,229 decisions/s (no log) to about 2,550/s (log written, not flushed). On a
machine already at load 10, 8,000/s offered is close to what eight processes can
serve, so arrivals queue. Whether B3 holds for the decision on a quiet machine is
still open. The quiet reference run (owner's machine with the other stack paused,
or a CI runner) is the next measurement this needs, and `make bench` stays out of
`make verify` until then.

Durable commit curve (published, no target; every answer waits for its full flush):

| Offered | Answer p50 | p99 | p99.9 | Mean batch |
|---|---|---|---|---|
| 200/s | 7.7 ms | 23 ms | 39 ms | 1.1 |
| 400/s | 11.3 ms | 84 ms | 106 ms | 1.2 |
| 1,000/s | 25.9 ms | 146 ms | 216 ms | 2.2 |
| 2,000/s | 37.5 ms | 119 ms | 150 ms | 5.3 |

So on this laptop, a caller should allow tens of milliseconds, and up to a few
hundred at the tail, for a durable answer. That is the budget the gateway's
`check()` timeout has to respect.

## Results without durable records (superseded), 2026-12-21

Machine: Apple M2 (4 performance and 4 efficiency cores), 16 GB, macOS (Darwin
23.1.0), Python 3.13.5, cryptography 45.0.4. The machine was **not quiet**: load
average 7.6 to 16 during the run. A Docker stack from other work (gateway,
identity server, database, object store and a local Kubernetes cluster), a browser
and the search indexer were running.

| Measure | Measured | Target | Status |
|---|---|---|---|
| Proof verification, cold | p50 0.23 ms, p99 0.31 ms, max 1.07 ms | p99 <= 1 ms | meets |
| Tree build, 50,000 leaves | 24.8 ms, 2.5% of one core at 50,000/s | published | |
| Throughput, one process | 4,229 decisions/s | published | |
| Throughput, one node (8 processes) | 19,291 decisions/s | published | |
| Decision latency at 8,000/s | p50 0.47 ms, p99 31.3 ms, p99.9 78.7 ms | p99 <= 5, p99.9 <= 20 | **misses on this run** |

**Scaling arithmetic, not a measurement:** the 50,000 decisions per second peak is
a design assumption. At 19,291/s per node, 50,000/s needs ceil(50,000 / 19,291) = 3
such nodes, before any headroom. Nothing here measured 50,000/s.

## Why the latency tail misses, and what it is not

The median decision is under half a millisecond. The tail comes from stalls that
hit every worker at the same instant: in one diagnostic run all four workers had a
single decision take about 40 ms of its own processing time within the same 20 ms
window, 5.5 s into the run. Separate processes stalling together points at the
machine, not the code. The collector was ruled out directly: the harness times
every garbage-collection pass, and none exceeded 1.3 ms.

The same code met the p99 target with one worker (4.5 ms) and with four workers
(2.8 ms, p99.9 24 ms) during quieter moments. So the latency targets are not yet
shown met or missed on quiet reference hardware. The gate stays strict: `make bench`
fails, and is kept out of `make verify` until a reference run on a quiet machine
(or the CI runner) settles it.

## Two checker fixes the benchmarks forced

Both leave every frozen outcome unchanged; `make verify` (51 frozen steps, 510,000
canary verdicts, 100,000 attenuation chains) passes after each.

1. **Grant hash computed once** (found by the revocation harness). A grant's identity
   hash was recomputed on every read, and the spend checks read it once per ledger
   entry: 130 ms per decision at a 2,000-entry ledger.
2. **Spend index.** Each decision scanned the region's whole ledger four times
   (market exposure, velocity window, notional, region share), so cost grew with
   the ledger: 524 decisions/s on one process with about 5,000 entries. Region state
   now keeps per-grant running totals derived from the append-only ledger: spend,
   spend per market, and sorted action times for the velocity window. The ledger is
   still the record; the index is a cache over it, rebuilt from any newly appended
   entries before each decision, and a test checks it against a full scan. One
   process went from 524 to 4,229 decisions/s.
