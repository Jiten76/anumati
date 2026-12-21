# Benchmarks

Local harness only. Every number is from a synthetic workload (seed 20261221) on
the machine named with it, never a claim about production. Run with `make bench`;
the raw report is `build/bench/report.json`, which records the hardware and the
load average when the run started.

## What is measured

A **decision** is everything a boundary does per action: `check()`, build the
receipt body, seal it (canonical encoding and leaf hash at decision time), and
record the outcome in region state. Workers are separate processes on one machine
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

## Results, 2026-12-21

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
