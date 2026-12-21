# 0006: The decision latency target and the durable commit are measured apart

Status: **DECIDED 2026-12-21 by the owner: split, with replication as the later production design.** No frozen file changes: `decision_p99_ms` and `decision_p999_ms` keep their values and now name the decision only.

## The conflict

SPEC B3 sets decision p99 at or under 5 ms and p99.9 at or under 20 ms. SPEC B5 (no record, no action) became durable on 2026-12-21: an answer waits until its receipt is flushed to the region's log (`docs/durability.md`). On the owner's laptop a full flush (`F_FULLFSYNC`) alone costs 2.9 ms median and 5.1 ms p99 with the machine idle, so no durable answer can meet B3 there at any load (`docs/benchmarks.md`).

## Options considered

1. Storage with power-loss protection, where a flush costs tens of microseconds. Cannot be shown on this machine.
2. Replication: answer once a quorum of replicas in separate failure domains holds the record. The usual design in payment systems; a large build.
3. Split: B3 applies to the decision (check, seal, log append, state update); the durable commit is measured and published as its own budget, with the machine named.

## Decision

Option 3 for M1. Option 2 is the production design, to be built as its own milestone with a crash and partition harness of its own. Option 1 may appear only as a deployment note, never as a claim.

## What changes

- `make bench` gates decision latency (no flush) against B3 and publishes a durable commit curve (several offered loads, full flush), with no frozen target.
- Nothing published may present the decision number as end-to-end answer latency.
