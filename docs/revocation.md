# Revocation across twelve regions

How Anumati gets a revocation to every region, how it is measured, and what the
M1 harness shows. The rule itself is SPEC B6 to B8 and decision 0002; this page
is the mechanism and the evidence. Everything here is synthetic and local: twelve
processes on one machine, talking through OS pipes, with injected delay. It says
nothing about a real network.

## The rule, in one paragraph

A revocation issued at `issued_at` takes effect at `issued_at + T`, with T = 2 s.
Each region keeps a watermark W: every revocation issued at or before W is known
there. For an action at time t, a region decides only if W >= t - T; otherwise it
denies `stale_revocation_view`. So a region either knows every revocation already
in effect or refuses to decide, and an allow after the effective time cannot
happen. A slow region loses availability, never correctness.

**Two clocks.** `issued_at` is on the authority's clock and t on the region's. The checker takes the later of t
and W to decide whether a revocation is in effect or a grant has run out, and the running decider takes W plus the
time since that record came. A region whose clock is behind therefore brings nothing back
([decision 0031](decisions/0031-what-was-believed-unchecked.md)).

## The records

One revocation authority issues a single stream of signed records:

```
{"schema": "anumati.revocation-record/0", "seq": 41, "issued_at_us": ..., "kind": "revoke", "grant": "<grant hash>"}
{"schema": "anumati.revocation-record/0", "seq": 42, "issued_at_us": ..., "kind": "heartbeat", "grant": null}
```

- `seq` increases by one per record; `issued_at_us` strictly increases.
- A heartbeat every 50 ms lets watermarks move when nothing is revoked.
- Signature: Ed25519 over `anumati.revocation/0`, a `0x00` byte, then the body's
  canonical bytes, written as 128 lowercase hex characters. The harness key is
  `signer:revocation-authority` (synthetic; derived like every harness key).

## What a region does with them

- A record that fails its signature, or is malformed, is not received at all. It
  does not count and does not block the real record with the same `seq`.
- Records are applied strictly in `seq` order. One that arrives early waits.
- W is the `issued_at` of the last applied record. Because the region holds every
  record up to that one, W means exactly what the rule needs.
- A duplicate `seq` is ignored.
- Revoking a grant revokes every grant below it (SPEC A4): the checker looks for a
  revocation of any grant in the action's chain.

Code: `src/anumati/revocation.py` (records, `RegionView`), used unchanged by each
region process in `src/anumati/regions.py`.

Each region also writes every decision to its durable decision log before
answering (`docs/durability.md`). The region loop takes everything waiting,
applies revocation records first, then decides all waiting actions with one
flush. Afterwards the auditor checks that each region's log holds exactly the
receipts that region answered with.

## The published delay distribution

Each record's delay from the authority to each region, drawn independently:

| Part | Value |
|---|---|
| Base, per region (ms) | r01 2, r02 8, r03 15, r04 25, r05 35, r06 45, r07 60, r08 75, r09 90, r10 110, r11 130, r12 150 |
| Jitter | lognormal, median 10 ms, sigma 0.8 |
| Spike | with probability 1%, add uniform 200 to 1,000 ms |
| Drop | with probability 0.5%, the record is lost and resent after 500 ms (it can be lost again) |

The same table is written into every report (`build/revocation/report.json`,
key `latency`). Delays are drawn from a seeded generator; thread and process
timing on the machine is not seeded, so two runs give close but not identical
numbers.

Because records apply in order, one late record holds back every record after it
in that region. That head-of-line wait, across twelve regions, is why the median
visibility (about 0.6 s) is far above the median one-way delay.

## What is measured, and by whom

The auditor trusts no region's state. It takes only:

- the authority's signed records (each signature checked), and
- the sealed receipts every region wrote (each leaf hash checked).

**Violation:** a receipt with decision allow, decided at or after a revocation's
effective time, whose delegation chain contains the revoked grant. Target: 0.

**Visibility:** for each revocation, the time from `issued_at` until the last region
applied it with no gap before it. This comes from each region's own log, so it is a
measurement of the harness, not evidence about anyone. The p99 target is 2,000 ms.

## Scenarios

| Scenario | What happens | Pass condition |
|---|---|---|
| baseline | 1,000 revocations, 30 actions each, densest within 100 ms of each effective time | p99 visibility at or under 2,000 ms; 0 violations; every revocation reaches every region |
| partition | r07 receives nothing for 6 s, then everything is released out of order | 0 violations; r07 denies `stale_revocation_view` while cut off; every revocation held at least 2 s shows as over the SLO |
| forged | for a fifth of revocations, a heartbeat with the same `seq`, signed by the wrong key, arrives first | every forgery rejected in every region; every real revocation applied; 0 violations |

The partition scenario misses the SLO on purpose: it shows the measure registers a
miss, and that a miss costs availability (stale denies), not correctness.

## Results (M1, local, 2026-12-20, 8 cores)

| Scenario | Revocations | Decisions | Visibility p50 / p99 / max | Over 2 s | Allows after effective time | Stale denies | Forged / rejected |
|---|---|---|---|---|---|---|---|
| baseline | 1,000 | 30,000 | 592 / 1,091 / 1,396 ms | 0 | 0 | 0 | 0 / 0 |
| partition | 200 | 6,000 | 2,007 / 6,051 / 6,121 ms | 101 | 0 | 248 (all r07) | 0 / 0 |
| forged | 200 | 6,000 | 551 / 1,297 / 1,396 ms | 0 | 0 | 0 | 44 / 528 |

Synthetic, harness seed 20261220. Reproduce with `make revocation`.

## Does the harness notice a broken region?

`--weaken` switches off one region safeguard. Each must produce violations:

| Safeguard switched off | Scenario | Allows after effective time |
|---|---|---|
| Gap-free watermark (trust the newest record) | baseline | 6,443 |
| Gap-free watermark | partition | 1,262 |
| Watermark check (region claims a current view) | partition | 106 |
| Record signature check | forged | 568 |

Trusting the newest record fails even with no fault injected: a region that jumps
over a gap throws away the late record when it finally arrives.

## A finding along the way

The first harness runs showed decisions taking hundreds of milliseconds, enough
to trip the 500 ms clock-skew check. The cause was in the checker's data model, not
the harness: a grant's identity hash was recomputed every time it was read, and the
ledger loops in `check()` read it once per ledger entry. A grant now keeps its own
copy of its body and computes the hash once. A decision against a 2,000-entry
ledger went from about 130 ms to about 0.7 ms, with every frozen outcome unchanged.
The checker still scanned the region's ledger on each decision; the benchmark
step replaced those scans with a spend index (`docs/benchmarks.md`).

## A second finding: the feed must not wait behind the disk

When decisions became durable, each region flushed its log once per decision and
read its pipe one message at a time. Twelve regions sharing one drive's full flushes
(about 500 a second in total) left revocation records queued behind decision
flushes: baseline visibility p99 went from about 1.1 s to 13.6 s, with 0 violations,
because the watermark rule failed closed. Applying every waiting record before
deciding, and deciding every waiting action with one flush, brought it back to
1.1 s. A durable region has to keep its revocation feed off the commit path.
