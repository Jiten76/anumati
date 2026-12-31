# How fast is an answer when separate machines must agree?

Status: the rules below were written before the run. Run once, on 30 December 2026, with commit `b565244`.
**800 calls a second passed. The takeover failed,** and is changed since ([decision 0032](decisions/0032-the-standby-reads-along.md));
the change was tested on one computer only, not on separate machines.

## Result, 30 December 2026

Seven rented machines in three zones of one Google region: hosts and load machine with 8 cores, the others with 4.
Every run is in [results/speed-between-machines-2026-12-30.jsonl](../results/speed-between-machines-2026-12-30.jsonl).

| Calls a second | Three keepers: slowest of three runs, 99 of 100 within | 999 of 1,000 within | Rule | One machine, no keepers (one run): 99 of 100 within |
|---|---|---|---|---|
| 50 | 6.7 ms | 59.4 ms | passed | 3.7 ms |
| 100 | 5.8 ms | 58.4 ms | passed | 3.5 ms |
| 200 | 6.5 ms | 16.2 ms | passed | 3.5 ms |
| 400 | 8.9 ms | 57.4 ms | passed | 3.8 ms |
| **800** | **16.2 ms** | **166.1 ms** | **passed** | 6.1 ms |
| 1,600 | no measurement | | | 33.7 ms |

- **1,600 a second was not measured.** The load machine started calls too late in all nine tries. It kept up alone
  and against one machine, so the likely reason is that answers took too long for the calls it can have open.
- **Run 4 failed.** The decider in charge was killed under 100 calls a second. 4,148 of 6,000 calls got no yes, and
  the other decider was still not in charge about 75 seconds later. The log held about 1.1 million decisions and a new decider
  read all of them first. Measured on a laptop afterwards, that reading takes 0.094 ms for each decision.
- **Run 5 passed.** All 1,144,097 yes answers, those around the kill included, are in the files of all three keepers,
  each once, and the three files are the same byte for byte. It was started by hand, because the failed run 4 had ended the script.
- By the rule, a pass in which one run fails is not a pass of the whole test. It has not been repeated.

`docs/benchmarks.md` times the decision inside one process. It leaves out what a gateway waits for since
decision 0027: the call over the network, the record on this decider's disk, and the same record on the
disks of two of three keepers. `tools/machines_speed.py` times all of that, from the moment a call was due
until its answer is read.

## Machines

The machines of the reference stack's rented test, after one another with Yukti's part, never at the same time.

| Runs | On |
|---|---|
| keepers 1, 2, 3 | host-1, host-2, host-3, each in another zone |
| deciders a and b | gateway-1 and gateway-2 |
| the revocation authority | support |
| the calls | load |

## Runs, in this order

1. **The load machine alone**, against a target that says yes at once.
2. **Three keepers:** 50, 100, 200, 400, 800 and 1,600 calls a second, 60 s each, three times each. It stops
   after the first rate that does not pass.
3. **One machine, no keepers**, the same rates, once each. The difference is the price of agreeing.
4. **The decider in charge is killed** under 100 calls a second.
5. **The keepers' own files** are compared with every yes that the load machine was given.

## The rule

A rate counts only if all three runs meet all of this:

- every call is allowed,
- 99 of 100 are answered within 100 ms, 999 of 1,000 within 500 ms,
- the load machine started 99 of 100 calls no more than 20 ms late. If not, it is no measurement at all: it is
  published as such and repeated, at most twice, however fast or slow the answers were.

These limits are ours and new: no frozen target covers a whole answer (decision 0006). The result is the highest
rate that counts, whatever it is. Run 4 passes if the other decider takes over and every call gets its yes;
how long the longest wait was is reported. Run 5 passes only if each yes is held by at least two keepers and
none twice. One wrong answer there makes the whole test a failure, however fast it was.

Every run is published. There is one pass. If a machine breaks, that is reported and the pass starts over.

## What it does not show

One region, made-up agents, no bank, no weeks of use. The calls come straight from the load machine, not through
the gateway. On a laptop (`tools/machines_speed.py here`) it shows that the test works; those times are no result.
