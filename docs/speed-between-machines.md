# How fast is an answer when separate machines must agree?

Status: written 2026-12-30, before any run on separate machines. **Not run there yet.** No speed claim may
be made for this version of Anumati until it has.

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
