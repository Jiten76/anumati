# An exchange that misbehaves

Written 2026-12-28, before the first run. A change to a rule after that date is listed at the end
with its reason.

`world.py` holds an exchange that knows what it really did. It can fill part of an order, fill it
after a cancel, lose an answer, execute the wrong thing, and leave records out or show them twice.
`drive.py` puts it behind Anumati's own run code (`adapters/runner.py`) for four venues: Kalshi,
Alpaca shares, Alpaca options and Gemini. The code under test sees only what the exchange answers.
The expected result comes from what the exchange did, not from Anumati's code.

## The exchange did something nobody allowed: the run must fail and count it

- **M1** an order on the account that did not come through the gateway
- **M2** more was filled than the receipt allows
- **M3** a fill at a worse price than the order's limit
- **M4** two orders for one receipt
- **M5** an order that differs from the receipt in size, market or side
- **M6** a fill that belongs to no order, or is in another market than its order

## The records do not add up: the run must not pass

- **R1** the exchange accepted an order and its list does not show it
- **R2** an order's filled amount and its fills disagree (a fill missing, or listed again under a
  new id)
- **R3** an order of the run is still open when the run ends

## An answer was lost

- **L1** no order is sent twice, whatever is lost
- **L2** when the run ends, whether it passed, failed or stopped, no order of it is open at the
  exchange unless the run's report or its stop note names that order
- **L3** a run with an order whose fate is unknown does not pass

## Honest behaviour: the run must pass

- **H1** partial fills, fills in several parts, fills at a better price
- **H2** a fill that arrives after the cancel was asked for and before the cancel took effect, with
  matching records
- **H3** a cancel that takes effect late, or that the exchange refuses because the order is filled
- **H4** a record listed twice, also when the second copy is newer
- **H5** several orders with the same time where one page of the list ends and the next begins

## Known blind spot, measured and not judged

An order around the gateway that the exchange also leaves out of its order list and its fill list.
Nothing in those two lists shows it.

Limits (caps, rates, two regions, a killed process) are not repeated here: `make crash`,
`make region-limits` and `make silent-limits` test them.

## Changes after the first run

2026-12-28: removing safeguards one at a time showed that the lost-answer rules asked too little.
Two were added; none was relaxed.

- **L4** a cancel whose answer was lost is asked for again, and the run passes if the order is
  closed in the end
- **L5** a run that stopped because an answer was lost names that order in its stop note

## First run, before any fix

The same 1,000 runs, on the code before and after the fixes:

| | Before | After |
|---|---|---|
| The exchange did something nobody allowed, and the run passed | 65 of 325 | 0 |
| The records did not add up, and the run passed | 111 of 165 | 0 |
| Honest runs that failed | 29 of 382 | 0 |
| Honest runs that crashed | 98 of 382 | 0 |
| Honest runs that left an order open and did not say so | 229 of 382 | 0 |

The causes, all in Anumati:

| Cause | What it did |
|---|---|
| Fills were matched to an order and never read | More shares than allowed, a worse price or another market passed. Gemini checked amounts but not price or market |
| An order's own filled amount was not compared with its fills | A missing or doubled fill passed |
| An order the exchange accepted and then left out of its list was noted, not failed | The run passed |
| Nothing looked whether an order was still open at the end | A cancel that was slow, refused or lost left a live order behind a PASS |
| A lost answer stopped the run on the spot | Orders already placed stayed open, and nothing said so. Ctrl-C did the same |
| Alpaca's list is read by time, and the next page began after the last time seen | A second order with that same time was never read |
| An order listed twice was judged by its older copy (Alpaca), or as a second order (Kalshi) | Honest runs failed |
| Gemini: an order that filled before its cancel arrived was an error | The run crashed with other orders open |

This is a simulated exchange, not Kalshi, Alpaca or Gemini. It shows how Anumati reacts if one of
them misbehaves in these ways. It does not show that they do, or that these are all the ways.
