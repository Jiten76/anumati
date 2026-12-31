# Running Anumati as a service

Two processes, a bills desk for bank and wallet payments, three keepers if one machine is not enough, and one check afterwards. The reference-stack repository runs them behind its gateway.

| Command | What it does |
|---|---|
| `python -m anumati.authority` | issues signed revocations and a heartbeat every half second; an operator revokes with `POST /v1/revoke` |
| `python -m anumati.decider` | decides one region's payments: `POST /v1/check` returns the receipt |
| `python -m anumati.bills` | signs one grant for each bill, so an agent pays only what is owed |
| `python -m anumati.keeper` | keeps a copy of a region's decision log, for one decider at a time |
| `python -m anumati.payment_watch` | runs all the time: names a payment at the bank that nobody allowed, says when it cannot see, and stops nothing (decision 0033) |
| `python -m anumati.cases` | keeps every alarm until a person has answered it, and tells the next person if nobody does (decision 0034) |
| `python -m anumati.drill` | once a day: a planted case for every rule, against the services as they run (decision 0035) |
| `python -m anumati.payment_audit` | matches a venue's own list of orders to the proven receipts, the caps and the gateway's log |

The rules each one keeps are at the top of its source file. In short:

- One thread decides, in order. Two copies of one payment cannot both be allowed, and two payments cannot both spend the last of a limit.
- The receipt is on disk before the answer leaves. After a crash the decider recovers from its log.
- Any answer other than a receipt means: block. The caller retries with the same action id.
- The decider answers 503 until it has read every revocation. If the revocation service falls silent later, payments are denied after 2 seconds.

## Bills

The person signs a grant to the desk (`platform:payables`) that names every payee. It goes into
the desk's `--root` file and into the deciders' grants. The desk's token is in
`ANUMATI_DESK_TOKEN`, and the authority knows it from `ANUMATI_DESK_TOKENS`.

- `POST /v1/bills` with `payee`, `number`, `amount_minor`, `currency`, `from_us` and `until_us`
  returns the grant's hash. The caller needs a token from `ANUMATI_CLERK_TOKENS` or
  `ANUMATI_PERSON_TOKENS`. No answer, or 503: send the same bill again.
- 409 with `"a_person_can_allow_it": true` means that the bill looks like one that is already there.
  A person sends it again with `"another": true`.
- `POST /v1/withdraw` with `payee` and `number` revokes a bill. It works within 2 seconds.
- Never give an agent one of these tokens. Give it the grant's hash.

**When a payment failed, came back or was too small.** Start the desk with `--deciders` and `--bank`
(token in `ANUMATI_BANK_TOKEN`), and give the deciders `ANUMATI_DESK_TOKENS`.

- `python -m anumati.life --log ... --bills ... --transfers ...` names what is not in order. Run it on a schedule.
- `--clerk-alone-minor` limits what bookkeepers enter in a day without a person. Without it, a stolen bookkeeper's
  login is worth the person's whole grant. `--clerk-bill-minor` is the same for one bill. 5,000 and 25,000 dollars fit a firm with about ten bills a day.
- `POST /v1/again` with `payee`, `number` and `until_us`, with a person's token, returns a grant for
  what is missing. It is refused while an earlier payment is not final at the bank.
- If the bank states that a payment never came and never will, add
  `"never_came": {"<action id>": "<the bank's statement>"}`. It counts ten days after the yes, once the
  permission is over.

The rules and what stays open are in [decision 0029](decisions/0029-the-life-of-a-payment.md).

What this does not stop is in [decision 0028](decisions/0028-pay-only-what-is-owed.md).

## When something looks wrong

Nothing here stops payments by itself. An alarm goes to a person, and the person stops one named scope.

1. Run `anumati.cases` with `ANUMATI_ALARM_TOKENS`, `ANUMATI_PERSON_TOKENS` and `ANUMATI_DRILL_TOKENS`. `--tell` is where a new alarm
   goes, `--tell-next` where it goes when nobody answered within `--answer-within-s` (15 minutes unless set). Without `--tell-next` it says at its start that nobody else is told.
2. Give the watcher and the desk `--cases` and a token in `ANUMATI_ALARM_TOKEN`.
3. `GET /v1/open` lists what waits. Send the alarm to the desk, `POST /v1/blocks/plan` with `{"alarm": ...}`. It answers what
   each scope would stop, what was already allowed, and whether two people are needed. For a payment that never asked Anumati it answers that no block helps: call the bank.
4. `POST /v1/blocks` with `scope`, `why` and `at_most_minor`, the largest sum you agree to stop. If it is more by now, nothing happens. Over
   `--block-alone-minor` a second person sends `/v1/blocks/confirm` within 15 minutes.
   `"not_finished": true` means that the withdrawals are not all sent yet. The desk goes on trying. Send the same request again to see whether it is done.
5. Withdraw the wrong bills, then `POST /v1/blocks/lift` with `id` and `why`. What is still owed goes on once. The answer names what cannot, and why.
6. `POST /v1/answer` to the alarm desk with `what` (`false alarm`, `stopped` or `handled outside`) and `why`.

`python -m anumati.blocks FILE --mark MARK` reads the log and checks it. Keep the `mark` of an answer somewhere else.

Once a day run `python -m anumati.drill`. Make its permissions once with `--make`. Name its login with `--drill-login` at the desk and at every decider, with a token of its own in `ANUMATI_GATEWAY_TOKENS`: then it can do nothing but the test. If it fails or does not come, that is an alarm too.

## A new or changed account

Start the desk with `--payees FILE`, and the first time with `--known FILE`: a list of `{"supplier", "number", "accounts"}` as they are today. Do not put it
in the grants folder. From then on no bill is signed for another account until somebody has called the supplier, even if the person's grant names it (decision 0036).

Start every decider with `--only-desk platform:payables`. Without it, a permission that a person signs straight to an agent is paid without the desk and without a call.
With it, a permission of that kind in the grants folder keeps the decider from starting, and one that the authority hands out is left out.

1. Whoever gets the mail sends `POST /v1/payees/ask` with `supplier`, `account` and `why`, and `replaces` if the old account is to be closed. A number that came
   with the mail goes into `said_number`. It is refused if somebody says they called it.
2. The people get the alarm `call_back_due`. `GET /v1/payees` says which number to call. **Let the supplier read the account out. Do not read it to them.**
3. Another person than whoever asked sends `POST /v1/payees/called` with `id`, `said` (`yes` or `no`) and `heard`. Two people have to call if the number is younger than 30 days
   or not on record. In the second case, or if the number is said to be lost, each looks it up alone and sends `number` and `source`. Answer the alarm afterwards, or it goes on to the next person.
4. The person's grant has to name the account too. Neither is enough alone.

A new telephone number is asked for with `number` in place of `account`, and is confirmed at the old one.

**At the bank.** No part of this sees a payment made with the bank's own key before it is made. Ask the bank for a list
of allowed payees, a daily limit and a second approval, and ask in writing whether they hold for payments that come through its API.

## Notaries, against whoever runs this

Have at least three, each run by somebody else, each with `python -m anumati.keys FILE` and
`python -m anumati.notary --name n1 --key FILE --data DIR`. Their `ANUMATI_HERALD_TOKENS` holds one
token for each log: `r01=...,withdrawals=...`.

- Give the decider and the revocation service `ANUMATI_NOTARIES` (the addresses) and their own
  `ANUMATI_HERALD_TOKEN`. Only hashes are sent. Payments do not wait for it.
- `SAW ANOTHER` on standard error means that this log is not the one a notary saw. Find out who changed it.
- An auditor who is not the operator runs `python -m anumati.outside_audit` and `python -m
  anumati.payment_audit`, with the person's keys and grants from the person. It can run while payments
  go on. If the files come from another machine, run it with `--ask-first FILE`, have the files copied
  only then, and give it `--answers FILE`.
  `not_seen_yet` counts records too young to judge. If it is more than a few, run it again in five minutes.
- Whoever withdraws a permission keeps the record in the answer and gives it to the auditor (`--held`).
- Start the revocation service with `--key` on a new file, and the decider with its public half in `--authority-key`.

What this cannot find is in [decision 0030](decisions/0030-a-dishonest-operator.md).

## More than one machine

Run three keepers on three machines, and the decider on two, each decider with
`--keepers http://k1:8097,http://k2:8097,http://k3:8097`. Give the gateway both decider
addresses. The rules and how they were checked are in
[decision 0027](decisions/0027-one-decider-at-a-time.md).

- One decider is in charge. The other says `"standby": true` and takes over when a majority of
  the keepers have heard nothing for 2 seconds. Taking over too early is safe, only wasteful.
- The one standing by reads along (decision 0032), so taking over does not take longer when the log is long.
  Its `/healthz` says `"missing"`, how many decisions it does not have yet, and `"withdrawals_read"`. Watch
  both: a standby that is far behind takes that much longer. After **both** deciders stopped, the first one
  back reads everything from the first decision on.
- An answer leaves once two of the three keepers have its record on disk. With one keeper lost
  payments go on; with two lost there are no answers, and none are lost.
- A decider that was replaced stops with exit code 70. Let a supervisor start it again: it
  then stands by and takes the keepers' log. Records it had that the keepers do not have
  are moved to a file `<log>.aside-...`, never deleted.
- `KEEPER FORGOT` in the output means a keeper came back with fewer records than it had
  confirmed. It is filled again. Find out why: two such keepers at once lose decisions.
- To move an existing region to new keepers, start one decider once with `--first-start`.
  Without it a decider that has a log refuses empty keepers.

## A log put back from a backup

Each answer names the log it is based on (`"log": {"length", "mark"}`), and the gateway sends the
last one back as `"seen"`. A decider whose log does not hold that decision writes
`<log>.behind`, stops, and refuses to start until the log holds it. This works with one
machine too. Find the newer log; do not delete the `.behind` file to get going, because the
decider would then forget what was spent. A fresh region needs fresh gateway state as well.

## Clocks

Keep every machine's clock set. If one goes wrong (decision 0031):

- A decider goes by the later of its own clock and the authority's. One that is behind brings nothing back.
- The authority says on standard error when its clock jumps, and does not believe it for 30 seconds. After a
  laptop wakes up, payments are refused for that long.
- If the authority did believe a clock that ran ahead, payments are refused with `clock_skew` until the real time
  gets there. To go on sooner, start it on a new file with a new `--key`, give that key to the deciders, and
  withdraw again whatever was withdrawn.

**Changing to this version.** Change the deciders and the authority first, then the desk: its bills now carry
`per_action_floor_minor`, which older ones refuse. Bills signed before have no least amount.

## What it does not do

- Without keepers there is no fail-over: while the decider is down, its region pays for nothing.
- Keepers trust a token, and what a decider with that token writes. A stolen token can stop a region or write false records.
- The set of keepers is fixed. Replacing a lost one means starting an empty one at the same address.
- If every gateway lost its state at the same time as the log was put back, nothing notices.
- Grants in files are read at start, and a new one needs a restart. Bills do not. The keys of those who sign are read at start only.
- The keys are the synthetic harness keys: anyone can derive them. They show the mechanism and protect nothing.
- Plain HTTP with a token per caller. It belongs on a private network.
- The revocation file and the decision log only grow, and a restart reads all of both. The decider keeps the name of every decision in memory.
