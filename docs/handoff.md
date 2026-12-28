# Handoff to the second line (M6)

Anumati is the first line: it decides each money movement and writes a receipt. Sakshi, Yukti and Pramana are the second line: they check Anumati's work from evidence Anumati did not get to edit. This note says what each of them receives, what it should do with it, and what is not built yet. Nothing in those three repositories was changed in M6.

Everything below was tested against simulated adapter runs (in-process venues, harness keys, simulated clock). These handoff files have not been built from a live run. The first live run, on Alpaca paper trading, came later (2026-12-28, `docs/alpaca.md`).

## What is frozen

- **Receipt schema v1** (`anumati.receipt/1`), frozen 2026-12-22. The file is `schema/receipt-v1.json`, its SHA-256 is in `schema/receipt-v1.sha256`, and `tests/test_schema_v1.py` fails if either changes or drifts from the code. Any change is v2.
- **Card receipts use v2,** frozen at the M13 sign-off, 2026-12-23 (decision 0018). An export names the receipt schema its run used. Sakshi, Yukti and Pramana must accept v2 before they can read a card run; nothing changes for the other rails.
- **One rule changed from the draft:** `action.action_id` must be 64 lowercase hex. It is derived from the agent's principal and its idempotency key (`src/anumati/ids.py`), never chosen by the agent. `check()` refuses any other form before deciding.
- The proof, hour statement, region root and second root formats are unchanged and frozen with v1.

## How to produce the files

```bash
PYTHONPATH=src python3 -m anumati.handoff build/alpaca/<check folder>/sim /path/to/new/folder
```

This writes `sakshi.json`, `yukti.json` and `pramana.json`. It refuses to overwrite a folder. The input is any adapter run folder (simulated or live) written since M6: it needs `rail-records.jsonl` and `grants.json`, which the runner now saves.

The export decides nothing. It carries Anumati's receipts and the rail's own records side by side, but not Anumati's own reconciliation result, so a consumer cannot just copy Anumati's answer.

## Sakshi: did anything move without a proven allow?

**Receives** `sakshi.json`:
- `decided`: one row per receipt (action_id, decision, reason, rail, venue, amount, time);
- `independent`: one row per record from the rail itself (`source: rail_venue_log`), an order naming its `action_id` and a fill naming its order;
- `proofs` and `hour_signer`, so Sakshi can check each allow itself.

**Joins on `action_id`.** Each adapter sets the rail's idempotency key or client order id to the receipt's `action_id`, so the rail's record names its receipt. This is a single-field join. It differs from Sakshi's current join, which matches on (action, host, method, path) and the nearest time.

**States, using Sakshi's names and defaults:**

| Rail record | Proven allow receipt | State | Final |
|---|---|---|---|
| present | present | corroborated | allow |
| present | absent, or the receipt was a deny | unreported | deny |
| absent | present | uncovered | gate |
| any | proof fails | unreported | deny |

The run verdict is the worst single state, as in Sakshi.

**Stand-in:** `src/anumati/second_line.py::sakshi_reconcile`. Tests: `test_sakshi_flags_execution_without_allow` (a gateway that forwards denies gives 27 unreported rail records in a simulated run, verdict DENY), an order placed around the gateway, an edited allow, and an allow the rail never saw.

**Not built:**
- Field-level `contradicted`, except on card records, whose amount, currency, merchant, category, country and kind are compared, and whose charges are added up. Elsewhere, where the rail moved a different amount or side than was allowed. Anumati's own reconciliation does this per rail (`judge` in each adapter). Sakshi needs a field map per rail to do it independently.
- Sakshi's `ReportedAction` and `LogRecord` types are not used. Wiring this in means a new record source (`rail_venue_log`) and an ingest parser in Sakshi.

## Yukti: does every delegation stay inside its parent?

**Receives** `yukti.json`:
- `envelopes`: every grant as a flat Yukti task envelope, keyed by grant hash. Capabilities are `rail:<rail>` and `<rail>.<field>:<value>`; targets are venues; payees go in `data_egress_grant`. Dimensions Anumati has no use for are empty.
- `delegation_spans`: one `{"action": "delegate", "agent", "child_agent", "parent_grant", "child_grant", "delegated_grant"}` per hop. This is the shape `is_delegation` already recognizes.
- `roots`, `limits` (the money caps), `chains_in_receipts` and `signed_grants` (bodies, signatures, public keys).

**Rule:** `delegation_escalation` as Yukti runs it today: every child value must be covered by the parent, by exact name.

**Stand-in:** `src/anumati/second_line.py::yukti_delegation`. On the simulated Alpaca run it finds the three bad chains the canaries plant:
- the orphan grant;
- the grant rooted at an agent;
- the widened subagent.

**A gap this found.** The widened subagent canary only raises the notional cap. Yukti's envelope has no number dimensions, so the rule Yukti has today does not see it. The stand-in catches it with a separate cap check, labelled `limit_escalation (proposed; not a Yukti rule today)`. Yukti needs either a cap dimension or that rule before it can catch this class. Anumati's own checker denies it at the boundary (`scope_widened`) either way.

**Not built:** Yukti does not check grant signatures. The signed grants are included in the file if it ever should.

## Pramana: is the evidence complete, anchored and freshly tested?

**Receives** `pramana.json`:
- `proofs`, `hour_roots`, `hour_signer`, `receipts` (a count) and `receipt_hours`;
- `canary_runs`: each run's time and, per canary class, attempts, denied as expected, and forwarded.

**Checks in the stand-in** (`src/anumati/second_line.py::pramana_assess`):

| Control | Pass when | Fails closed on |
|---|---|---|
| `PRA.LOG.CN02` | every proof verifies against the pinned key, one proof per receipt, every receipt hour has a signed root | any failed proof, a missing proof, or any hour with no signed root (fail, not "not achieved") |
| `anumati.canary-freshness` (proposed for Pramana) | the latest canary run is younger than the limit (default 24 hours) and every class was denied as expected with nothing forwarded | a stale run, no run, or any leak |

**Differences from Pramana today:**
- Pramana's `LOG.CN02` reads a hash-chained `ledger.jsonl` and an SSH-signed tip anchor. Anumati's evidence is a Merkle tree with an Ed25519-signed hour root under a harness key. Wiring this in means a second evidence reader in Pramana.
- Publishing hour roots to `evidence-anchors` (out-of-band) is not done.
- Pramana has no canary concept. Its nearest rule is the age check (`age_days_gt`) used for refresh schedules, which fits canary freshness.

## Limits

- The stand-ins show the handoff works end to end. They are not Sakshi, Yukti or Pramana, and they share no code with them.
- Every result above is from simulated runs. The export has not been tried on the live Alpaca paper recording.
- The export files are not signed. Their content is checkable: receipts through proofs, and grants through their signatures.
