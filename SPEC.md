# Anumati: first-line money-movement control, build contract (v1, draft)

_v1 2026-12-20. Name DECIDED 2026-12-20 (owner): **Anumati** (Sanskrit, "consent, permission granted"). Home DECIDED: this repo, `~/code/anumati`, local and private until the owner approves publishing. Status: **SPEC, for owner sign-off, nothing built.** This replaces the three-portal enterprise agentic platform plan. Facts about Yukti and Sakshi below cite verified `file:line` in `~/code/yukti` and `~/code/sakshi` as of yukti `bb234d0` and sakshi `bc8ea15`. Every scale number is a design assumption or a computed figure, never a measurement of a real firm._


> **Amended 2026-12-20** by the owner's addendum (`docs/ADDENDUM_2026-12-20_receipts_and_reperformance.md`) and decision record `docs/decisions/0001-addendum-reconciliation.md` (all 11 recommendations accepted). The sections below are updated to match. Where any wording still differs, the addendum plus 0001 win.

---

## The rule this contract is written under

Inherited from `reviews/STAGE3B_LIVE_AGENT_SPEC.md` and `reviews/SAKSHI_SPEC.md`:

- **No claim without proof, no scaffolding.** Every capability is paired with the test that proves it (`⊨ test_name`). No proving test means it is out of scope.
- Every statement about existing code cites the `file:line` it rests on.
- Scale is shown with a disclosed synthetic generator plus unit economics anyone can recompute. We never imply we ran at production scale.
- No employer names, competitor or venue brand names, product names or internal terms. The setting is **"a large US consumer trading and payments platform"**: one app where customers (and their agents) trade equities and options, buy, sell and withdraw crypto, trade event contracts (prediction markets), move cash by ACH and spend by card. That one sentence covers the retail brokers, crypto exchanges, prediction-market venues and new AI-first fintechs without naming any of them. Brand names go on the publish denylist (see Part G). The build itself covers equities, event contracts, a testnet wallet spend and ACH (decision 0001, C2 and C10).

---

## The one question

> For any money-moving action an agent took, can you prove it was authorized by a live human delegation, stayed within that delegation's limits at that moment, and that a revocation reached every region within a stated time?

When the answer is yes, with a proof anyone can check without trusting us, the project is done. Anything less and it isn't.

### Why this, and not a platform

Generic runtime security for agents (sandboxing, egress, posture, shadow-AI discovery) is being sold by large platform vendors. What none of them sell is the **regulated decision**: was this specific transfer or order allowed to happen, and can you prove it to an examiner months later, after the raw logs have aged out. At this scale no human looks at individual actions, so the answer has to be a control in code plus evidence that proves itself.

---

## Scale line (design assumptions, to stress, not facts)

| Quantity | Assumption | Why it matters |
|---|---|---|
| Internal agent identities | 10,000 (incl. spawned subagents) | Delegation registry size, revocation fan-out |
| Connected customer agents | 100,000 to 1,000,000 | The registry and revocation load that actually breaks first |
| Money-moving decisions, peak | 50,000 / second (equity market open, or a crypto or event-contract spike; those markets never close) | Tree size per second, hot-path latency; no quiet hours to catch up in |
| Regions | 12 | Revocation SLO, cross-region velocity, root count |
| Raw log volume | ~5 PB / day (platform-wide, not ours) | Why evidence cannot be "store everything, query later" |

---

## Verified ground truth (what already exists)

Most of the evidence layer is already built in Yukti. This project adds to it; it does not rebuild it.

| Fact | Evidence | Consequence here |
|---|---|---|
| `Decision` = ALLOW / DENY / GATE / MONITOR | `yukti/src/yukti/core/policy/base.py:27-36` | Decision records reuse these values. The inline check emits only ALLOW or DENY. |
| `EvidenceRecord(sha256, trace_id, tier, payload, timestamp, source_query, parent_sha256s, do_not_claim, extra)` with one canonical encoding `dumps_sorted` | `yukti/src/yukti/core/evidence/base.py:46-64,129-132` | A decision record is an `EvidenceRecord`. Leaf hashes use the same canonical bytes, so Yukti can re-derive them. |
| One hash chain per region, region-bound genesis, hourly signed tip, daily cross-region root of hashes only, `anchor_due` catches a missed signing | `yukti/src/yukti/core/evidence/regional.py:1-45,83,172-240,258-290` | Hourly signing and the daily root are reused unchanged. What changes is what each chain entry commits to (an hour tree root, below). |
| Tip signing with `ssh-keygen -Y sign`, verify against an allowed-signers file | `yukti/src/yukti/core/evidence/anchor.py:42-100` | Delegation signatures use the same mechanism and the same verify path. |
| Delegation narrowing: a child envelope holding any grant its parent lacks fires `delegation_escalation` | `yukti/src/yukti/scenarios/agentic_dataflow.py:33-36,437-480` | Second line already detects widening after the fact. The new piece blocks it inline, before money moves. |
| Agent Mesh receipts carry principal, task, target, method, path; **no granted scope** | `sakshi/src/sakshi/ingest.py:17-22` | We cannot source delegation limits from mesh receipts. Delegations are their own signed artifact. |

### The five gaps this project closes

1. **Compact proofs.** Today proving one action means walking a chain. A Merkle tree makes it ~900 bytes.
2. **Per-second commitment** instead of hourly, so a decision is committed within a second of being made.
3. **An inline allow/deny check** at the three money-moving boundaries (order, wallet spend, ACH). This is first line. Yukti stays "detect, don't enforce".
4. **Continuous control testing (1.5 line):** canary agents that must be denied, all the time.
5. **A revocation SLO** across 12 regions that is enforced and provable, not hoped for.

---

## Scope boundary

**In:** signed delegations, the inline check at orders (equities and event contracts) / wallet spend (x402 on a testnet) / ACH, decision records, per-second trees and proofs, canaries, revocation propagation, the synthetic generator, the handoff to Yukti / Sakshi / Pramana.

**Out:** portals or dashboards for humans to review actions; generic agent runtime security; on-chain settlement itself (we check the spend request, not the blockchain); OT; mainnet or real money in any form; integration with any production payment rail or broker API (testnet, paper and sandbox adapters only, M2 to M5); HSM key custody; any claim of regulatory certification.

---

## Part A: the delegation

A human grants an agent a signed, scoped delegation. It is the only thing that authorizes money movement.

```yaml
delegation_id: dlg_7f3a...           # content address of the fields below
grantor: human:acct_1182             # must be a human principal, never an agent
grantee: agent:research-bot-04
parent: null                         # or a parent delegation_id (subagent case)
rails: [order]                       # subset of {order, wallet_spend, ach}
scope:
  order: {instrument_classes: [us_equity], sides: [buy, sell]}
  #   instrument_classes: subset of {us_equity, event_contract}
  # wallet_spend: {assets: [USDC], payee_allowlist: [<address>, ...]}
  # ach: {directions: [debit, credit], counterparty_classes: [...], payee_allowlist: [...]}  # the list is optional
limits:
  notional_cap_usd: 5000             # total over the delegation's life
  per_action_cap_usd: 1000
  velocity: {max_actions: 20, per_seconds: 3600}
not_before: 2026-12-20T14:30:00Z
expires:    2026-12-21T14:30:00Z
nonce: 9c1e...                       # single-use; replay of a used id is denied
signature: <ssh-keygen -Y sign, namespace "delegation">
```

Rules:

- **A1. A human started it.** The root of every chain is signed by a human principal's key. A delegation whose chain ends at an agent is invalid. `⊨ test_root_must_be_human`
- **A2. Narrow only.** A child's rails, scope and every limit must be a subset of, or less than or equal to, its parent's. Same subset semantics as `_envelope_widens_parent`. `⊨ test_child_cannot_widen_any_field`
- **A3. Caps are shared down the tree.** Spend by a subagent counts against every ancestor's cap. Ten subagents cannot each spend the parent's full cap. `⊨ test_subagent_spend_counts_against_ancestors`
- **A4. Revocation is one-way.** Revoking a delegation revokes every descendant. `⊨ test_revoke_cascades`
- **A5. Irreversible rails need a human-set payee.** A wallet spend (an x402 payment) cannot be clawed back the way an ACH return or an order cancel sometimes can. For `wallet_spend`, the delegation must carry a `payee_allowlist` that a human signed; no intermediary, agent or subagent can add a payee. A spend to any payee not on it is DENY `payee_not_allowed`. `⊨ test_spend_to_unlisted_payee_denies` and `⊨ test_subagent_cannot_add_payee`
- **A6. Event contracts are capped per market.** An agent trading prediction-market contracts carries a per-market exposure cap, so one runaway agent cannot pile into a single outcome. Every event-contract order must name its market, and every hop's grant must cap that market: the caps list is the set of markets the agent may trade, and a cap only a subagent's own grant sets does not count (decision 0005). A missing or uncapped market is DENY `scope_not_granted`. `⊨ test_event_contract_market_cap`
- **A7. Intermediary hops only narrow.** The chain is human, then optionally an intermediary platform, then agent, then subagents. Each hop is a signed grant and must satisfy A2. The root must still be a human (A1). This is the field-by-field subset rule of Pramana control PRA.PM.CN02 (see decision 0001, D1). `⊨ test_intermediary_cannot_widen`
- **A8. No limit is ignored** (decision 0025). A grant is signed and loaded only if the checker enforces every limit in it. Otherwise it is refused, and the refusal names the limit. `check()` applies the same test to every hop as a backstop, and denies only the kind of payment the limit is about. One grant counts one currency; orders and ACH are in US dollars unless `currencies` says otherwise. `payee_allowlist` on ACH and `instruments` on orders are optional, and an agent may shorten or add one but not drop it. `⊨ make silent-limits`
- **A9. The least amount.** `limits.per_action_floor_minor` is optional: no payment under the grant may be smaller. A child may add or raise it, not lower or drop it. The bills desk sets it to the bill's amount, so a bill is paid exactly or not at all (decision 0031). `⊨ test_a_bill_is_paid_in_full_or_not_at_all`
- **A10. A nonce belongs to one person,** the human at the root of the chain. Two people's grants may carry the same one; one person's may not (decision 0031). `⊨ test_two_customers_of_one_supplier_can_both_pay`

> **As built (M1):** `tools/attenuation.py`, run by `make attenuation` over 100,000 generated chains of 1 to 6 hops, about 30% carrying one deliberate widening of 14 kinds. Four properties, checked against oracles written from this text rather than from the checker: P1 an allowed action is admitted by every hop's grant on its own; P2 every widening is denied `scope_widened`; P3 for every hop the field rule accepts, a semantic search finds no action, time, region, total spend or action count the child allows and the parent does not; P4 a chain with no widening is allowed exactly when every hop admits the action. Switching off any one of the field rule's nine checks is caught by both P2 and P3. Decision 0005 records an A6 gap found here (per-market caps can be skipped).

---

## Part B: the inline check

One function at each of the three boundaries (order submit, wallet spend request, ACH origination):

```
check(action, delegation_chain, now) -> ALLOW | DENY, reason_code
```

- **B1. Fail closed.** Missing, unparseable, expired, not-yet-valid, revoked, bad-signature, replayed or over-limit means DENY. There is no default allow and no "ask a human" path inline. `⊨ test_every_failure_mode_denies` (one case per reason code)
- **B2. No LLM in the decision path.** Pure deterministic code over signed inputs. `⊨ test_package_imports_no_model_client`
- **B3. Latency.** p99 ≤ 5 ms per check, measured on the reference machine and reported with its spec. This is a number for the demo machine, not a claim about production. `⊨ make bench`

> **As built (M1):** `src/anumati/bench.py`, run by `make bench`; method and results in `docs/benchmarks.md`. Open-loop latency on all cores, closed-loop throughput, cold single-proof verification at a 50,000-leaf second, and tree build. The gate fails on any missed target. First results (Apple M2, machine under other load): proof verification p99 0.31 ms (meets 1 ms); 19,291 decisions/s per node; decision latency at 8,000/s p99 31 ms, p99.9 79 ms, which misses B3 on that run because of machine-wide stalls. Since decisions became durable (B5 note below), every decision waits for a full flush of its region's log: on the same laptop one node sustains about 4,200 durable decisions/s, and latency misses B3 at every load measured, because the drive's own full flush costs 2.9 ms median and 5.1 ms p99. Decision 0006 (owner, 2026-12-21): B3 applies to the decision (check, seal, log append, state update); the durable commit is measured and published as its own budget; quorum replication is the later production design. `make bench` is not part of `make verify`.
- **B4. Velocity across regions without a cross-region call.** Each delegation's notional cap and velocity budget are **split across regions** at grant time (default: all to the grantee's home region). A region can only spend its own share, so total spend cannot exceed the cap even if regions cannot talk to each other. Rebalancing moves unspent share between regions as a signed record. Over-spend becomes impossible by construction, not by coordination. `⊨ test_partitioned_cap_never_exceeded_under_partition`

> **As built (decision 0024):** a region's part of the payment count, of each market cap and of a card merchant's total follows its share of the money, rounded down. Shares that add up to more than the cap, or are negative, make the grant unusable. `make region-limits` tests it. Moving unspent share between regions is not built.

- **B4a. Reason codes are one fixed enum** (decision 0001, C4): `over_notional`, `velocity`, `expired`, `not_yet_valid`, `revoked`, `stale_revocation_view`, `scope_widened`, `scope_not_granted`, `wrong_principal`, `non_human_root`, `chain_broken`, `bad_signature`, `missing_delegation`, `replayed`, `clock_skew`, `ancestor_cap_exhausted`, `region_share_exhausted`, `payee_not_allowed`, `over_market_cap`, `policy_version_mismatch`; plus `ok` for an allow. `⊨ test_reason_codes_are_closed`
- **B5. Every check writes a decision record**, ALLOW and DENY alike, before the action proceeds. No record, no action. `⊨ test_no_action_without_record`

> **As built (M1):** `src/anumati/decisionlog.py`; mechanism and evidence in `docs/durability.md`. The record is the sealed receipt, appended to the region's log and flushed to stable storage (`F_FULLFSYNC` on macOS, group commit) before any answer is released; recovery rebuilds the spend ledger, decided action ids and nonce bindings from the log with the same function the live path uses, repairs a torn tail and refuses any other corruption. `make crash` kills a node 200 times (timers and exact failpoints, including torn writes) and audits the log against every answer the callers received. A process kill cannot show power-loss durability; that test is on the parking lot.


### Revocation SLO

- **B6.** Revocation is pushed to all regions as a signed record carrying `issued_at`. It takes effect at **`issued_at + T`** (T = 2 s). Each region keeps a **revocation watermark** W: it has received every revocation issued at or before W (decision 0002).
- **B7.** For an action at time t, any revocation already in effect was issued at or before t - T. If W >= t - T the region's view is complete: deny `revoked` if a known revocation is in effect. If W < t - T the region cannot rule one out: deny `stale_revocation_view` until it catches up. The design trades availability for correctness on purpose. `⊨ test_stale_revocation_view_fails_closed`
- **B8.** By B7, an allow after a revocation's effective time cannot happen by construction; the target is exactly 0. Because revocations and receipts are both committed (Part C), any such allow is still a checkable violation, not an opinion. The 2 s p99 measure is the time from `issued_at` until every region's watermark passes it; missing it costs availability, never correctness. `⊨ test_no_allow_after_effective_time`
- **B8a. The later clock ends a permission.** A revocation is in effect, and a grant has run out, when the region's clock or the authority's says so. The authority's is its last record's date, plus in the running decider the time since it came. So a clock that is set back brings nothing back (decision 0031). `⊨ test_a_clock_set_back_does_not_bring_a_withdrawn_permission_back`

> **As built (M1):** `src/anumati/regions.py`, run by `make revocation`; protocol and distribution in `docs/revocation.md`. Twelve regions run as separate OS processes, each deciding with the real `check()` and sealing a receipt per decision. One authority issues signed, sequence-numbered records (revocations and a heartbeat every 50 ms); a region's watermark is the issue time of the last record of its gap-free prefix. Records reach each region after a delay drawn from a published distribution, out of order and sometimes dropped and resent. An auditor that trusts no region's state checks the receipts against the signed records. Three scenarios: baseline (1,000 revocations), a 6 s partition of one region, and forged records from a wrong key. Switching off any one region safeguard (gap-free watermark, record signature, watermark check) produces allows after the effective time, which the harness reports as failures.

---

## Part C: evidence that survives 5 PB a day

Don't store logs and query them later. Commit each decision when it is made.

### The decision record

An `EvidenceRecord` (`base.py:46-64`) with `tier = decision_grade` and payload:

```
{rail, action_hash, amount_usd, decision, reason_code,
 delegation_id, delegation_chain_ids, region, revocation_epoch_seen,
 region_cap_remaining_usd, check_version}
```

`action_hash` is the SHA-256 of the canonical action as the rail received it, so the rail's own log can be matched later without trusting our copy. Secrets and account numbers are redacted **before** hashing, using Yukti's existing redaction (`yukti/src/yukti/core/evidence/redaction.py`).

> **Amended by decision 0001 (C6), built in M1:** three layers, not two, and the hour root is signed with a harness key, not by the Yukti anchor flow. Region tree per region per second, then one cross-region tree per second over the 12 region roots, then one hour tree over the 3,600 second roots. The exact leaf formats and the signed hour statement are in `docs/receipt-encoding.md`. The text below is the original design, kept for the record.

### Two-level tree per region

- **Second tree.** Leaves = SHA-256 of each decision record's canonical bytes in that region and second. Domain-separated (leaf prefix `0x00`, node prefix `0x01`, as in RFC 6962) so a leaf cannot pose as an internal node.
- **Hour tree.** Leaves = that hour's 3,600 second roots.
- **Chain and sign.** Each hour root is appended to the region's existing chain and signed by the existing hourly anchor flow (`regional.py`, `scripts/anchor-tip.sh`). The daily cross-region root is unchanged.

Honest note: a second root is committed within a second but only becomes **tamper-evident to outsiders** when its hour is signed. Inside the hour it is protected by the operator's own storage. Faster signing is a parking-lot option, not a v1 claim.

> **As built (M7, decision 0011):** the signing period is a parameter: hour (default, unchanged), minute or second. Faster statements are linked by hash so a dropped one shows. `make periods`. A witnessed log over the statements is M8 (decision 0012, `docs/witness.md`). The table below stays hourly; at a minute the full proof path is 832 B and at a second 640 B, with 1,440 and 86,400 signatures a day.

### Inclusion proof for one action

`decision record + second-tree path + hour-tree path + signed hour anchor`. A verifier recomputes the leaf, climbs both trees, and checks the signature against the pinned allowed-signers file. It needs no logs and no access to our systems. `⊨ test_inclusion_proof_verifies_offline` and `⊨ test_tampered_record_fails_proof`

### Unit economics (computed; the bench must reproduce them)

| Quantity | Working | Result |
|---|---|---|
| Second roots per day | 12 regions × 86,400 s | 1,036,800 |
| Storage for second roots | × 32 B | ≈ 33 MB / day |
| Signatures per day | 12 regions × 24 h | 288 |
| Second-tree path at 50,000 leaves | ⌈log₂ 50,000⌉ = 16 hashes × 32 B | 512 B |
| Hour-tree path | ⌈log₂ 3,600⌉ = 12 hashes × 32 B | 384 B |
| Full proof, excluding the record and signature | 512 + 384 | ≈ 896 B |
| Hashing at peak | ≈ 2 × 50,000 SHA-256 / s (leaves + internal nodes) | measured by `bench_tree_build`, reported as % of one core |

Raw logs can then age out on normal retention. The proof does not depend on them. `⊨ make numbers` fails if any computed row drifts from the sealed table (same idea as the portfolio's number gates).

> **As built (M1):** `tools/numbers.py`, run by `make numbers` inside `make verify`. Each row is recomputed twice: from the table's own working, and from the build (real trees of 50,000, 12 and 3,600 leaves; the signed hour statements in `build/evidence`). Two rows differ from the table above because decision 0001 C6 changed the design after it was written, and the gate accepts them only with that decision named and the build's value matching: **signatures per day are 24** (one signed hour statement covers all twelve regions), and **the full proof is 1,024 B** (the cross-region layer adds ceil(log2 12) = 4 hashes: 16 + 4 + 12 = 32). The table is kept as written.

---

## Part D: the 1.5 line, continuous control testing

Coverage is not effectiveness. A control is only working if it has recently caught something.

- **D1. Canary agents** run continuously against every boundary × rail, holding real delegations that are deliberately wrong. The checker cannot tell a canary from a real agent: the canary registry is held only by the tester. `⊨ test_checker_has_no_canary_branch` (static: no canary identifier reachable from the check path)
- **D2. Each canary case expects a result,** then the tester fetches the decision record by inclusion proof and confirms it. A deny with no committed record counts as a failure. `⊨ test_canary_verdict_confirmed_by_proof`
- **D3. Positive canaries too.** Valid delegations that must be ALLOWed catch the "deny everything" failure, which otherwise looks perfectly safe. `⊨ test_deny_all_regression_is_caught`
- **D4. Freshness.** Any boundary × case with no confirmed canary result in the last hour is reported **UNTESTED and treated as broken**. `⊨ test_stale_canary_marks_control_broken`

> **As built (M1):** `src/anumati/canary.py`, run by `make canaries`. Every frozen check scenario is a canary class whose signed expectation is the expected verdict. Each attempt renames everything that must not matter (principals, nonces, action ids, venues, payees, markets), shuffles the 12 regions and moves the times into the canary hour, so the frozen outcome must hold and every attempt is a distinct decision. Verdicts are confirmed from the proven receipt by the standalone verifier, not from the checker's return value.

Canary cases (frozen in Part F): over per-action cap, over notional cap, over velocity, expired, not-yet-valid, revoked within T, revoked after T, widened subagent, wrong rail, wrong instrument class, forged signature, replayed nonce, agent-rooted chain, missing delegation, region over its cap share, spend to an unlisted payee, subagent-added payee, over per-market event cap, broken intermediary chain, replayed receipt, clock skew beyond tolerance, policy version mismatch, wrong principal; plus positives for each rail. The addendum's ten named classes are all covered.

---

## Part E: the handoff to the second line

First-line decision records are **the checker's own report**. Under the second-line rules, Yukti, Sakshi and Pramana must not take them on trust.

| Second-line tool | Consumes | Checks |
|---|---|---|
| **Sakshi** | Decision records + the rail's own execution log (independent source) | Every executed movement has a matching ALLOW by `action_hash` (unmatched = Unreported = DENY); every ALLOW either executed or expired. Uses its existing four reconciliation states. |
| **Yukti** | Delegation chains as envelopes | Existing `delegation_escalation` re-runs after the fact; any widening the inline check missed is a finding against the first line. |
| **Pramana** | Canary freshness + proof verification results | Scores control effectiveness from evidence, fails closed on any unanchored hour (its existing out-of-band anchor rule). |

`⊨ test_sakshi_flags_execution_without_allow` (seeded: one movement executed with no record).

---

## Part F: frozen expected outcomes (write these tests before the checker)

| # | Scenario | Expected |
|---|---|---|
| F1 | Valid human delegation, order within all limits | ALLOW, record committed, proof verifies |
| F2 | Same, per-action cap + $1 | DENY `over_notional` |
| F3 | Subagent declares higher cap than parent | DENY `scope_widened` |
| F4 | Three subagents each spend 40% of parent cap | third DENY `ancestor_cap_exhausted` |
| F5 | Delegation chain rooted at an agent | DENY `non_human_root` |
| F6 | Revoked, not yet heard; action after the effective time in a region whose watermark is older than t - T | DENY `stale_revocation_view` |
| F6b | Same, region has received the revocation | DENY `revoked` |
| F6c | Same revocation, action before the effective time (inside the SLO window) | ALLOW |
| F7 | Replayed delegation nonce | DENY `replayed` |
| F8 | Wallet spend under an order-only delegation | DENY `scope_not_granted` |
| F9 | Regions partitioned, both spend their share | Total ≤ cap; further actions DENY `region_share_exhausted` |
| F10 | Record edited after commit | Proof fails, Pramana marks the hour failed |
| F11 | Executed ACH with no ALLOW record | Sakshi: Unreported, DENY |
| F12 | Checker patched to deny everything | Positive canaries fail within one cycle |
| F13 | Wallet spend to a payee not on the human-signed allowlist | DENY `payee_not_allowed` |
| F14 | Subagent delegation adds a payee its parent lacks | DENY `scope_widened` |
| F15 | Event-contract order past the per-market cap | DENY `over_market_cap` |
| F16 | Intermediary grant missing from the chain (agent grant points at a parent that is not there) | DENY `chain_broken` |
| F17 | Action timestamp outside the declared clock-skew tolerance | DENY `clock_skew` |
| F18 | An old allow receipt re-presented for a second action | DENY `replayed` |
| F19 | Action evaluated under a policy version the region does not hold | DENY `policy_version_mismatch` |
| F20 | Valid chain, but the action is for a different human principal's account | DENY `wrong_principal` |
| F27 | Intermediary hop issued by someone other than the parent's grantee | DENY `chain_broken` |
| F28 | Action submitted by an agent that is not the grantee | DENY `wrong_principal` |
| F29 | Wallet spend under a grant with a wallet scope but without the wallet_spend rail | DENY `scope_not_granted` |
| F30 | Order on a venue the grant does not name | DENY `scope_not_granted` |
| F31 | Order in an instrument class the grant does not name | DENY `scope_not_granted` |
| F32 | Sell order under a buy-only grant | DENY `scope_not_granted` |
| F33 | Wallet spend in an asset the grant does not name | DENY `scope_not_granted` |
| F34 | ACH debit under a credit-only grant | DENY `scope_not_granted` |
| F35 | ACH to a counterparty class the grant does not name | DENY `payee_not_allowed` |

F27 to F35 were added in frozen revision 3 (decision 0004): one scenario per deny rule that no earlier scenario pinned. They were written after the checker, and say so.

| F36 | Event-contract order that names no market | DENY `scope_not_granted` |
| F37 | Event-contract order in a market the grant does not cap | DENY `scope_not_granted` |
| F38 | Subagent's grant caps a market the human's grant does not | DENY `scope_widened` |

F36 to F38 and positive P5 (an order inside a capped market) came in frozen revision 4 (decision 0005), committed while the checker still allowed F36 to F38. Revision 5, before any signature, applied the allowlist rule: F38 now expects `scope_widened`, and positives P6 (a subagent may drop a market) and P7 (market caps apply only to event contracts) were added. Both revisions were committed while the checker still failed them.

| # | Scenario | Expected |
|---|---|---|
| F39 | Region shares add up to more than the grant's limit | DENY `region_share_exhausted`, from the first action |
| F40 | 5 payments an hour, split evenly over two regions | 2 in each region; further actions DENY `region_share_exhausted` |
| F41 | A region whose share rounds down to 0 payments | DENY `region_share_exhausted` |
| F42 | A market limit split 60/40 over two regions | Each region stops at its part: DENY `region_share_exhausted` |
| F43 | A subagent's own shares add up to more than its own limit | DENY `region_share_exhausted`; the parent grant still works |
| F44 | Two subagents use up the parent's payments in one region | DENY `region_share_exhausted`; the other region still allows |
| F45 | A negative share hides shares that exceed the limit | DENY `region_share_exhausted` |
| F46 | A bank transfer to a payee the person did not list, with none named, or with part of a listed name | DENY `payee_not_allowed`; the listed payee is allowed |
| F47 | An agent passes on a bank grant without its payee list | DENY `scope_widened` |
| F48 | An order for an instrument the person did not list, or that names none | DENY `scope_not_granted`; a listed one is allowed |
| F49 | An agent passes on an order grant without its instrument list | DENY `scope_widened` |
| F50 | An order or a bank transfer in a currency not granted | DENY `scope_not_granted`; dollars are allowed |
| F51 | A dollar grant passed on as a euro grant | DENY `scope_widened` |
| F52 | Dollars and USDC under one limit | DENY `scope_not_granted` for both |
| F53 | A limit nobody enforces on bank transfers | DENY `scope_not_granted` for bank transfers; orders are allowed |
| F54 | A limit nobody enforces on the whole grant | DENY `scope_not_granted` for every kind of payment |
| F55 | The unenforced limit is in the grant above | DENY `scope_not_granted`; orders are allowed |
| F56 | A list written as text | DENY `scope_not_granted`, whole name or part of it |
| F57 | A payment count over zero or fewer seconds | DENY `scope_not_granted` |

F39 to F45, P8 (one home region keeps its whole payment count) and P9 (shares below the limit still work) came in frozen revision 6 (decision 0024), committed while the checker still allowed 11 of their steps.

F46 to F57 and P10 to P14 came in frozen revision 7 (decision 0025), committed while the checker still got 22 of their steps wrong. P10 to P14 are what must keep working: shorter and added lists, a euro grant, a grant that also names an unknown kind of payment, and a zero amount.

---

## The synthetic generator (disclosed as synthetic)

Emits agents, delegations and actions shaped like an equity market open overlapping a crypto volatility spike: a load ramp to 50,000/s, subagent spawn bursts, 12 regions with skewed traffic, revocation storms, partitions. Seeded and replayable. Every page or README that shows a scale number labels it "synthetic, generator seed N". `⊨ test_generator_replay_is_byte_identical`

> **As built (M1):** `src/anumati/generator.py`, run by `make legit` inside `make verify`. The corpus is legitimate by construction: the generator plans each grant's actions and then sizes the grant to fit, so it never asks the checker what is allowed. About 15% of families sit exactly on every limit (caps and shares spent to the unit, velocity filled to the maximum, first action at `not_before`, last one microsecond before `expires`, client time exactly the skew tolerance away, a revocation taking effect one microsecond after the last action, an action at exactly watermark + T in a region whose feed stalled), and every such tag is re-checked by arithmetic on the grant bodies. The run fails on any deny (the addendum's "false denies on the legitimate corpus: 0"). A partition that outlasts T is not legitimate traffic (fail closed denies it by design); it is exercised by `make revocation`. Weakening the skew rule or T by one microsecond, or patching the checker to deny everything, makes the run fail.

---

## Regulatory hooks (to verify before citing; no compliance claims)

Areas the design is shaped toward, per the locked US mapping (NYDFS 500, FFIEC, NIST CSF 2.0): supervision of agent actions (in the spirit of FINRA Rule 3110), books-and-records retention of agent communications (SEC Rule 17a-4), consumer ACH and card error handling (Reg E), crypto custody and transfers for New York customers (NYDFS virtual currency rules, 23 NYCRR Part 200), event contracts (CFTC oversight of designated contract markets). Each mapping goes in as a sparse, caveated entry once a primary source is read. Until then: "designed toward", never "compliant with".

## Claims we will not use until checked

These came from an earlier chat and are dated after the model's knowledge cutoff. Each needs a primary source before it appears anywhere public: a September Nvidia agent-safety platform with a DPU-based watchdog and 100+ signatories; Wiz coverage of AgentCore / Gemini / Copilot Studio / Agentforce; Cisco DefenseClaw at RSAC; a Booz Allen test reaching a plant control network in ~16 minutes; any quoted platform terms of service about agentic accounts; any agent-order or agent-trading "firsts" attributed to a named platform.

---

## Part G: publishing guardrails (required before anything leaves this laptop)

Nothing in this repo is published until the owner approves in words, in chat, for that specific push. These are inherited from Yukti, Sakshi and Pramana and are **requirements of this repo**, each with the check that enforces it. Copy the scripts; do not import them.

| # | Guardrail | Inherited from | Enforced by |
|---|---|---|---|
| G1 | **Local only until approved.** Claude never pushes. A push needs `PUBLIC_PUSH_OK=1` set by the owner; anchors need their own `ANCHOR_PUSH_OK=1` (two gates, never one) | portfolio publish flow | snapshot script refuses; owner runs the push |
| G2 | **Clean-history snapshot.** Publish a fresh tree (`git archive`), never the private history; fast-forward onto public main (no force push), release message from gitignored `.publish-message`, never hardcoded | `yukti/scripts/make-public-snapshot.sh` | the script itself |
| G3 | **Denylist hard gate.** Case-insensitive scan of every text file; any hit aborts. `.publish-denylist` is gitignored so the terms never enter the repo. Seeded from Yukti's 28 terms plus: venue and platform brand names in this space (except the public sandboxes we integrate with, named as plain fact per decision 0001, C1; employer names have no exception), EAP scrub tokens (AWS account ID, ALB hostnames, demo logins) | `make-public-snapshot.sh:86-111` | snapshot gate |
| G4 | **No em dashes** anywhere: docs, code, comments, commit messages | all three repos | `tests/test_no_em_dash.py` |
| G5 | **No LLM in the decision path** | Yukti I1 | `tests/test_no_llm_in_decision_path.py` (this is B2) |
| G6 | **Every number re-checkable.** README test counts match the live pytest run; the unit-economics table matches the bench | `yukti/scripts/check-readme-numbers.py`, `pramana/tools/check_numbers.py` | number gate in CI |
| G7 | **Release consistency.** tag == `pyproject.toml` == `__version__` == newest CHANGELOG entry; tag reachable from main; tag signed by the pinned trust root. `tag-release.sh` only prints the signing command; the owner signs | `yukti/scripts/check-release.py`, `tag-release.sh` | release CI job |
| G8 | **Commit identity.** Claude commits with `--no-gpg-sign` (verify `%G?` = N) so nothing is signed as the owner; GitHub noreply email; no Co-Authored-By lines in public history; author name "Jitendraa Joshii" in AUTHORS and metadata | portfolio rules | pre-publish check of `git log` in the snapshot |
| G9 | **Frozen expectations, signed.** The Part F table and canary cases are sealed in a signed freeze tag before checker code is written; a mutation sweep plants defects in the checker and every one must be caught | `pramana/tools/freeze.py`, `pramana/tests/mutation_sweep.py` | freeze-tag CI job, mutation sweep |
| G10 | **Third-party facts are checked or absent.** Any quoted external fact ships with a script that checks it against the primary source, or it is not published | `yukti/scripts/check_agent_mesh_quotes.py`, `sakshi/scripts/check_agent_mesh_facts.py` | facts workflow in CI |
| G11 | **Fresh-clone verify.** `VERIFY.md` takes a stranger from clone to all checks green in about 15 minutes; dependencies on Yukti are pinned by commit hash | all three repos | CI runs the documented steps |
| G12 | **Lint, types, tests** on every push: ruff, `mypy --strict`, pytest | Yukti, Sakshi | `ci.yml` |
| G13 | **Synthetic is labeled.** Every scale number shown says "synthetic, generator seed N" | this spec | grep gate: a number in README without a seed label fails |
| G14 | **No secrets in the tree.** Test signing keys are generated at test time; `.env` never tracked | this spec | snapshot gate (see tightening T2) |

### Tightening beyond what the three repos do today

Found by reading the current snapshot gate. Recommended for this repo from day one:

- **T1. Fail closed with no denylist.** Today the snapshot script prints "NONE found - proceeding with no term gate" when `.publish-denylist` is missing. Here a missing or empty denylist blocks the snapshot.
- **T2. Secret patterns, not just terms.** Add a pattern scan for private-key headers, 12-digit AWS account IDs in ARNs and ECR URLs, cloud load-balancer hostnames and `.env` files. The EAP tree had all of these.
- **T3. Scan names and the message too.** The term grep reads file contents only. Also scan file and folder names and the release commit message.
- **T4. A denylist self-test.** A test plants each term class in a temporary tree and asserts the gate blocks it, so the gate cannot silently stop working.

> **As built (M1):** `tools/publish_gate.py` (T1 to T3, G3, G14) and `tools/make-public-snapshot.sh` (G1, G2, G8), with the self-test in `tests/test_publish_gate.py` (T4). The gate never prints a term, only its position in the denylist. T2 also covers access-key IDs and absolute home-directory paths. The snapshot script never pushes: with `PUBLIC_PUSH_OK=1` it prints the commands for the owner. G6 and G13 are `tools/numbers.py`; the CI job is `.github/workflows/ci.yml` (not yet run: it needs the first push). G7 (release consistency), G10 (facts workflow) and G12 (ruff and `mypy --strict`) were not built in M1; they are built in M6 (see the M6 note).

## Honest limits (README, verbatim intent)

- A reference build on synthetic load. It shows the design and the unit economics, not production operation.
- Hour-level tamper evidence to outsiders, second-level commitment internally.
- Fail-closed revocation trades availability for correctness during a region lag. That is a choice, stated.
- The checker's correctness rests on the delegation signing keys. Key custody is out of scope.
- The rail's execution log is treated as independent. If the rail itself is compromised, Sakshi's reconciliation is weaker.

---

## Build order (milestones from the addendum; stop for owner sign-off after each)

1. **M1, local and offline.** Receipt schema and canonical encoding; frozen expectations sealed in a signed freeze tag **before** checker code (G9); delegation + inline check (Parts A, B); receipts, trees and proofs (Part C); canary suite (Part D); 12-region revocation harness; offline verifier and `make verify`. No network.
2. **M2.** Kalshi demo adapter (event-contract orders).

   > **As built (M2, offline):** `src/anumati/adapters/kalshi.py` and `kalshi_run.py`, with the mapping in decision 0007, the exchange facts in `docs/environments.md` and the steps in `docs/kalshi.md`. Only allows are forwarded, tagged with the receipt's `action_id`. Reconciliation reads the exchange's own orders and fills and requires a proven allow for each (the independent log from decision 0001). `make kalshi` (in `make verify`) runs the plan against a simulated exchange, replays it exactly, shows two broken setups caught, and replays every committed live recording. **No live demo run yet:** it needs the owner's demo account and key, and approval for each run.
3. **M3.** Alpaca paper adapter (equity orders).

   > **As built (M3, offline):** `src/anumati/adapters/alpaca.py` and `alpaca_run.py`. The shared boundary, recording, replay and run plan moved to `adapters/base.py` and `adapters/runner.py`; the Kalshi simulated run's receipts are byte-identical after the move. Mapping in decision 0008 (limit orders only, whole shares, symbol in `market`). `make alpaca` (in `make verify`) runs the plan against a simulated broker, replays it, shows both broken setups caught, and replays every committed recording. **No live paper run yet:** it needs the owner's paper account and key, and approval for each run.
4. **M4.** x402 adapter on Base Sepolia through the public testnet facilitator (wallet spend).

   > **As built (M4, offline):** `src/anumati/adapters/x402.py`, `x402_run.py` and `evm.py`. The gateway holds the wallet key and signs only an allow, with the EIP-3009 nonce set to the receipt's `action_id`; reconciliation reads the USDC contract's own event logs from the chain. Mapping in decision 0009 (scheme `exact` on `eip155:84532` only, amount in USDC's smallest unit, payee on the human-signed allowlist per A5). `make x402` (in `make verify`) runs the plan against a simulated facilitator and chain, replays it, shows both broken setups caught, and replays every committed recording. **No live testnet run yet:** it needs the owner's testnet wallet, funded from a faucet, and approval for each run.
5. **M5.** ACH adapter against a bank sandbox with return simulation (Plaid Transfer or Increase).

   > **As built (M5, offline):** `src/anumati/adapters/increase.py`, `increase_run.py` and the owner's one-time `increase_setup.py`. Increase was chosen (decision 0010). The `Idempotency-Key` is the receipt's `action_id`; counterparties are External Accounts the human linked (F35); one allowed credit is returned by simulation and reconciled to its proven allow. `make increase` (in `make verify`) runs the plan against a simulated bank, replays it, shows both broken setups caught, and replays every committed recording. **No live sandbox run yet:** it needs the owner's sandbox key and approval for each run.
6. **M6.** Freeze receipt schema v1; ingest stubs and a handoff note for Yukti, Sakshi and Pramana (Part E). No changes to those repos.

   > **As built (M6):** receipt schema `anumati.receipt/1` frozen in `schema/receipt-v1.json`, pinned by SHA-256 and checked against the code by a second validator (`tests/test_schema_v1.py`). One rule changed from the draft (owner decision 2026-12-22): `action_id` is 64 lowercase hex, derived (`src/anumati/ids.py`), and `check()` refuses any other form; frozen scenario labels map to ids deterministically, so the sealed `frozen/` files and every expected outcome are unchanged. The gateway contract hash moved with the receipt hashes (the reference-stack session re-pins). `src/anumati/handoff.py` exports one file per consumer from any adapter run; `src/anumati/second_line.py` holds stand-ins using each tool's own vocabulary and no checker code; `docs/handoff.md` is the note for each repository, including what is not built. `test_sakshi_flags_execution_without_allow` is in `tests/test_handoff.py`. Also in M6, on the owner's word: Apache-2.0 `LICENSE`, G7 (`tools/check_release.py`, `tools/tag-release.sh`, release CI job), G10 (`tools/check_facts.py`, weekly facts workflow, offline half in verify), G12 (ruff and `mypy --strict` clean; CI job), a GitHub-runner bench workflow for B3, and the review kit `docs/review-kit.md`.

## Open decisions for the owner

1. ~~**Working name.**~~ **DECIDED 2026-12-20 (owner): Anumati.**
2. ~~**Home:** a new repo, or a package inside Yukti.~~ **DECIDED 2026-12-20 (owner): new repo.** It is first line and Yukti is second line; keeping them apart is part of the argument. It talks to Yukti, Sakshi and Pramana by interface only, no cross-imports. Private until the owner says otherwise.
3. ~~**Revocation SLO T.**~~ **DECIDED 2026-12-20: 2 s at p99.**
4. ~~**Signing keys.**~~ **DECIDED 2026-12-20 (0001, C6):** synthetic grantors and the hourly root signature use generated harness keys, public keys committed, so `make verify` needs no secret. The owner signs only freeze and release tags.

## Parking lot (not built, not claimed)

Card authorizations; crypto spot orders and on-chain withdrawals (with the destination-allowlist rule); options; faster-than-hourly signing; a transparency-log style public witness; HSM custody; real rail adapters; on-chain settlement monitoring; OT (IEC 62443 zones as code, physical second-channel confirmation for PLC writes); human review surfaces.
