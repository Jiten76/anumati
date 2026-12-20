# Anumati addendum: delegation receipts and public reperformance

_Received from the owner 2026-12-20, saved verbatim. Conflicts with SPEC.md are listed in docs/decisions/0001-addendum-reconciliation.md; all 11 were decided by the owner on 2026-12-20._

Status: addendum to the existing Anumati build. Keep everything already built. This adds the next milestones, hard measures and the public test environments. If anything here conflicts with existing Anumati code, stop and list the conflict before changing code.

## The one question Anumati answers

For any money-moving action an agent took, can anyone prove that:

- a live human delegation authorized it,
- it stayed inside that delegation's limits at the moment of the decision,
- every hop between the human and the agent (intermediary platform, agent, subagent) only narrowed authority, never widened it,
- a revocation reached every region within the stated SLO, and no receipt was issued after it.

If the repo can prove all four with evidence that a stranger can recompute, the milestone is done. Anything less is not done.

## Line boundaries (do not blur)

- Anumati is first line and 1.5 line. It grants, checks at the boundary, issues receipts and tests its own controls continuously.
- Pramana defines controls as code. Before writing any scope or policy model, read Pramana's control definitions. If Pramana already models delegation scopes, import them. Do not redefine them in Anumati. Record the decision in docs/decisions.
- Yukti, Sakshi and Pramana consume Anumati's receipts and roots as second line. Do not change those repos in this milestone. Freeze the receipt schema first; their ingest comes after.

## Delegation receipt

Every decision at a money-moving boundary, allow or deny, produces one receipt. Minimum fields:

| Field | Meaning |
|---|---|
| receipt_id | Unique, content-derived |
| principal_ref | Salted hash of the human principal. No PII in receipts |
| delegation_chain | Ordered list of grant hashes: human, intermediary, agent, subagent |
| scope_evaluated | The effective scope after attenuation at each hop |
| action | Rail (order, wallet_spend, ach), venue, instrument or payee class, side, quantity, notional or amount, currency |
| decision | allow or deny |
| reason_code | Fixed enum. Deny reasons are specific (over_notional, velocity, expired, revoked, scope_widened, wrong_principal, chain_broken, replayed, clock_skew) |
| policy_ref | Hash of the policy version used, from Pramana where applicable |
| decided_at | Timestamp plus clock source and declared skew tolerance |
| region | One of the simulated regions |
| leaf_hash | Hash of the canonical receipt bytes, computed at decision time |
| root_ref | Filled when the window closes: region, window, Merkle root, inclusion proof |

Canonical encoding must be deterministic and documented so a third party can recompute leaf_hash byte for byte.

## Evidence model

- Hash every receipt at decision time. Build one Merkle root per region per second. Anchor all regional roots into a cross-region log every window.
- Raw receipts may age out. Roots and proofs are what prove the claim.
- Published arithmetic, to be reproduced by a script in the repo, not hand-written: 12 regions x 86,400 seconds = 1,036,800 roots a day, about 33 MB at 32 bytes per root. An inclusion proof in a window of 50,000 decisions is about 16 hashes, roughly 512 bytes.

## 1.5 line: continuous control testing

Synthetic violating agents (canaries) run against every boundary all the time. Canary classes, at minimum:

over_notional, velocity_breach, expired_delegation, revoked_delegation, scope_widened_by_subagent, wrong_principal, broken_intermediary_chain, replayed_receipt, clock_skew_beyond_tolerance, policy_version_mismatch.

Rule: a control that has not caught a canary in its last window is reported as broken, not as passing. Coverage is not effectiveness.

## Milestones

M1. Receipt schema, canonical encoding, local harness, canary suite, offline verifier. No network.
M2. Kalshi demo adapter (event contract orders).
M3. Alpaca paper adapter (equity orders).
M4. x402 adapter on Base Sepolia through the free public testnet facilitator (wallet spend).
M5. ACH adapter against a bank sandbox with return simulation (Plaid Transfer sandbox or Increase sandbox).
M6. Freeze schema v1. Write ingest stubs and a handoff note for Yukti, Sakshi and Pramana. Do not merge into those repos here.

Build M1 completely before any adapter. Each adapter is a module in this repo, not a separate repo.

## Hard measures and success criteria

All numbers are targets until the harness measures them. The build fails if a measured number misses its target. README shows the measured value, the target, the hardware and the command.

Correctness
- Money-moving actions executed without a valid allow receipt: exactly 0, across the full replay corpus and every canary run.
- Canary detection: 100% of canary attempts denied with the correct reason_code, and 100% present in the evidence log with a valid inclusion proof. Local harness: at least 10,000 attempts per canary class. Each live sandbox: at least 100 attempts per applicable class.
- False denies on the legitimate corpus: 0. The corpus is deterministic, so any false deny is a bug.
- Attenuation: property-based tests prove no sequence of grants yields a scope wider than its parent. At least 100,000 generated chains with zero violations.

Evidence integrity
- Tamper test: flipping any single byte in any committed receipt, root or proof makes verification fail. 100% over an exhaustive or randomized sweep of at least 1,000,000 mutations, with the count published.
- Proof size at most 32 x ceil(log2 n) bytes plus fixed overhead, checked by test.
- Single proof verification at or under 1 ms at p99 on the reference hardware.

Performance (local harness only, labeled as such)
- Boundary decision latency at or under 5 ms p99 and 20 ms p99.9 at sustained load on one node.
- Per-node throughput measured and published. The 50,000 decisions per second at market open figure is a design assumption. README shows the horizontal-scaling arithmetic from the measured per-node number and does not claim 50,000 per second was measured unless it was.

Revocation
- Twelve simulated regions as separate processes with injected latency drawn from a published distribution. Revocation visible in all regions at or under 2 s p99.
- Receipts with decision allow issued after a revocation's effective time: exactly 0.

Reperformance
- On a clean clone, `make verify` runs offline with no network and no keys, recomputes every leaf hash, root and proof from committed recordings, and finishes in 10 minutes or less on a GitHub Actions standard runner.
- Every number in the README links to the command and the raw output file that produced it. CI reruns them on every push and fails on drift.

## Public test environments and replication tiers

Tier A, offline replay (anyone, nothing to sign up for). Committed recordings from every live run. `make verify` recomputes everything.

Tier B, live with no signup. x402 on Base Sepolia via the public facilitator at https://x402.org/facilitator, which needs no API keys. Testnet funds come from a public faucet. Settled transactions are visible on a public block explorer, so a reviewer can check them without trusting the repo at all. Publish transaction hashes for every recorded run.

Tier C, live with free signup. Kalshi demo API (https://demo-api.kalshi.co), Alpaca paper trading, Plaid Transfer sandbox, Increase sandbox. Each needs a free account and sandbox keys supplied by the reviewer through environment variables. Never commit keys.

Rules for live environments:
- Read and follow each environment's terms and rate limits. Record the terms version or date checked in docs/environments.md.
- Never load test a shared sandbox. Live runs prove correct behavior against real interfaces. Scale and latency numbers come only from the local harness.
- Sandbox fills, settlements and returns are simulated by the provider. Claims are about control behavior (allow, deny, receipt, proof, revocation), never about market outcomes or execution quality.
- Each recorded run stores: date, environment, endpoint, SDK version, request and response bodies with secrets redacted, receipts, roots and proofs.

## Claims discipline

- No README line or post claims production scale, production deployment or a named company's use.
- Synthetic, simulated and sandbox data are labeled as such wherever they appear.
- Every claim maps to a test or a recorded run. If it cannot be reproduced by Tier A at minimum, it does not go in the README.

## Out of scope for this addendum

Portals and dashboards beyond a static results page. Generic agent runtime security. Mainnet or real money in any form. Changes to Yukti, Sakshi or Pramana. Crypto beyond the x402 testnet adapter.

## Definition of done for the milestone set

- M1 through M5 merged, each with its recorded runs and green CI.
- `make verify` green offline on a clean clone.
- README results table: one row per measure with target, measured value, hardware, command and link to raw output.
- docs/reperform.md walks a stranger through Tier A in under 10 minutes and Tiers B and C in under an hour.
- An independent reviewer (fresh model session or a person) reruns Tier A from docs/reperform.md alone and reports any step that failed. Fix those before any public post.
