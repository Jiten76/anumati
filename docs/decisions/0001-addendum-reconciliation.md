# 0001: Reconciling the 2026-12-20 addendum with SPEC.md

Status: **DECIDED 2026-12-20. The owner accepted all 11 recommendations as written; SPEC.md is updated to match.** Original framing kept below: No code exists yet, so nothing conflicts with code. Every item below is a conflict or gap between `SPEC.md` and `docs/ADDENDUM_2026-12-20_receipts_and_reperformance.md`. Each has a recommendation. Nothing in SPEC.md changes until the owner rules.

## Decided (required by the addendum, no owner call needed)

### D1. Delegation scopes: Pramana defines the control, not a scope model

The addendum says: read Pramana's control definitions before writing any scope model, and import Pramana's delegation scopes if they exist.

Finding (read 2026-12-20, pramana `73cd2c3`):

- `catalog/zta-controls.yaml` defines **PRA.PM.CN02 "Delegation narrows, never escalates"** (Advanced tier, strength barrier, check telemetry). Its assessment requirement AR01: for every delegation edge, the child grant set is a subset of the parent grant set; any superset fails.
- It also defines **PRA.TR.CN01 "Attributable action records"**: every logged action carries principal, action, timestamp and delegation chain or cause.
- Pramana has **no scope data model** to import: no rails, instrument classes, caps, velocity or expiry. Its catalog holds controls and assessment requirements, not grant schemas.

Decision: Anumati defines its own scope model (rails, instrument or payee classes, caps, velocity, expiry, destinations). Each receipt carries `control_refs: ["PRA.PM.CN02", "PRA.TR.CN01"]` so Pramana can assess against its own control IDs. Anumati's attenuation rule is written to satisfy CN02.AR01 exactly (child subset of parent, per field). Pramana is not changed.

## Conflicts needing an owner decision

| # | Conflict | SPEC.md says | Addendum says | Recommendation |
|---|---|---|---|---|
| C1 | **Named venues** | No brand names; Kalshi and other venues on the publish blocklist | M2 to M5 are adapters for Kalshi demo, Alpaca paper, x402 on Base Sepolia, Plaid Transfer / Increase sandboxes | Allow the names of **public sandboxes we integrate with**, in adapter code and docs, stated as plain fact ("adapter for X's public demo API"). Keep the addendum's rule: never claim a named company's use. Remove those five from the blocklist; keep the rest. Employer names stay banned with no exception. |
| C2 | **Rails** | order, ach, card, crypto_withdrawal | order, wallet_spend, ach | Adopt the addendum's three. Move card and crypto_withdrawal to the parking lot. Carry SPEC rule A5 (human-signed payee allowlist, agents cannot add payees) over to **wallet_spend**, since x402 payments are irreversible too. Event contracts stay under order. |
| C3 | **Intermediary hop** | human, agent, subagent | human, intermediary platform, agent, subagent | Adopt. The root must still be a human (SPEC A1); an intermediary can only narrow. |
| C4 | **Reason codes** | over_per_action_cap, ancestor_cap_exhausted, widened_delegation, non_human_root, replayed_nonce, rail_not_granted, region_share_exhausted, destination_not_allowed, over_market_cap, stale revocation view | over_notional, velocity, expired, revoked, scope_widened, wrong_principal, chain_broken, replayed, clock_skew | One fixed enum, the union. Addendum names win where they overlap (scope_widened, replayed). Keep SPEC's extra codes because each is a distinct canary: not_yet_valid, bad_signature, missing_delegation, non_human_root, scope_not_granted, ancestor_cap_exhausted, region_share_exhausted, payee_not_allowed, over_market_cap, stale_revocation_view, policy_version_mismatch. |
| C5 | **Two kinds of replay** | replayed delegation nonce | replayed_receipt canary | Keep both. They are different attacks: reusing a single-use grant vs re-presenting an old allow receipt. |
| C6 | **Windows and signing** | Per-second region tree, hour tree, signed hourly with the owner's key by the existing Yukti flow | Per-second region root, anchored into a cross-region log every window; `make verify` needs no keys | Per second: 12 region roots become one cross-region log leaf. Hour tree over that log. Sign the hour root with a **generated harness key** whose public key is committed, so verifying needs no secret. The owner signs only the freeze tag and release tags. Proof = region-tree path + 4 hashes (12 regions) + 12 hashes (hour) + signature: still "32 x ceil(log2 n) plus fixed overhead". |
| C7 | **policy_ref "from Pramana"** | (not in SPEC) | Hash of the policy version, from Pramana where applicable | Pramana has no policy versions, only controls (see D1). `policy_ref` = hash of Anumati's own policy file; plus `control_refs` pointing at Pramana control IDs. |
| C8 | **Verify time** | VERIFY.md about 15 minutes | `make verify` offline, no keys, 10 minutes or less on a GitHub Actions standard runner | Adopt the tighter 10 minutes. |
| C9 | **Build order** | 5 stages, stop after each | M1 to M6 | Adopt M1 to M6. Keep the stop for owner sign-off after each milestone. M1 holds SPEC stages 1 to 3 plus the offline verifier; M6 replaces SPEC stage 4 with stubs and a handoff note only. |
| C10 | **Crypto scope** | crypto spot orders and on-chain withdrawals in scope | Crypto beyond the x402 testnet adapter is out of scope | Adopt the addendum. Crypto spot order and withdrawal rules go to the parking lot. The SPEC setting sentence stays, since it describes the market, not the build. |
| C11 | **Revocation time limit T** | 2 s default, owner to confirm | 2 s p99 across 12 separate processes | Treated as confirmed at 2 s p99 unless the owner says otherwise. |

## Notes for later milestones (not conflicts)

- **The live sandboxes give us the independent log.** For M2 to M5, "executed without a valid allow receipt: exactly 0" can be checked against the provider's own record (the sandbox order list, the block explorer, the ACH sandbox ledger), not just our own. That is the Sakshi principle (logs the agent did not write) and is the strongest evidence in the project.
- **Denied canaries never reach a sandbox.** A deny stops at our boundary, so "100 attempts per class per live sandbox" sends almost nothing to the provider: only allows, and attempts timed around a revocation. That keeps us well inside "never load test a shared sandbox".
- **Accounts, keys and wallets belong to the owner.** Claude does not create sandbox accounts, enter API keys or hold a wallet key. For M2 to M5 the owner creates each account and exports keys as environment variables; the Base Sepolia wallet is generated and funded from a faucet by the owner. Claude asks before every live run.
- **External facts to check at build time (G10):** that the x402 facilitator at x402.org needs no API key, the Kalshi demo endpoint, Alpaca paper trading terms, and Plaid Transfer / Increase return simulation. Each gets a recorded check and a terms date in `docs/environments.md`.
- **New dependencies need owner approval before install:** a property-testing library for the 100,000-chain attenuation test, and each adapter's SDK.
