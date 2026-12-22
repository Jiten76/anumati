# 0009: How an x402 payment becomes an Anumati action

Status: **DECIDED 2026-12-21 by the owner: confirmed as built for M4, known limits accepted.** No frozen file changes and no checker change: the adapter builds a `wallet_spend` action the checker already understands (SPEC A5, B4a).

## Decision

1. **The gateway holds the wallet key; the agent never does.** The agent hands over one x402 `PaymentRequirements` entry. The gateway decides it and signs only an allow. An agent that wants to pay without a decision has nothing to sign with. This is the wallet-spend version of "only allows are forwarded" in M2 and M3.
2. **The EIP-3009 `nonce` is the receipt's `action_id`** (32 bytes, the same 64 hex characters). It plays the part `client_order_id` plays for Kalshi and Alpaca: every payment on chain names its receipt, and the token contract refuses a nonce twice, so one receipt pays at most once.
3. **Amount is the x402 `amount`, in USDC's smallest unit** (one millionth of a dollar). The receipt encoding already says money is in "the asset's smallest unit", so a 0.01 USDC payment is `amount_minor` 10,000, and the wallet grant's caps are in the same unit.
4. **Payee is `payTo`, lowercased,** and must be on the human-signed `payee_allowlist` (A5). Ethereum addresses are case-insensitive; lowercasing keeps a checksummed and a plain spelling from being two different payees.
5. **Asset.** USDC at Circle's Base Sepolia address maps to currency `USDC`. Any other token maps to `erc20:<address>`, so the checker denies it as an asset the human did not grant (`scope_not_granted`), with a receipt, rather than the adapter refusing it silently.
6. **What the gateway will sign.** Scheme `exact`, network `eip155:84532`, the EIP-3009 transfer method and, for USDC, USDC's own EIP-712 domain (`USDC`, `2`). Anything else is refused before a decision. `exact` fixes the amount before signing; other schemes do not.
7. **A signature is short-lived.** `validBefore` is at most 60 seconds after signing, whatever the seller asks.

## Reconciliation rule

The independent record is the chain. The run reads the USDC contract's `AuthorizationUsed(authorizer = payer)` and `Transfer(from = payer)` logs from the block it started at, in 1,000-block ranges. Each authorization is joined to the Transfer the same transaction emits right after it. Every authorization must carry the `action_id` of an allow receipt whose proof verified, for an x402 USDC spend, paying the receipt's payee exactly the receipt's amount. Every transfer out of the payer must belong to such an authorization, so a plain transfer made outside x402 is caught too.

## Known limits, for the owner

- **Revocation stops new signatures, not old ones.** An authorization signed before a revocation can still settle until its `validBefore`, at most 60 seconds later. The SPEC's revocation guarantee (no allow after the effective time) holds for decisions; for money already authorized, the exposure window is 60 seconds. A tighter window is possible but risks payments that expire before the facilitator settles them.
- **Caps on a grant that spans rails mix units.** Order caps are in US cents and wallet caps in USDC's smallest unit. The checker sums one running total per grant, so a single grant holding both `order` and `wallet_spend` would add cents to millionths of a dollar. The M4 grants hold the wallet rail only. A fix (caps per currency) is a checker change and is not made here.
- **Reading the chain is not settlement monitoring.** SPEC lists "on-chain settlement itself" as out of scope and "on-chain settlement monitoring" on the parking lot. The run reads the logs once, for its own window, as the venue's record for reconciliation, the same role the order and fill lists play in M2 and M3. It does not watch the chain. (M10 added a separate watcher: decision 0014.)
- The paying wallet must be used only by the run while it is going, and it must be a testnet-only wallet.
- The facilitator and the public RPC are best-effort public services with no published rate limit.
