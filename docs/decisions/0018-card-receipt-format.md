# 0018: How a card authorization is written in a receipt

Status: **DECIDED 2026-12-23 by the owner: confirmed as proposed.** This covers the receipt format only. The sandbox is decision 0019. The card rules (holds, increments, velocity) come after both, as their own decision.

## The question

Receipt schema v1 is frozen with three rails: `order`, `wallet_spend` and `ach`. A card purchase has facts v1 has no field for: the merchant's category code, its country, and which earlier authorization an increase belongs to. M11 avoided a new version by reusing `wallet_spend`. Can cards do the same?

## Options

| | A. Reuse `wallet_spend`, v1 as is | B. v2, for card receipts only | C. v2, for every rail |
|---|---|---|---|
| Merchant allowlist | Yes | Yes | Yes |
| "Any office supply store" (a category with no named merchant) | **No.** The v1 wallet rule needs every payee named | Yes | Yes |
| An increase names its first authorization | No | Yes | Yes |
| A blocked category has its own reason code | No, it reads `payee_not_allowed` | Yes | Yes |
| Receipts for existing rails | Unchanged | Unchanged, still v1 | All ids change |
| Recorded results and gateway contract | Unchanged | Expected unchanged; `make verify` must show it | All regenerated; the gateway re-pins |
| Second line (Sakshi, Yukti, Pramana) | Nothing new | Must accept v2 before it can read card receipts | Must accept v2 for everything |

## Recommendation: B

- **A is workable but too narrow.** Category limits are the usual way to restrict a card, and a merchant can appear under more than one id. Loosening the wallet rule to allow categories would weaken x402 payments and withdrawals, where an unnamed payee must stay a deny.
- **C costs a lot and adds nothing** for the three rails that already work.
- **B keeps v1 frozen.** `schema/receipt-v1.json` and its hash do not change.

## What v2 would add

`schema/receipt-v2.json`, id `anumati.receipt/2`, pinned by its own SHA-256. It is v1 with these differences:

| Field or value | Rule |
|---|---|
| `action.rail` | exactly `card`. A card receipt under v1, or another rail under v2, is refused |
| `action.payee` | required: the merchant id (card acceptor id) from the authorization |
| `action.merchant_category` | required: four digits |
| `action.merchant_country` | required: two capital letters |
| `action.authorization_kind` | required: `initial` or `increment` |
| `action.original_action_id` | required for an increment, forbidden otherwise: the first authorization's `action_id` |
| `reason_code` | one new code, `merchant_category_not_allowed` |

The encoding, hashes, proofs and signed statements stay as they are. The merchant's display name is left out because the merchant chooses it, so it proves nothing. Card numbers never appear in a receipt.

## What changes in the code

- `receipt.py` picks the rules by schema id. `verify.py` accepts both ids and refuses a rail under the wrong one.
- `check()` gets a card branch. The branches for the other rails are not edited.
- The second-line stand-ins here learn v2. The real Sakshi, Yukti and Pramana are not touched in this milestone.
- The gateway in the reference stack is told that v2 exists. It needs no change unless it carries card traffic.

## How it is shown to be safe

- The v1 schema hash, the v1 known-answer receipt and the gateway contract hash must be identical before and after.
- All 14 stored results must be reproduced with no drift.
- v2 gets its own known-answer receipt, and a second validator that shares no code with the first.

## What it costs

- Two versions to support from now on, and every reader must check which one it has.
- Freezing v2 is a second promise: a card field we forgot means v3. So v2 stays a draft (`anumati.receipt/2-draft`) while M13 is built and freezes at the M13 sign-off.
- **As built:** frozen 2026-12-23 as `anumati.receipt/2`, with the M13 sign-off.
- The v1 freeze tag, still waiting for the owner's signature, is not affected.
