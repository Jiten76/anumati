# 0010: The ACH sandbox, and how an Increase transfer becomes an Anumati action

Status: **DECIDED 2026-12-21 by the owner: Increase chosen and the mapping confirmed as built for M5, known limits accepted.** No frozen file changes and no checker change: the adapter builds an `ach` action the checker already understands (F34, F35).

## Which sandbox

The addendum names Plaid Transfer or Increase. **Increase**, because a self-serve sandbox key needs no approval step, a transfer is one call, a return is one simulation call, and the transfer echoes the idempotency key the adapter sets, so the bank's record names the receipt. Plaid Transfer needs a sandbox Item, then an authorization and a create for every transfer; its transfer `metadata` could carry the id, but its production product sits behind a contract and an application. Either would show the same control; Increase shows it with fewer moving parts.

## Decision

1. **Amount is Increase's `amount` without its sign, in cents. The sign is the direction:** positive is a credit (money leaves the account), negative is a debit. The receipt says which.
2. **The counterparty is an External Account the human linked.** The gateway holds the linked External Accounts and their counterparty class (`own_linked_account`). Any other External Account maps to `unlinked_external_account`, so the checker denies it `payee_not_allowed`, with a receipt. Raw `account_number`, `routing_number` and `funding` are refused before a decision: they would pay an account the human never listed.
3. **The receipt's `payee` is the External Account id**, an Increase object id, not an account number.
4. **The adapter owns idempotency.** The `Idempotency-Key` header is the receipt's `action_id` (64 characters, inside Increase's 200). A retry of the same allowed transfer returns the same transfer instead of a second one; a different transfer under a used key is refused by Increase with 409.
5. **Origination from the run's own account only**, standard entry class `corporate_credit_or_debit`, `prearranged_payments_and_deposit` or `internet_initiated`. Approval, scheduled dates and addenda are refused: the receipt does not describe them.
6. **Returns are part of the run.** One allowed transfer is returned by simulation. A return reverses money, so it needs no allow of its own, but it must belong to a transfer that had one, and the report lists returned transfers with their reason codes.

## Reconciliation rule

The run reads every ACH transfer and every posted transaction on the account created in the run window. Every transfer must carry the `action_id` of an allow receipt whose proof verified, with the receipt's amount, direction and External Account. Every transaction from an ACH transfer (intention or return), and every transaction that takes money out by any route (a wire, say), must belong to such a transfer.

## Known limits, for the owner

- **A return does not give the grant its money back.** The checker's running totals count the original allow; a returned credit still uses its share of the notional cap. That is the conservative choice. Crediting returns back would be a checker change and is not made here.
- **Debits are not exercised live.** The run's grant is credit-only, so a debit is a canary. A debit pulls money from the linked account and can create holds; showing one allowed is a small follow-up if wanted.
- The sandbox account must be used only by the run while it is going.
- Three behaviours are not stated in the docs read (a new transfer's first status, the category of the settlement transaction, and whether a transfer between two accounts in one sandbox behaves like an external one). The simulator labels its choices; the first live recording settles them.
