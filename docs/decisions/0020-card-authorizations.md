# 0020: Card authorizations: categories, merchants, split purchases and increases

Status: **PROPOSED 2026-12-23, for the owner to confirm at the end of M13.** Written and committed, with `expectations/cards.json`, before any M13 code. It builds on decisions 0018 (receipt v2, a draft until the M13 sign-off) and 0019 (Increase sandbox).

## Decision

1. **The gateway answers the issuer.** A merchant asks for money, the issuer asks the gateway, and the gateway answers approve or decline. Approval needs an allow receipt already on disk. The agent is not asked and cannot answer.
2. **The receipt is tied to the issuer's question.** The `action_id` is derived from the agent and the issuer's own decision id. Anyone holding the issuer's record can recompute it.
3. **A purchase needs three things from the human's grant:**
   - its category is in `merchant_categories`, else `merchant_category_not_allowed`;
   - its merchant is in `payee_allowlist`, **or** its category is in `any_merchant_categories`, else `payee_not_allowed`;
   - its country is in `merchant_countries`, else `scope_not_granted`.

   So a human can sign "this merchant only" or "any bookshop". A missing list grants nothing. A named merchant does not get around a category that was not granted.
4. **Splitting a purchase does not get around the cap.** Allowed amounts at one merchant add up over the grant's velocity window, and the per-action cap applies to the total: `over_notional`.
5. **An increase is a new decision with its own receipt.** It names the first authorization. The first amount and all its increases together must fit the per-action cap, however much time has passed. An increase whose first authorization was not allowed under the same grant, or is at another merchant, is denied `scope_not_granted`.
6. **All or nothing.** The gateway never approves part of an amount.
7. **Ordinary purchases in dollars only.** Cash, cash-like purchases, fuel pumps, account funding, refunds and other currencies are declined before a decision, with no receipt. So are zero amounts and malformed merchant fields.
8. **One question, one answer.** A question already decided is never answered again. If the answer's reply is lost, the gateway looks the question up and does not resend. With less than half a second left it does not decide at all, and the issuer declines by default.
9. **Reconciliation reads the issuer's own payment records.** Each approved authorization or increase must match a proven allow on amount, merchant, category and country. Settlements may not add up to more than the approved total. A settlement with no authorization is reported.

## Known limits, for the owner

- **Overcharges and forced charges are found afterwards, not stopped.** The issuer does not ask before settlement.
- **A merchant can appear under several ids.** A split across two ids passes rule 4. The grant's total cap and velocity limit still apply.
- **A merchant id is only as good as the acquirer that sent it,** and two acquirers could use the same one. The category is also set on the merchant's side.
- **Reversed, expired and refunded amounts stay counted** against the grant, as with ACH returns (decision 0010).
- **A narrower grant cannot swap a category for one merchant in it.** Adding a merchant the parent did not name counts as widening, even if the parent allowed the whole category.
- **One card per agent and grant.** The card's id is gateway configuration, not a receipt field.
- If the account is set to approve when nobody answers, a gateway that is down no longer fails closed. Increase says declining is the default and that changing it goes through its support.
