# 0007: How a Kalshi demo order becomes an Anumati action

Status: **DECIDED 2026-12-21 by the owner: confirmed as built.** No frozen file changes. The checker is unchanged: the adapter only builds the action the checker already understands.

## Why a decision is needed

Kalshi's order API changed during 2026 (docs.kalshi.com, read 2026-12-21; `docs/environments.md`). Orders are now created at `POST /portfolio/events/orders`. Side is `bid` or `ask` on the YES leg. Count is a fixed-point string with steps of 0.01. Price is a dollar string with up to four decimals. Anumati's receipt schema has an integer `quantity` and an integer `amount_minor`, and the per-action, notional and market caps are all in minor units. Something has to say how one becomes the other, and what "amount" means for an event contract.

## Decision

1. **Amount = the most the order can lose, in US cents, rounded up.** For a bid at price p for n contracts that is n × p. For an ask it is n × (1 − p), because selling YES you do not hold is the same exposure as buying NO. Rounding up means a sub-cent price can only make the check stricter, never looser. The alternative, n × p for both sides, would let an agent sell YES at 0.01 and carry 99 cents of risk per contract against a 1-cent charge.
2. **Whole contracts only.** A count with a fractional part is refused by the adapter before any decision (`bad_count`). The receipt's quantity stays an integer, the same as for every other venue. Fractional contracts can come later as their own change to the receipt schema.
3. **The adapter, not the agent, owns `client_order_id`.** It is set to the receipt's `action_id` (64 lowercase hex, inside Kalshi's 64-character limit). An agent that supplies its own is refused. This is what joins the exchange's record to the receipt during reconciliation.
4. **Fields that could route exposure around the grant are refused:** `subaccount`, `order_group_id`, `reduce_only`, `exchange_index` and anything else not on the adapter's list. The grant sees one account and one market at a time, so the adapter does not accept orders aimed anywhere else.
5. **Cancels are not decided.** A cancel only reduces exposure. The adapter sends cancels for orders it placed, and the recording keeps them. They produce no receipt.
6. **Refusals are not receipts.** A malformed order is blocked before `check()`, the same way the gateway blocks invalid arguments (gateway contract, "not covered here"). Every order that reaches a decision produces exactly one receipt, allow or deny.
7. **Demo hosts only.** `LiveTransport` accepts only the two demo base URLs Kalshi publishes. It refuses redirects and does nothing without the owner's key in the environment plus `ANUMATI_KALSHI_LIVE=1`.

## Reconciliation rule

After a run, the adapter reads the exchange's own order and fill lists for the run window. Every order must carry the `action_id` of an allow receipt whose proof verified with the standalone verifier. Its ticker, count and side must match that receipt, and its price risk must not exceed the receipt's amount. Every fill must belong to such an order. Anything else counts as "executed without a proven allow", and the target for that count is 0.

Where the exchange's order record does not say which book side it sits on, the adapter judges price risk on the receipt's side and lists the order as `side_unverified` in the report. That count is published, never hidden.

## Known limits

- The demo account must be used only by the run while it is going. Orders placed by hand on the same account inside the window are, correctly, reported as executed without a proven allow.
- Fills, prices and settlement in the demo are simulated by Kalshi. A run shows control behaviour (allow, deny, receipt, proof, revocation) against the real interface, never market outcomes.
