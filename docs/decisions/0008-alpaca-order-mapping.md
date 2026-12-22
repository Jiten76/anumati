# 0008: How an Alpaca paper order becomes an Anumati action

Status: **DECIDED 2026-12-21 by the owner: confirmed as built for M3.** No frozen file changes and no checker change: the adapter builds an action the checker already understands.

## Decision

1. **Limit orders only.** A market order has no price, so its amount is unknown until it executes, and the per-action and notional caps cannot be checked before the money moves. Stop, stop-limit and trailing orders are refused for the same reason. Bracket, OCO, OTO and multi-leg orders are refused because they add legs the receipt does not name. Notional (dollar-amount) orders are refused because Alpaca allows them only as market orders.
2. **Amount = shares × limit price, in US cents, rounded up**, for a buy and for a sell alike: the notional of the order at its worst permitted price. A buy limit cannot execute above its limit, so this is the most it can spend.
3. **Whole shares only.** The receipt's quantity is an integer. Alpaca allows fractional shares only for market day orders, which rule 1 already refuses.
4. **The symbol goes in the receipt's `market` field.** The receipt schema has no symbol field, and without one a receipt for an equity order would not say what was bought. The checker applies market caps to event contracts only (SPEC A6, positive P7), so naming the symbol changes no verdict. It does let reconciliation match the broker's record to the receipt by symbol. A grant still cannot restrict which symbols an agent may trade: that would need a scope field, which is a checker change and is not made here.
5. **The adapter owns `client_order_id`.** It is set to the receipt's `action_id` (64 hex characters, inside Alpaca's 128-character limit). An agent's own id is refused.
6. **Paper and market data hosts only.** `LiveTransport` accepts `https://paper-api.alpaca.markets` for trading and `https://data.alpaca.markets` for the one latest-trade read, refuses everything else and any redirect, and sends only `/v2/` paths.
7. **The account response is cut down before it is recorded** to status, blocked flags, currency, cash and buying power. The account id and account number never enter a recording.

## Reconciliation rule

The run reads every order Alpaca holds for the account created in the run window (`GET /v2/orders`, status all, paged by time) and every fill (`GET /v2/account/activities`, FILL, paged by token). Every order must carry the `action_id` of an allow receipt whose proof verified. Its symbol, quantity and side must match, it must be a simple limit order, and its limit price must not risk more than the receipt's amount. Every fill must belong to such an order.

## Known limits

- The paper account must be used only by the run while it is going.
- Alpaca pages orders by creation time. Two orders created in the same microsecond at a page boundary could be missed. A run creates 4 orders, against a page size of 500.
- Paper fills are simulated by Alpaca. A run shows control behaviour against the real interface, never execution quality.
