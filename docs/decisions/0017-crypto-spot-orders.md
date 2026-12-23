# 0017: Crypto spot orders on the Gemini sandbox: fees inside the cap, short ids, no second send

Status: **PROPOSED 2026-12-23, for the owner to confirm at the end of M12.** Written and committed, with `expectations/crypto.json`, before any M12 code. No frozen file, receipt schema, checker or gateway contract changes: the adapter builds an `order` action the checker already understands.

## Decision

1. **Limit orders only, with a fixed set of fields.** Market and stop orders, margin, sub-account names and an agent's own order id are refused before a decision.
2. **The fee is inside the amount.** Gemini adds its fee to the price, in dollars. Its published schedule (dated September 1, 2026) tops out at 1.2%. So the amount is size x limit price x 1.012, rounded up to a cent. An order that fits the cap only without its fee is denied `over_notional`. If the account's own rate is above 1.2%, the run stops before any order.
3. **The human signs for each trading pair.** The checker has no field for a pair, so each pair is its own instrument class: `crypto_spot_btcusd`. A grant that lists it covers no other pair. The adapter knows two pairs, BTC/USD and ETH/USD; the run's grant lists only the first. Any other symbol, perpetuals included, is refused.
4. **Sizes are whole numbers of 1/100,000,000 coin,** since the receipt's quantity is an integer.
5. **The order carries the first 32 characters of the receipt's `action_id`.** Gemini allows 36 and the full id is 64. If two receipts ever share those 32, neither is matched and the run fails.
6. **One receipt, one order.** Gemini recommends unique ids but does not say it enforces them. So the gateway never sends twice, and reconciliation reports a second order for the same receipt as executed without an allow. The second-line export does the same.
7. **A lost reply is looked up, never resent.** If the exchange does not answer, the gateway asks for the order by our id. If it is there, that is the answer. If not, the outcome is unknown and the run stops, because the order may still be on its way.
8. **Fills are checked against the receipt too.** For each order, the coins bought must not exceed the receipt's quantity, the price plus fee must not exceed its amount, and the fee must be in dollars.
9. **The live transport can reach only the sandbox, and only the calls the run needs.** Withdrawals and transfers are not among them. The key should have the Trader role alone, which cannot withdraw. A master key is refused.

## Known limits, for the owner

- **A sale's risk is not capped the same way.** Its amount is the dollars asked for, not the coins given up. The run's grant is buy-only.
- **The position is not watched.** A bought coin can lose its value. The cap bounds what is spent, not what is lost later.
- **The fee bound is a published number,** checked against the account at the start of a run. A fee raised mid-run is caught only in reconciliation.
- **The sandbox's prices are its own.** On 2026-12-23 its BTC/USD book showed a bid of 48,002 and an ask of 64,590. Nothing here says anything about real prices or fills.
- No live sandbox run yet. That needs the owner's account, key and approval.
