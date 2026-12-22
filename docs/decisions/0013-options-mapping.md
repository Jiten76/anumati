# 0013: Options on Alpaca paper, and why "the most you can lose is the premium" needs a second rule

Status: **PROPOSED 2026-12-22, for the owner to confirm at the end of M9.** Written and committed, with `expectations/options.json`, before any M9 code. No frozen file, receipt schema, checker or gateway contract changes: the adapter builds an `order` action the checker already understands.

## The problem

A bought call or put cannot lose more than its premium. But if it is held to expiry in the money, by even a cent, the broker exercises it automatically. A call then spends strike x 100 per contract, often far more than the premium, and leaves the account holding shares. No agent asked and no receipt allowed it. So a premium cap alone does not bound the money that moves.

## Decision

1. **Buy to open only, one leg, limit price, whole contracts, day or gtc.** Market, stop, multi-leg, dollar-amount and extended-hours orders are refused before a decision, because their cost is not fixed or their legs are not in the receipt.
2. **Amount = contracts x limit price x 100, in cents:** the whole premium, and the most the order can spend, fees aside.
3. **The human's option rules live in the gateway:** which underlyings, and how many days to expiry (at least 7, at most 60 in the run). The gateway also keeps a catalog of contracts it read from the broker. A contract must be in it, active, tradable, and standard (multiplier 100 and 100 shares).
4. **Anything outside those rules gets its own instrument class,** which no grant lists, so the checker denies it `scope_not_granted` and the receipt says why: `us_option_expires_too_soon`, `us_option_expires_too_late`, `us_option_unlisted_underlying`, `us_option_unknown_contract`, `us_option_nonstandard`. This is the approach of decision 0010 for unlinked accounts.
5. **Short options are `us_option_short`.** Every sale that is not marked `sell_to_close` is one. Its amount is strike x 100 per contract, not the premium: that is the most a short put can lose. A short call has no such limit, so the class must never be granted.
6. **`position_intent` is required** and must agree with the side. It is forwarded, so the broker checks it too.
7. **Every order the broker holds is reconciled as in decision 0008, and so are its positions and its exercise, assignment and expiry records.** An option position larger than the proven buys, any short option position, and any exercise or assignment is money moved without an allow, and fails the run. No receipt can allow an exercise today.

## Known limits, for the owner

- **The seven-day rule stops an agent opening a contract close to expiry. It does not stop one being held until then.** Someone must close or watch it. The run reports the last safe day for each contract. Detection is by reconciliation, and Alpaca's paper environment shows exercise records only the next day.
- Closing sales map correctly, but the run's grant is buy-only. If a human grants sales, nothing here checks that the position is held: the broker's own `position_intent` check does.
- The checker cannot restrict which underlying a grant covers. The gateway's rules do, as with linked accounts in decision 0010.
- The gateway's contract catalog is as fresh as its last read.
- Contract and trading fees are not in the amount. The pages read do not state any for paper.
- No live paper run yet. That needs the owner's account, key and approval.
