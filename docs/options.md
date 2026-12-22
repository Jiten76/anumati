# M9: options on Alpaca paper

Anumati's check in front of option orders on Alpaca's paper trading API: buying calls and puts to open, one leg, limit price. The code is `src/anumati/adapters/options.py` and `options_run.py`, on the equity adapter's host guard and the shared run plan. The mapping is decision 0013, the broker facts are in `docs/environments.md`, and the expectations were frozen first in `expectations/options.json`.

## The risk a premium cap misses

A bought option cannot lose more than its premium. But if it is held to expiry in the money by even one cent, the broker exercises it. For one SPY 600 call bought at $5.10, the premium is $510 and the exercise spends $60,000 on shares. Nobody asked for that purchase and no receipt allowed it. So:

- **No contract is opened within 7 days of expiry** (or more than 60 days out, in the run). The days are counted at every order from the gateway's clock.
- **The run reports, for each allowed contract,** the premium at risk, the money an exercise would move and the last safe day to open it.
- **Afterwards the broker's positions and exercise records are read** as well as its orders and fills. An exercise, an assignment, shares that appeared, a short option, or more contracts than were proven bought all count as executed without a proven allow.

This limits and detects the risk. It does not remove it: someone still has to close or watch a position before expiry.

## What a receipt says

`market` is the contract's OCC symbol, `quantity` is contracts, and `amount_minor` is the whole premium. A contract outside the human's rules is denied `scope_not_granted`, and `instrument_class` says which rule: `us_option_expires_too_soon`, `us_option_expires_too_late`, `us_option_unlisted_underlying`, `us_option_unknown_contract`, `us_option_nonstandard` or `us_option_short`. Never grant `us_option_short`: a short call has no maximum loss, so no cap describes it.

## Offline, on every `make verify`

`make options` runs against a **simulated broker** (`options_sim.py`), which is not Alpaca, with invented contracts and prices. It runs 4 legitimate orders and 20 canary classes of 100, replays the run exactly, and shows four broken setups caught:

- a gateway that forwards denies, by reconciliation;
- a short option sold around the gateway, by reconciliation;
- a proven long call exercised at expiry, by reconciliation;
- a gateway that ignores the contract rules, by the canaries.

## The first live run (owner steps)

Not done yet. Follow the steps in `docs/alpaca.md` for the paper account, terms and key. The account must hold no positions. Buying options needs level 2; the run stops if the account reports less. Then, in your own terminal with the paper key set:

```bash
cd ~/code/anumati && ANUMATI_OPTIONS_LIVE=1 PYTHONPATH=src python3 -m anumati.adapters.options_run --live --out "recordings/alpaca-paper-options/$(date -u +%Y%m%dT%H%M%SZ)"
```

It sends 4 orders and 4 cancels, plus about 14 reads, paced 350 ms apart. Approval for the equity run does not cover this one: the flag is separate.

## What it does not claim

- Nothing about fills, prices or execution quality. Alpaca's paper account simulates them.
- Alpaca shows exercise records on paper only the next day. Shares from an exercise show at once, so the position check comes first.
- Closing sales are mapped, but the run's grant is buy-only. If a human grants sales, the broker's `position_intent` check is what stops one from opening a short.
- Fees are not in the amount.
