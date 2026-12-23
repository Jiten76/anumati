# M12: crypto spot orders on the Gemini sandbox

Limit orders for BTC/USD on Gemini's sandbox, which uses test funds. The code is `src/anumati/adapters/gemini.py`. The venue is decision 0016, the order rules are decision 0017, and the expectations were frozen first in `expectations/crypto.json`.

## What is checked

| Mistake or attack | What happens |
|---|---|
| An order that fits the cap only if you forget the fee | denied `over_notional`: the amount includes Gemini's top published fee, 1.2% |
| A trading pair the human did not sign for | denied `scope_not_granted`: each pair is granted by name |
| A sale under a buy-only grant | denied `scope_not_granted` |
| A market, stop or margin order | refused before a decision |
| The same request twice | denied `replayed` |
| The exchange does not answer | the order is looked up by our id and never sent again |
| The exchange holds two orders for one receipt | reported as executed without an allow |
| A fill costs more than the receipt, or its fee is above 1.2% | reported as executed without an allow |

Gemini's order ids are too short for the receipt's full id, so an order carries its first 32 characters. If two receipts ever shared them, neither would be matched and the run would fail.

## Offline, on every `make verify`

`make crypto` runs against a **simulated exchange**, not Gemini: 4 orders that rest and are cancelled, 17 canary classes of 100, an exact replay, and six broken setups that must be caught. Four are specific to this venue: every order sent twice, a fee above the bound, a gateway that forgets the fee, and one that treats every pair as granted.

## The first live run (owner steps)

Not done yet. Test funds only.

1. Read Gemini's User Agreement and API Agreement, and record their dates in `docs/environments.md`.
2. Register at `https://exchange.sandbox.gemini.com`. The sandbox credits test balances itself. If it asks for a card or a deposit, stop.
3. On the sandbox site, create an **account** key with the **Trader** role only. That role cannot withdraw. Do not turn on "Requires Heartbeat".
4. In your own terminal, set `GEMINI_SANDBOX_API_KEY` and `GEMINI_SANDBOX_API_SECRET`, then run:

```bash
cd ~/code/anumati && ANUMATI_GEMINI_LIVE=1 PYTHONPATH=src python3 -m anumati.adapters.gemini_run --live --out "recordings/gemini-sandbox/$(date -u +%Y%m%dT%H%M%SZ)"
```

It places 4 buy orders of 0.001 test BTC, 10% or more below the best bid and marked so they can only rest, then cancels them. The key and secret are never recorded.

## What it does not claim

- Nothing about real prices, fills or fees: the sandbox's market is its own.
- It bounds what is spent, not what a bought coin is worth later.
- A sale's amount is the dollars asked for, not the coins given up.
- BTC/USD and ETH/USD only, and the run trades BTC/USD.
- Production is out of scope: the transport refuses any host but the sandbox.
