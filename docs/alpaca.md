# M3: the Alpaca paper adapter

Anumati's check in front of equity orders on Alpaca's paper trading API. The account and its fills are simulated by Alpaca. The code is `src/anumati/adapters/alpaca.py` and `alpaca_run.py`, on the shared boundary and run plan in `adapters/base.py` and `adapters/runner.py`. The mapping is decision 0008, and the broker facts are in `docs/environments.md`.

## What one run proves

The plan is the one Kalshi uses (`docs/kalshi.md`):

1. **Legitimate orders are allowed and reach the broker.** The run reads the latest trade for the chosen symbol (SPY unless it is not tradable) on the free IEX feed. It then sends four one-share buy limit orders at 90%, 89%, 88% and 87% of that price. They rest, or queue while the market is closed, and are cancelled seconds later. All four are buys, because Alpaca rejects an order opposite an open order in the same symbol as a potential wash trade.
2. **Violations are denied at the boundary and never reach the broker.** There are 15 canary classes with 100 attempts each. The grant is buy-only, so a sell is the scope canary. Equities have no per-market cap, so that Kalshi class does not apply.
3. **Revocation holds.** After the revocation time T, an attempt on the revoked grant is denied `revoked`.
4. **The broker's own records agree.** Every order and fill on the account for the run window must match an allow receipt whose proof verifies.
5. **Every receipt is proven** with the standalone verifier.

## Offline, on every `make verify`

`make alpaca` runs the plan against a **simulated broker** (`alpaca_sim.py`). It is not Alpaca and proves nothing about Alpaca. It replays the run exactly and shows two broken setups caught by reconciliation alone:

- a gateway that forwards denies: 1,301 orders without a proven allow;
- an order placed around the gateway: 1.

It also replays every committed recording under `recordings/alpaca-paper/`.

## First live run, 2026-12-28

The owner ran it once on a new paper account while the market was open. The recording is `recordings/alpaca-paper/20261228T190438Z`.

- Four one-share SPY buy orders were allowed, accepted by Alpaca and cancelled. Alpaca's own records show all four `canceled` with nothing filled.
- 1,500 forbidden attempts and one attempt on the revoked grant were denied on the owner's machine. Alpaca received none of them.
- Alpaca's list of orders for the run matches the four allow receipts, and all 1,505 receipts verify.

This is one small run. It had no timeout, crash, partial fill or fill, so it says nothing about how those behave at Alpaca. The recording is the run's own account of what Alpaca answered; Alpaca does not sign its answers.

## Running it live (owner steps)

Claude does not create the account, hold the key or run this without your approval for that run.

1. Sign up for an Alpaca paper account (free; paper accounts start with $100,000 of simulated cash). A fresh paper account, or one you reset, is best: orders placed by hand during the run window are, correctly, reported as executed without a proven allow.
2. Read Alpaca's terms and record the URL, version and date in `docs/environments.md`. The terms PDF linked from the docs could not be read automatically.
3. Generate a paper API key pair on the paper dashboard. Paper keys are separate from live keys, and live keys will not work.
4. In your own terminal, so the keys never pass through Claude:

```bash
export ALPACA_PAPER_KEY_ID='<paper key id>'
```

```bash
read -rs ALPACA_PAPER_SECRET_KEY && export ALPACA_PAPER_SECRET_KEY
```

```bash
cd ~/code/anumati && ANUMATI_ALPACA_LIVE=1 PYTHONPATH=src python3 -m anumati.adapters.alpaca_run --live --out "recordings/alpaca-paper/$(date -u +%Y%m%dT%H%M%SZ)"
```

5. `make alpaca` must then show the recording as PASS on replay. Commit the recording (about 0.5 MB).

A run sends 4 orders and 4 cancels, plus 6 reads (one of them to the market data host), paced 350 ms apart. Alpaca's docs give no numeric rate limit for paper trading; this pace stays under 3 requests a second. If the answer to an order is lost, the run does not resubmit it. It reads Alpaca's list, cancels the orders it opened, stops, and names in `meta.json` (`orders_left_open`) any it could not close or find; check those on the paper dashboard. Ctrl-C does the same. The run fails if one of its orders is still open at the end, is missing from Alpaca's list, or has fills that do not match its receipt. This was added after the first live run and tested on a simulated exchange only (`make misbehaving`). The order ids are the same every run, so a second run on the same account may be refused. A recording never holds request headers, and the run refuses to keep one that contains the key id or the secret.

## What it does not claim

Nothing about fills, prices or execution quality, and nothing about scale or latency. Paper trading is not production, and this is not a production integration.
