# M2: the Kalshi demo adapter

Anumati's check in front of event-contract orders on Kalshi's public demo API. Mock funds, and fills simulated by the provider. The code is `src/anumati/adapters/kalshi.py` and the run is `src/anumati/adapters/kalshi_run.py`. The mapping is decision 0007, and the exchange facts are in `docs/environments.md`.

## What one run proves

For one demo account and one run window:

1. **Legitimate orders are allowed and reach the exchange.** Four post-only limit orders, priced far from the market so they rest and do not fill. Each one risks 1 or 2 cents, and all four are cancelled afterwards.
2. **Violations are denied at the boundary and never reach the exchange.** There are 16 canary classes with 100 attempts each, every one decided by the real `check()`: over notional, over the market cap, a market not granted, a subagent widening its parent, a broken chain, a forged signature, an agent-rooted chain, no delegation, the wrong principal, expired, not yet valid, revoked, a replayed action, clock skew, a policy version mismatch, and velocity. Each must be denied with its expected reason, and the transport must not be called.
3. **Revocation holds.** The main grant is revoked, the run waits the revocation time T (2 s) and tries again: denied `revoked`, nothing sent.
4. **The exchange's own records agree.** The run reads the account's orders and fills for the window from Kalshi, a record the agent did not write. Every one must match an allow receipt whose proof verifies with the standalone verifier. The target for "executed without a proven allow" is 0.
5. **Every receipt is proven.** The run's hours are closed into the evidence trees, and every proof (about 1,600) is checked with `src/anumati/verify.py`.

## Offline, on every `make verify`

`make kalshi` runs the same plan against a **simulated exchange** (`kalshi_sim.py`). It is not Kalshi and proves nothing about Kalshi. It also replays that run exactly, and shows that two broken setups are caught by reconciliation alone:

- a gateway that forwards denies: 1,410 orders on the exchange without a proven allow;
- an order placed on the account around the gateway: 1 without a proven allow.

It also replays every committed live recording under `recordings/kalshi-demo/`. Replay is strict: every request must come out byte for byte as recorded, every receipt must be regenerated identically, every proof must verify, and reconciliation is recomputed from the recorded exchange records.

## The first live run (owner steps)

Claude does not create the account, hold the key or run this without the owner's approval for that run.

1. Create a demo account at demo.kalshi.co. A fresh account is best: any order placed by hand on the same account during the run window is, correctly, reported as executed without a proven allow.
2. Read Kalshi's current terms for demo and API use, and record the URL and date in `docs/environments.md`. The API docs do not link them.
3. Create an API key in the demo account. Ed25519 is the type Kalshi recommends, with the `read` and `write::trade` scopes. Save the private key file outside this repository (for example `~/.config/kalshi-demo/key.pem`, mode 600). The repository ignores `*.pem` and `*.key` anyway.
4. In your own terminal, so the key never passes through Claude:

```bash
export KALSHI_DEMO_KEY_ID='<key id from the demo site>'
```

```bash
export KALSHI_DEMO_KEY_FILE="$HOME/.config/kalshi-demo/key.pem"
```

```bash
cd ~/code/anumati && ANUMATI_KALSHI_LIVE=1 PYTHONPATH=src python3 -m anumati.adapters.kalshi_run --live --out "recordings/kalshi-demo/$(date -u +%Y%m%dT%H%M%SZ)"
```

5. `make kalshi` must then show the recording as PASS on replay. The recording (about 0.5 MB) is what gets committed: `meta.json`, `exchanges.jsonl`, `clock.json`, `receipts.jsonl.gz`, `proofs.jsonl.gz` and `report.json`.

The run sends 4 creates, 4 cancels and about 6 reads, paced 250 ms apart. If any request times out or returns 5xx, the run does not resubmit, because Kalshi says the outcome is then unknown. A lost order stops the run: it reads the exchange's list, cancels the orders it opened, and names in `meta.json` (`orders_left_open`) any it could not close or find. A recording never holds request headers. Account identifiers in responses are redacted, and the run refuses to keep a recording that contains the key id.

## What it does not claim

Nothing about fills, prices, settlement or execution quality. Nothing about scale or latency (those come from the local harness only). The demo environment is not production, and this is not a production integration.
