# M5: the Increase ACH adapter

Anumati's check in front of ACH transfers in Increase's sandbox, a real bank API with simulated money, including a simulated return. The code is `src/anumati/adapters/increase.py` and `increase_run.py`, on the shared boundary and run plan in `adapters/base.py` and `adapters/runner.py`, with a one-time setup in `increase_setup.py`. The mapping is decision 0010, and the bank facts are in `docs/environments.md`.

## What one run proves

1. **Legitimate transfers are allowed and reach the bank.** Four ACH credits of $1.00 to $1.03 go from the run's account to the human's own linked account. The adapter sets each `Idempotency-Key` to the receipt's `action_id`, and Increase echoes it on the transfer.
2. **A return is reconciled, not hidden.** The sandbox simulations submit all four and settle three. The fourth is returned (`no_account`, R03). The return is a second posted transaction tied to the same transfer, and the transfer still traces to its proven allow.
3. **Violations are denied at the boundary and never reach the bank.** There are 16 canary classes with 100 attempts each. The grant is credit-only to the linked account, so a debit (`scope_not_granted`, F34) and an External Account the human did not link (`payee_not_allowed`, F35) are canary classes.
4. **Revocation holds.** After the revocation time T, an attempt on the revoked grant is denied `revoked`.
5. **The bank's own records agree.** Every ACH transfer on the account for the run window must carry the `action_id` of an allow receipt whose proof verifies, with the same amount, direction and counterparty. Every posted transaction from an ACH transfer, and every transaction that takes money out by any other route, must belong to such a transfer.
6. **Every receipt is proven** with the standalone verifier.

## Offline, on every `make verify`

`make increase` runs the plan against a **simulated bank** (`increase_sim.py`). It is not Increase and proves nothing about Increase. It replays the run exactly and shows two broken setups caught by reconciliation alone:

- a gateway that forwards denies: 1,501 transfers without a proven allow;
- a transfer created around the gateway: 2 records (the transfer and its posted transaction).

It also replays every committed recording under `recordings/increase-sandbox/`.

## The first live run (owner steps)

Claude does not create the sandbox, hold the key or run this without your approval for that run.

1. Get an Increase sandbox key from a dashboard signup at `https://dashboard.increase.com` (Developers, API keys). Use the sandbox key, never a production one.
2. Read Increase's Technology Service Terms (`https://increase.com/increase-terms`, last updated July 22, 2026) and confirm they cover this use; note the date in `docs/environments.md`.
3. In your own terminal, so the key never passes through Claude:

```bash
read -rs INCREASE_SANDBOX_API_KEY && export INCREASE_SANDBOX_API_KEY
```

4. Run the one-time setup. It creates two sandbox accounts, links one to the other as the human's own account, funds the first with a simulated $1,000 wire, and prints two `export` lines. Running it again returns the same objects. It never prints account or routing numbers.

```bash
cd ~/code/anumati && PYTHONPATH=src python3 -m anumati.adapters.increase_setup
```

5. Paste the two `export` lines it printed, then run:

```bash
cd ~/code/anumati && ANUMATI_INCREASE_LIVE=1 PYTHONPATH=src python3 -m anumati.adapters.increase_run --live --out "recordings/increase-sandbox/$(date -u +%Y%m%dT%H%M%SZ)"
```

6. `make increase` must then show the recording as PASS on replay. Commit the recording.

A run makes 3 reads, 4 creates, 8 simulation calls and a few list reads, paced 250 ms apart, well under the sandbox's 20 requests a second. If a request times out or returns 5xx, the run stops without resubmitting, and `meta.json` (`orders_left_open`) names each transfer it could not find in the bank's list. A recording never holds request headers, drops every account and routing number from responses, and the run refuses to keep one that contains the key.

## What it does not claim

Nothing about real ACH timing, settlement, return rates or Reg E handling, and nothing about scale or latency. Sandbox money is simulated, and this is not a production integration.
