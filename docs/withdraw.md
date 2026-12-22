# M11: on-chain withdrawals to a listed destination

Withdrawals of test USDC on the Base Sepolia testnet. A withdrawal cannot be undone, so the control is about the destination: a human must have signed for that exact address on that exact chain. The code is `src/anumati/adapters/withdraw.py`, the design is decision 0015, and the expectations were frozen first in `expectations/withdraw.json`.

## What stops a wrong destination

| Mistake or attack | What happens |
|---|---|
| A mistyped or mis-copied address | refused, `bad_checksum`: the upper and lower case of an address is its checksum, and it must match exactly |
| A lookalike with the same first and last characters | denied `payee_not_allowed`: the whole address is compared |
| The right address on another chain | denied: the human's list names the chain with the address |
| A merchant's address used as a withdrawal destination | denied `payee_not_allowed` |
| An agent adds a destination for its subagent | denied `scope_widened` |
| The zero address, the token contract or the wallet itself | refused, even if listed |

Build the human's list with `withdraw.destination(network, address)`. It applies the same checks, so a mistyped address cannot be signed for either.

## How a withdrawal leaves

The gateway signs an authorization that lasts 60 seconds and carries the receipt's id, then a second key sends it to the chain. The second key holds a little test ETH for fees and no USDC. An ordinary signed transfer has no expiry: it could settle days later, after a revocation. This one cannot.

The M10 watcher (`docs/watch.md`) follows withdrawals too.

## Offline, on every `make verify`

`make withdraw` runs against a **simulated chain**, not Base Sepolia: 4 withdrawals, 21 canary classes of 100, an exact replay without any key, and four broken gateways that must be caught. Two of them are specific to withdrawals: one that compares only the ends of an address, and one that ignores the chain.

## The first live run (owner steps)

Not done yet. Testnet only, and the tokens have no value.

1. Make two new testnet-only wallets, one for test USDC and one for fees. Save each private key in its own file, readable only by you (`chmod 600`). Never use a wallet that has held real money.
2. Fund the first with test USDC from Circle's faucet and the second with test ETH. The run needs 0.05 test USDC and 0.00096 test ETH.
3. Pick a destination you control, copied in its checksummed form.
4. In your own terminal, set `ANUMATI_WITHDRAW_KEY_FILE`, `ANUMATI_WITHDRAW_GAS_KEY_FILE` and `ANUMATI_WITHDRAW_DESTINATION`, then run:

```bash
cd ~/code/anumati && ANUMATI_WITHDRAW_LIVE=1 PYTHONPATH=src python3 -m anumati.adapters.withdraw_run --live --out "recordings/base-sepolia-withdraw/$(date -u +%Y%m%dT%H%M%SZ)"
```

It moves 0.04 test USDC in 4 withdrawals. The keys are never recorded.

## What it does not claim

- It catches typing mistakes, not a human who lists an attacker's address. No waiting period applies to a newly listed destination.
- It does not check that the destination can use the money, for example when it is a contract.
- The network fee is bounded in part and is not in the receipt's amount.
- USDC on one testnet only. Mainnet is out of scope, and the signing code has the testnet's chain id fixed.
