# M10: watching the chain for payments nobody allowed

`src/anumati/watch.py` follows one wallet's USDC on the Base Sepolia testnet as blocks arrive. It alerts on anything that leaves without a proven allow. It holds no key, sends no transaction, and verifies every proof itself. The design is decision 0014 and the expectations were frozen first in `expectations/watch.json`.

## What it alerts on

| Alert | Meaning | How soon (simulated chain, a read every 2 s) |
|---|---|---|
| `approval_outside_gateway` | another address may now spend this wallet's USDC; nothing has moved yet | the next read |
| `transfer_without_authorization` | USDC left without passing the gateway | the next read |
| `cancellation_outside_gateway` | someone used the wallet's key to cancel an authorization | the next read |
| `denied_receipt`, `differs_from_receipt`, `outside_validity` | the payment names a receipt that was denied, says something else, or had expired | when that receipt's proof is published |
| `no_proven_allow` | nobody has proven the receipt it names | one signing period plus 30 s, then the next read |
| `records_incomplete` | the balance moved in a way the endpoint's logs do not show | the third read that does not add up |
| `stalled` | no new block for 60 s: the wallet is not being watched | 60 s, then the next read |
| `finality_violated` | a finalized block was replaced; the watcher stops | the next read |

An alert is never removed. Its status can change to `reorged_out`, `proven_late`, `explained` (the missing authorization turned up) or `over` (an outage ended).

**Use one-minute signing with it** (decision 0011). With hourly signing, a payment that names an invented receipt waits over an hour before the alert.

## What to do with an alert

Money that left is gone. Revoke the grant, move what is left to a new wallet, and keep the watcher's state file as evidence. The watcher does none of this itself.

## Offline, on every `make verify`

`make watch` takes real decisions from the x402 gateway, with real proofs, and plays them on a **simulated chain** that is not Base Sepolia. It runs 25 planted cases, 4 refusals to start, and 300 random schedules that mix payments, theft, reorganizations, outages and restarts, each compared with the chain's own final state. Four weakened watchers must fail.

## Watching the testnet (owner steps)

Not run yet. It only reads public data, but it does send the wallet's address to Base's public endpoint. After an x402 run (`docs/x402.md`), or during one, in your own terminal:

```bash
cd ~/code/anumati && ANUMATI_WATCH_LIVE=1 PYTHONPATH=src python3 -m anumati.watch --wallet 0xYOUR_TESTNET_WALLET --proofs recordings/x402-base-sepolia/RUN_FOLDER --state build/watch-live.json --start-now
```

`--start-now` begins a new watch at the newest block, so start it before the payments. Leave it out to continue an earlier watch. `--proofs` is the folder that holds the proof files; new and changed files are picked up while it runs. The x402 run writes its proofs at the end and signs by the hour, so alerts that need a proof come late in this setup.

## What it does not claim

- **One endpoint that lies consistently is not caught.** If it hides a transfer and reports a matching false balance, the watcher sees nothing. The harness plants this and shows it. A second, independent endpoint would be the fix.
- **A log that moves no money can be left out twice.** The balance cannot show a missing approval. Each block is read again once it is final; an endpoint that leaves the log out both times hides it.
- Base's public endpoint is rate limited and, in Base's words, "not suitable for production apps". Real finality takes far longer than the simulator's 120 seconds.
- USDC only. Other tokens and ETH leaving the wallet are not watched.
- A kill is simulated inside the harness, just before the state is saved. It is not a power cut.
