# Reperform it yourself

This page takes you from a fresh clone to rechecking, on your own machine, every number in the README that needs no benchmark, no account and no extra install, trusting nothing in this repository but the code you can read. It is Tier A of the addendum: offline replay, nothing to sign up for. Tier C for Kalshi's demo (milestone 2) and Alpaca's paper trading (milestone 3) is described in `docs/kalshi.md` and `docs/alpaca.md`. Tier B, x402 on the Base Sepolia testnet (milestone 4), is described in `docs/x402.md`, and Tier C for Increase's ACH sandbox (milestone 5) in `docs/increase.md`. One live recording is committed: Alpaca paper trading, 2026-12-28.

Everything here is a local harness on synthetic load. No number on this page or in the README is a production measurement.

## 1. Install (the only step that needs the network)

You need Python 3.11 or newer, `make` and `git`. Check with `python3 --version` first: on a Mac, `python3` can be Apple's 3.9, and the install then stops with a message about `setup.py`. If so, use the newer one by name in the second line below, for example `python3.13 -m venv .venv`; after that, `python3` is the right one.

```bash
git clone <this repository> && cd anumati
python3 -m venv .venv && . .venv/bin/activate
pip install -c constraints.txt -e '.[dev]'
```

That installs the one runtime dependency (`cryptography`, for Ed25519) and the development tools `pytest`, `ruff` and `mypy`. `constraints.txt` holds every package at the version the last full run passed with, so a newer release cannot change what you are checking. `make verify` needs only `cryptography` and `pytest`. From here on nothing touches the network, and nothing needs a key: the harness generates its own signing keys from a published seed, and the public keys you verify against are committed in `keys/`: `hour-signer.json` here, `period-signer.json` in section 7 and `witness-pins.json` in section 8. (Checked on 2026-12-25 by running every step with outside connections blocked. One step asks the system which address this machine has; that sends nothing.)

## 2. Run everything

```bash
make verify
```

The table is in the order the steps run, and each step starts by printing its name, as in `== canaries`. It stops at the first failure. Most steps write a report to `build/<step>/report.json`; the README links the committed copy of each from the reference run in `results/`.

| Step | What it recomputes | Look for | Fails if |
|---|---|---|---|
| `freeze-check` | the hashes of the frozen policy and expected outcomes | `lock matches 2 frozen file(s)` | a frozen file changed without a new lock |
| `scenarios` | every frozen scenario (SPEC Part F) through the real checker | `118/118 steps match` | any verdict or reason code differs |
| `evidence` | every receipt's leaf hash, the region, cross-region and hour trees, the signed hour, then every proof with the self-contained verifier (`python -I`, so it cannot import the package) | `118/118 proofs verify` | any proof fails |
| `tamper` | flips every bit of every byte of every proof, one at a time, through the verifier | `0 survived` | any change still verifies, or fewer than 1,000,000 mutations |
| `periods` | the same receipts signed every hour, minute and second: exact counts, planted failures, a bit-flip sweep of proofs and statement chains | `planted cases as expected: 12/12` and `PASS`; one of them is a known limit that is not caught, so the README counts it apart | any survivor, or a planted case with the wrong result |
| `witness` | three witness processes on the statement log: an honest run, planted forks, rollbacks and split views, consistency proofs, a bit-flip sweep | `planted cases as expected: 19/19` and `PASS`; one of them is a known limit that is not caught, so the README counts it apart | any planted case not caught by whom and why the frozen list says |
| `canaries` | 70 canary classes, 10,000 renamed attempts each, each verdict confirmed from its proven receipt. Some classes take several decisions: 118 in all, so 1,180,000 verdicts | `70/70 canary classes PASS` | any class misses its expected verdict or proof |
| `attenuation` | 100,000 generated delegation chains against four properties written from the SPEC text | `0 violations` | any chain wider than its parent is allowed |
| `region-limits` | 20,000 generated grant chains spent in twelve SIMULATED regions that share nothing, judged by two oracles written from the text of decision 0024; seven broken checkers | `PASS`, all seven `caught` | any total, count, market or merchant limit passed, a deny with room left, or a broken checker not caught |
| `silent-limits` | 20,000 generated grant chains, each with one invented limit put somewhere in it, and the written cases of decision 0025; eight broken checkers | `PASS`, `written cases: 15/15`, all eight `caught` | an invented limit accepted or not named, a payment it is about allowed, another payment denied, or a broken checker not caught |
| `revocation` | twelve region processes, revocations over a published delay distribution, a partition, forged records | `0 allows after effective time` and `PASS` in all three scenarios. The partition run also shows a p99 near 6 s and about 100 revocations over 2 s: that is the planted cut, in which the cut-off region must deny | any allow after a revocation's effective time, or baseline p99 over 2 s |
| `crash` | 200 lives of a node ended by `kill -9`, one more to finish the work (so it reports 201), then an audit of the log against every answer the callers got | `lost answers 0, allowed twice 0, limits exceeded 0, nonces reused 0, replay divergence 0` and `PASS`; the other counts describe the run and are not zero | a lost answer, a double allow, an exceeded limit, a reused nonce, a replay that differs |
| `contract` | the gateway contract cases through the real checker and durable log | `PASS` | the output differs from `contract/gateway-contract.json` |
| `legit` | a seeded legitimate corpus (synthetic, generator seed 2026), decided in all twelve regions, every receipt proven | `false denies 0`, `PASS` | any deny, an edge tag that is not exact, a rail execution without a proven allow |
| `kalshi` | the M2 adapter against a SIMULATED exchange (not Kalshi): 4 orders, 16 canary classes of 100 attempts, a revocation, reconciliation against the exchange's records; an exact replay; two broken setups; a replay of every committed live recording | `PASS`, `weakened forward-denies: caught`, `weakened bypass: caught` | a false deny, a canary not denied or reaching the exchange, a proof failing, an order without a proven allow, a replay that differs |
| `alpaca` | the M3 adapter against a SIMULATED broker (not Alpaca): 4 orders, 15 canary classes of 100 attempts, a revocation, reconciliation against the broker's records; an exact replay; two broken setups; a replay of every committed live recording | `PASS`, both broken setups `caught` | as for `kalshi` |
| `x402` | the M4 adapter against a SIMULATED facilitator and chain (not x402.org, not Base Sepolia): 4 payments, 17 canary classes of 100 attempts, a revocation, reconciliation against the token contract's event logs; an exact replay that checks every recorded signature recovers to the payer; two broken setups; a replay of every committed live recording | `PASS`, both broken setups `caught` | as for `kalshi` |
| `increase` | the M5 adapter against a SIMULATED bank (not Increase): 4 ACH credits, one returned, 16 canary classes of 100 attempts, a revocation, reconciliation against the bank's transfers and posted transactions; an exact replay; two broken setups; a replay of every committed live recording | `PASS`, both broken setups `caught` | as for `kalshi` |
| `options` | the M9 option orders against a SIMULATED broker (not Alpaca): 4 orders, 20 canary classes of 100, exact replay, four broken setups | `PASS` | a canary with another verdict, or a broken setup not caught |
| `withdraw` | the M11 withdrawals against a SIMULATED chain (not Base Sepolia): 4 withdrawals, 21 canary classes of 100, exact replay, four broken gateways | `PASS` | a canary with another verdict, or a broken gateway not caught |
| `crypto` | the M12 crypto spot orders against a SIMULATED exchange (not Gemini): 4 orders, 17 canary classes of 100, exact replay, six broken setups | `PASS` | a canary with another verdict, or a broken setup not caught |
| `cards` | the M13 card authorizations against a SIMULATED issuer (not Increase): 4 approvals, 20 canary classes of 100, exact replay, seven broken setups | `PASS` | a canary with another verdict, or a broken setup not caught |
| `watch` | the M10 settlement watcher on a SIMULATED chain (not Base Sepolia): 25 planted cases, 4 refusals, 300 random schedules, four weakened watchers | `PASS` | a missed theft, a false alert, or a weakened watcher that passes |
| `review` | the page where a person approves (section 10), driven over HTTP: 29 frozen cases, 6 broken setups | `29/29 as frozen, 6/6 broken setups caught` | a case that differs, or a broken setup not caught |
| `misbehaving` | 1,500 generated runs against a SIMULATED exchange that fills too much, at a worse price or late, loses answers, and leaves records out or shows them twice; rules in `tests/generated/RULES.md`; then 21 safeguards removed one at a time | no line starts with `FAIL`, `21 of 21 removals noticed`; one kind of run is a known blind spot and shows as not seen | a run that breaks a rule, or a removal not noticed |
| `one-decider` | decision 0027: every order of events for five small sizes of keepers, takeovers and decisions, and with each of seven rules left out; then two deciders and three keepers as real processes on this computer, killed, frozen, cut off and put back from old copies while payments flow; then sixteen safeguards removed one at a time, five of them of decision 0032 | no line starts with `FAIL`, `"broken": {}` | an order of events that breaks a rule, a payment allowed twice or forgotten, or a removal not noticed |
| `tricked-agent` | decision 0028: a generated agent that tries every wrong payment it can, first with one grant that names the suppliers, then with one grant for each bill (1,000 simulated companies); then twenty safeguards removed one at a time | the first report shows broken rules, the second `"broken": {}` and `"sent_wrongly": 0`, no line starts with `FAIL` | money sent wrongly with the desk, a true bill that cannot be paid, or a removal not noticed |
| `payment-life` | decision 0029: a simulated bank that loses answers, acts late, pays in parts, cancels and returns; 200 runs as it was before, then 200 with payments followed; then twenty safeguards removed one at a time | the first report shows broken rules, the second `"worlds_that_break": {}` and `"paid_in_full_in_the_end"` equal to `"bills"`, no line starts with `FAIL` | a bill paid more than its amount, a bill that is short and not named, or a removal not noticed |
| `dishonest-operator` | decision 0030: a history made by the real decider and changed by its operator in twelve ways; the payment audit alone, then with notaries and every yes judged again (100 histories each); then twenty-four parts removed one at a time | the first report misses all twelve, the second has `"missed": []` and `"false_alarms": 0`, no line starts with `FAIL` | a change that is not found, an honest history that is accused, or a removal not noticed |
| `deep-attacks` | decision 0031: 1,000 simulated regions with several people each, agents in an attacker's hands, clocks that jump and a decider that is killed, judged by books of its own; then nineteen safeguards removed one at a time | `"broken": {}`, no line starts with `FAIL` | money sent wrongly, a region that stops, a true bill that cannot be paid, or a removal not noticed |
| `numbers` | the SPEC unit-economics table, proof sizes, the README table and test count, and every deterministic number in `results/` against this run | `PASS` | any drift |
| `test` | the unit and property tests | all passed, 1 skipped (it needs the token installs of section 9) | any failure |

On the reference laptop (Apple M2, 8 cores, in ordinary use) the whole run took 16 and 19 minutes in two runs. The slowest steps are `canaries` (about four minutes), `test` (about three), then `revocation`, `periods`, `crash` and `withdraw` (about a minute and a half each).

On a GitHub standard runner (2 cores) it took 58 minutes and 24 seconds on 2026-12-26. The checks there now run the same steps at the same size in separate jobs side by side, and a last job runs `numbers` on all their reports (`.github/workflows/ci.yml`).

## 3. Check one decision by hand

Pick any receipt and verify its proof with nothing but the verifier and the committed public key:

```bash
head -1 build/evidence/proofs.jsonl > build/one.jsonl
python3 -I src/anumati/verify.py build/one.jsonl --key keys/hour-signer.json
```

Now change one character of the receipt (an amount, a reason code, a timestamp) in `build/one.jsonl` with any editor and run it again. It fails, and says which check broke.

## 4. Make each harness fail on purpose

A check that cannot fail proves nothing. Each harness has a switch that removes one safeguard; each of these runs must end in `FAIL`:

```bash
PYTHONPATH=src python3 -m anumati.crash --weaken ack-before-write --report build/weak/crash.json
PYTHONPATH=src python3 -m anumati.crash --weaken no-recovery --report build/weak/crash.json
PYTHONPATH=src python3 -m anumati.generator --weaken skew-1us --report build/weak/legit.json
PYTHONPATH=src python3 -m anumati.generator --weaken slo-1us --report build/weak/legit.json
PYTHONPATH=src python3 -m anumati.generator --weaken deny-all --report build/weak/legit.json
PYTHONPATH=src python3 -m anumati.regions --weaken watermark --report build/weak/revocation.json
PYTHONPATH=src python3 -m anumati.regions --weaken contiguity --report build/weak/revocation.json
PYTHONPATH=src python3 -m anumati.regions --weaken signature --report build/weak/revocation.json
PYTHONPATH=src python3 -m anumati.adapters.kalshi_run --sim --weaken forward-denies
PYTHONPATH=src python3 -m anumati.adapters.kalshi_run --sim --weaken bypass
PYTHONPATH=src python3 -m anumati.adapters.alpaca_run --sim --weaken forward-denies
PYTHONPATH=src python3 -m anumati.adapters.alpaca_run --sim --weaken bypass
PYTHONPATH=src python3 -m anumati.adapters.x402_run --sim --weaken forward-denies
PYTHONPATH=src python3 -m anumati.adapters.x402_run --sim --weaken bypass
PYTHONPATH=src python3 -m anumati.adapters.increase_run --sim --weaken forward-denies
PYTHONPATH=src python3 -m anumati.adapters.increase_run --sim --weaken bypass
```

| Run | What is broken | What it reports |
|---|---|---|
| `crash --weaken ack-before-write` | answers before writing | lost answers |
| `crash --weaken no-recovery` | restarts with empty state | double allows and exceeded limits |
| `generator --weaken skew-1us` | the clock-skew rule is one microsecond tighter | false denies |
| `generator --weaken slo-1us` | the revocation window is one microsecond shorter | false denies |
| `generator --weaken deny-all` | a checker that denies everything (SPEC F12) | false denies |
| `regions --weaken watermark` | a region always claims a current view | allows after a revocation took effect |
| `regions --weaken contiguity` | a region skips over missing records | allows after a revocation took effect |
| `regions --weaken signature` | a region accepts forged records | allows after a revocation took effect |
| `kalshi_run --weaken forward-denies` | the gateway forwards denies to the simulated exchange | executions without a proven allow |
| `kalshi_run --weaken bypass` | one action goes around the gateway to the simulated exchange | at least one execution without a proven allow |
| `alpaca_run --weaken forward-denies` | the gateway forwards denies to the simulated broker | executions without a proven allow |
| `alpaca_run --weaken bypass` | one action goes around the gateway to the simulated broker | at least one execution without a proven allow |
| `x402_run --weaken forward-denies` | the gateway forwards denies to the simulated chain | executions without a proven allow |
| `x402_run --weaken bypass` | one action goes around the gateway to the simulated chain | at least one execution without a proven allow |
| `increase_run --weaken forward-denies` | the gateway forwards denies to the simulated bank | executions without a proven allow |
| `increase_run --weaken bypass` | one action goes around the gateway to the simulated bank | at least one execution without a proven allow |

Keep each `--report`: without it, the broken run overwrites the good report in `build/` that section 5 compares. The crash and revocation runs take about a minute and a half each, the generator runs about half a minute. `x402_run --weaken forward-denies` takes about half a minute too, the other adapter runs a second or two. More on the revocation switches is in `docs/revocation.md`.

## 5. Compare with the reference run

```bash
PYTHONPATH=src python3 tools/numbers.py --fresh
```

Fields that are deterministic (the corpus hash, the receipts digest, canary counts and the signed canary hour, attenuation statistics, tamper counts) must match the committed reference exactly on any machine. Timing fields (revocation visibility, crash counts) vary by machine and are checked against their targets instead. The output lists the fields compared.

## 6. The second-line handoff (M6)

```bash
PYTHONPATH=src python3 -m pytest -q tests/test_schema_v1.py tests/test_handoff.py
```

The first file checks that the frozen receipt schema matches its pinned hash and the code, using a second validator. The second runs simulated adapter runs (clean, forwarding denies, an order around the gateway), exports the three handoff files and has the Sakshi, Yukti and Pramana stand-ins reach their own verdicts. Look for every test passed. Both run inside `make verify`. To export from your own run: `PYTHONPATH=src python3 -m anumati.handoff <run folder> <new folder>` (`docs/handoff.md`).

## 7. Faster signing (M7)

```bash
make periods
S=$(python3 -c "import json;print(json.loads(open('build/periods/statements-60.jsonl').readline())['statement']['start_s'])")
python3 -I src/anumati/verify.py build/periods/statements-60.jsonl --key keys/period-signer.json --period 60 --chain --from $S --to $((S+3600))
```

The second part checks a whole hour of one-minute statements with the verifier alone. Delete any line from the file and run it again: it names the gap. Two broken signers must end in `FAIL`: `PYTHONPATH=src python3 -m anumati.periods --weaken skip-idle --report build/periods-weak.json`, and the same with `no-prev`.

## 8. The witnessed log (M8)

```bash
make witness
python3 -I src/anumati/verify.py build/evidence/proofs.jsonl --key keys/hour-signer.json --witnessed build/witness/witnessed-3600.jsonl \
    --pins keys/witness-pins.json --log anumati-harness/3600 --first $(python3 -c "import json;print(json.loads(open('build/witness/witnessed-3600.jsonl').readline())['checkpoint']['first_s'])")
```

The second command checks every receipt again and also requires its hour to be in a log state that two witnesses co-signed. Two bad witnesses must end in `FAIL`: `PYTHONPATH=src python3 -m anumati.witness_run --weaken witness-no-check --report build/witness-weak.json`, and the same with `witness-forgets`.

## 9. Signing through a token (M14)

`make custody`, after the two installs in `docs/custody.md`. Look for `25/25 as frozen, 5/5 broken setups caught`. This step is not part of `make verify`. The token is software: it shows the interface, not a safe key.

## 10. The page where a person approves (M15)

`make review` drives it over HTTP, and is part of `make verify`. Look for `29/29 as frozen, 6/6 broken setups caught`. `make review-page` serves the same page for you to try, with made-up agents and throwaway keys ([docs/review.md](review.md)).

## What this does not cover

- Performance numbers come from `make bench`, which is not part of `make verify`: tail latency needs a quiet machine. `docs/benchmarks.md` has the method; the README shows the reference run, its load average and whether it met the target.
- A process kill does not show what a power cut does to the disk (`docs/durability.md`).
- Live sandboxes and testnets (Tiers B and C) are milestones 2 to 5. For Kalshi's demo, Alpaca's paper trading, x402 on Base Sepolia and Increase's sandbox, `make kalshi`, `make alpaca`, `make x402` and `make increase` replay whatever live recordings are committed; a live run itself needs a free account or a faucet-funded testnet wallet (`docs/kalshi.md`, `docs/alpaca.md`, `docs/x402.md`). A recorded x402 run also publishes transaction hashes anyone can check on the public explorer.

If a check fails on your machine, the report under `build/` says which check and which item. If a step stops with a Python traceback instead, it wrote no report: send the traceback and the output of `pip freeze`.
