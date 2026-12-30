# Anumati

**Before an AI agent moves money, check that a human said it could, and keep proof anyone can verify.**

An agent asks to place an order, pay an invoice or send an ACH transfer. Anumati answers allow or deny, inline, before the money moves. It allows the action only if a chain of signed delegations leads back to a human, and every link in that chain permits it: the rail, the venue, the payee, the amount, the running totals, the time window, and whether anyone has revoked it.

Every decision, allow or deny, becomes a receipt. Receipts go into Merkle trees, and the trees are signed once an hour by default, or every minute or second. Anyone holding one receipt and its proof can check it offline, without our logs or our systems, and any edit to a receipt breaks the proof.

Status: **milestones 1 to 15 signed off.** Milestone 1 runs on one machine on synthetic traffic. Milestones 2 to 5 add adapters for Kalshi's public demo API (event-contract orders, mock funds), Alpaca's paper trading API (equity orders, simulated account), x402 payments on the Base Sepolia testnet (test USDC with no value) and ACH transfers in Increase's bank sandbox (simulated money, with a simulated return). All four are built and tested offline against simulated venues. The Alpaca paper adapter had its first live run on 2026-12-28 ([docs/alpaca.md](docs/alpaca.md)); the other three have had none. Milestone 6 freezes the receipt schema (v1) and writes the handoff files the second line (Sakshi, Yukti, Pramana) reads, tested against stand-ins kept in this repository. Nothing here has run in production.

## What it checks

- **A human at the root.** A chain that starts with an agent is denied. Each subagent can only narrow what its parent holds: a wider cap, an extra payee or an extra market is denied (100,000 generated chains, zero violations).
- **Limits as running totals.** Per-action caps, notional caps shared by every subagent under a parent, per-market caps for event contracts, and velocity windows. A grant can be split over regions: each gets its part of every limit, so it can decide on its own, even when cut off from the others, and the total still holds.
- **Revocation that fails closed.** A revocation takes effect 2 seconds after it is issued in every region. A region that cannot prove its view is that fresh denies instead of guessing.
- **No answer before it is on disk.** A region releases an answer only after the receipt is flushed to its log. Killing a node 200 times at random and exact points loses nothing and allows nothing twice.
- **A tricked agent can pay only what is owed.** For bank transfers and wallet payments, a bills desk the agent cannot reach signs one permission for each bill: one payee, one payment, that amount. It does not tell a false bill from a true one, and it does not cover orders or cards ([docs/decisions/0028-pay-only-what-is-owed.md](docs/decisions/0028-pay-only-what-is-owed.md)).
- **One decider at a time, on two machines.** With three keepers of its log, a region goes on when one machine is lost, and the replaced decider can release nothing. A decider whose log was put back from an older backup stops when a gateway shows it a decision it has forgotten. Tested with real processes and cut links on one computer ([docs/service.md](docs/service.md)).
- **The venue's own records agree.** In front of a real venue interface (Kalshi's demo and Alpaca's paper trading, from milestones 2 and 3), Anumati forwards only allowed orders and tags each with its receipt's id. Afterwards it reads the exchange's own order and fill lists, which the agent did not write, and every entry must match an allow receipt whose proof verifies. A gateway that forwards denies, or an order placed around the gateway, is caught this way ([docs/kalshi.md](docs/kalshi.md), [docs/alpaca.md](docs/alpaca.md)).
- **An option cannot turn into something nobody approved.** A bought option can lose only its premium, but if held to expiry in the money the broker exercises it and spends far more. Anumati refuses contracts too close to expiry, and counts any exercise, short option or unexplained share position in the broker's records as money moved without an allow ([docs/options.md](docs/options.md)).
- **A stolen wallet key does not go unnoticed.** A separate watcher follows the wallet's USDC on the chain and alerts on anything without a proven allow, including permission given to someone else to spend it. It notices replaced blocks and answers that leave a transfer out ([docs/watch.md](docs/watch.md)). It detects; it cannot bring money back.
- **A withdrawal can go only where a human signed for.** The signed list names the full address and its chain. A mistyped address is refused, a lookalike is denied, and the right address on the wrong chain is denied ([docs/withdraw.md](docs/withdraw.md)).
- **A crypto order's cap includes the exchange's fee, and one receipt means one order.** A lost reply is looked up, never resent, and a second order for the same receipt is reported ([docs/crypto.md](docs/crypto.md)).
- **A card purchase needs its category, merchant and country signed for, and splitting it does not get around the cap.** The issuer asks and the gateway answers. A merchant can still charge more than was approved, or with no approval; that is reported afterwards, not stopped ([docs/cards.md](docs/cards.md)).
- **The agent never holds the wallet key.** For x402 payments on a testnet (milestone 4), the gateway signs only an allow, and the payment's on-chain nonce is the receipt's id. The token contract's own event logs are then read from the chain, and every payment out of the wallet must match a proven allow ([docs/x402.md](docs/x402.md)). For ACH in a bank sandbox (milestone 5), each transfer carries its receipt's id as the bank's idempotency key, and a returned transfer is traced back to its proven allow ([docs/increase.md](docs/increase.md)).
- **Evidence the second line can check without trusting us.** Each run exports three files: receipts beside the rail's own records for Sakshi (joined by `action_id`), every delegation as a Yukti envelope and `delegate` span, and every proof and canary result for Pramana. Stand-ins for all three, which share no code with the checker, catch a gateway that forwards denies, an order placed around the gateway, an edited allow, an unsigned hour and a stale canary run ([docs/handoff.md](docs/handoff.md)). Receipt schema v1 is frozen and pinned by hash ([schema/receipt-v1.json](schema/receipt-v1.json)).
- **History that cannot be rewritten quietly.** Signed statements go into an append-only log. Witness processes, each with its own key and memory, co-sign a new state only if it extends the last one they signed, and the verifier wants two of three. Rewriting the past, dropping an hour or showing two people different histories is refused or exposed ([docs/witness.md](docs/witness.md)).
- **Signing keys can live outside the checker.** Separate signer processes hold them in a token, one key for each job. A signer refuses the wrong kind of statement, or a second version of an hour it has signed, and nothing is signed when it is down. The token used here is software, so this shows the interface, not a safe key ([docs/custody.md](docs/custody.md)).
- **A person reads before anything is signed.** A page on the same machine shows a request in plain words, with the most it could really move, and signs only what it showed, only with the person's PIN. Revoking takes no PIN, and the page says so if a region has not confirmed. It is a practice desk with simulated regions ([docs/review.md](docs/review.md)).
- **Controls are tested by attacking them.** Canary agents hold deliberately wrong delegations and must be denied with the right reason; valid ones must be allowed, so a checker that denies everything is caught too. Each verdict is confirmed from its proven receipt, not from the checker's word. They run on demand over one simulated hour, not beside a live gateway.

## Results

<!-- results:begin (tools/numbers.py --refresh writes this block) -->

Reference run: commit `677cc6a`, 2026-12-26. Every number below is from a local harness on synthetic load, not production; the raw output for each row is committed under `results/`. Tests: **1311 tests**.

| Measure | Target | Measured | Hardware | Command | Raw output |
|---|---|---|---|---|---|
| Frozen scenarios (SPEC Part F) | all match | 118/118 steps | any | `make scenarios` | [scenarios.json](results/scenarios.json) |
| False denies on the legitimate corpus | 0 | 0 of 88,837 actions (synthetic, generator seed 2026; 5,469 on an exact limit) | any | `make legit` | [legit.json](results/legit.json) |
| Executed without a valid allow receipt | 0 | 0 of 88,837 (local simulated rail, synthetic, generator seed 2026) | any | `make legit` | [legit.json](results/legit.json) |
| Canary detection, every class | 100%, at least 10,000 a class | 70 classes, 1,180,000/1,180,000 verdicts confirmed by proof (some classes take several decisions) | any | `make canaries` | [canary.json](results/canary.json) |
| Attenuation: no grant chain wider than its parent | 0 violations in at least 100,000 chains | 0 in 100,000 | any | `make attenuation` | [attenuation.json](results/attenuation.json) |
| Limits hold across 12 regions that never talk to each other (SIMULATED regions) | 0 over a limit in at least 20,000 grant chains, broken checkers caught | 0 over a limit and 0 denied with room left in 20,000; 7/7 broken checkers caught | any | `make region-limits` | [region-limits.json](results/region-limits.json) |
| No signed limit is ignored: a limit nobody enforces is refused and named (synthetic grants) | 0 accepted, 0 good grants refused, 0 other payments stopped, in at least 20,000 grant chains; broken checkers caught | 0 accepted, 0 good grants refused and 0 other payments stopped in 20,000; 8/8 broken checkers caught | any | `make silent-limits` | [silent-limits.json](results/silent-limits.json) |
| Tamper: every one-bit change to a receipt, root or proof detected | 100% of at least 1,000,000 | 3,424,856/3,424,856 | any | `make tamper` | [tamper.json](results/tamper.json) |
| Signing every minute and every second: one-bit changes detected | 100% of at least 1,000,000 per period | 5,882,776/5,882,776, proofs and statement chains together | any | `make periods` | [periods.json](results/periods.json) |
| Signing every minute and every second: planted failures caught | every one | 11/11; a full rewrite by the key holder is a known limit | any | `make periods` | [periods.json](results/periods.json) |
| Cost of signing every hour / minute / second | published, no target | 24 / 1,440 / 86,400 signatures a day; 0.01 / 0.78 / 46.74 MB of statements a day; 10.1 s to check a day of one-second statements (one measured synthetic hour x 24) | Apple M2, 8 cores | `make periods` | [periods.json](results/periods.json) |
| Settlement watcher: planted thefts, reorganizations and endpoint faults (SIMULATED chain, not Base Sepolia) | every planted case | 24/24 as expected, plus one known limit not caught | any | `make watch` | [watch.json](results/watch.json) |
| Settlement watcher against random schedules (SIMULATED chain) | 0 missed, 0 false alerts | 0 missed and 0 false alerts in 300 schedules with 614 unauthorized actions and 574 reorganizations | any | `make watch` | [watch.json](results/watch.json) |
| Witnessed log: forks, rollbacks and split views caught | every planted case | 18/18, plus one known limit not caught, with 3 witness processes on one machine (the protocol, not independence) | any | `make witness` | [witness.json](results/witness.json) |
| Witnessed log: one-bit changes detected | 100% | 42,992/42,992 | any | `make witness` | [witness.json](results/witness.json) |
| Cost of one witness co-signature | published, no target | median 3.92 ms, including a full flush of the witness's state | Apple M2, 8 cores | `make witness` | [witness.json](results/witness.json) |
| Key custody: signing through a token held by a separate process (SoftHSM: software, not hardware) | every frozen case, broken setups caught | 25/25 as expected; 5/5 broken setups caught | Apple M2, 8 cores | `make custody` | [custody.json](results/custody.json) |
| Cost of one signature through the signer | published, no target | median 0.329 ms; 4.11 ms with a full journal flush; 0.043 ms for a harness key in process (one caller, synthetic) | Apple M2, 8 cores | `make custody` | [custody.json](results/custody.json) |
| Review page: reading, approving and revoking (SIMULATED regions, throwaway keys) | every frozen case, broken setups caught | 29/29 as expected; 6/6 broken setups caught | any | `make review` | [review.json](results/review.json) |
| Revocations from the page, in all 12 regions (simulated delays) | every one within 2 s, 0 allowed afterwards | 20 revocations, slowest 913.5 ms; 0 of 1,440 later actions allowed | Apple M2, 8 cores | `make review` | [review.json](results/review.json) |
| Proof size | at most 32 x ceil(log2 n) B a layer | 736 B worst case in the frozen run | any | `make numbers` | [economics.json](results/economics.json) |
| Unit economics match the SPEC table | every row | 6 rows, 2 amended by decision 0001 | any | `make numbers` | [economics.json](results/economics.json) |
| Revocation visible in all 12 regions | p99 at most 2 s | p99 1,136.2 ms (baseline, simulated delays) | Apple M2, 8 cores | `make revocation` | [revocation.json](results/revocation.json) |
| Allows after a revocation's effective time | 0 | 0 across baseline, partition and forged records | any | `make revocation` | [revocation.json](results/revocation.json) |
| Crash: lost, doubled or over-limit decisions | 0 | 0 lost, 0 doubled, 0 over a limit in 201 kill -9 lives (200, and one to finish the work) | Apple M2, 8 cores | `make crash` | [crash.json](results/crash.json) |
| Single proof verification | p99 at most 1 ms | p99 0.2406 ms | Apple M2, 8 cores | `make bench` | [bench.json](results/bench.json) |
| Decision latency, sustained load, one node | p99 at most 5 ms, p99.9 at most 20 ms | p99 28.717 ms, p99.9 46.817 ms at 8,000/s offered, synthetic, bench seed 20261221: the worst of 6 runs, 4 of which met both targets (counted as not met, see docs/benchmarks.md); timed on version `782aecf` | Apple M2, 8 cores | `make bench BENCH_ARGS="--only latency"` | [bench-latency-runs.json](results/bench-latency-runs.json) |
| Durable commit (decision plus full flush) | published, no target (decision 0006) | p99 72.46 ms at 2,000/s offered, synthetic, bench seed 20261221; timed on version `782aecf` | Apple M2, 8 cores | `make bench BENCH_ARGS="--only commit"` | [bench-commit.json](results/bench-commit.json) |
| Durable decisions per node | measured and published | 8,228/s (synthetic, bench seed 20261221); the 50,000/s design assumption would need 7 such nodes (arithmetic, not measured); timed on version `782aecf` | Apple M2, 8 cores | `make bench` | [bench.json](results/bench.json) |
| Kalshi adapter, offline (SIMULATED exchange, not Kalshi) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 1,600 canary denies forwarded, 0 executed without a proven allow; 2/2 broken setups caught | any | `make kalshi` | [kalshi.json](results/kalshi.json) |
| Canary detection in a live sandbox (Kalshi demo) | 100%, at least 100 a class | no live run yet (needs the owner's account and approval) |  | `make kalshi` (replay) |  |
| Alpaca adapter, offline (SIMULATED broker, not Alpaca) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 1,500 canary denies forwarded, 0 executed without a proven allow; 2/2 broken setups caught | any | `make alpaca` | [alpaca.json](results/alpaca.json) |
| Canary detection in a live sandbox (Alpaca paper) | 100%, at least 100 a class | 1 recorded run(s), 1500/1500 canary attempts denied with the expected reason, at least 100 a class; 0 executed without a proven allow on the broker's records; replay passes |  | `make alpaca` (replay) | [alpaca.json](results/alpaca.json) |
| Alpaca options adapter, offline (SIMULATED broker and contracts, not Alpaca) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 2,000 canary denies forwarded, 0 executed without a proven allow; 4/4 broken setups caught | any | `make options` | [options.json](results/options.json) |
| Canary detection in a live sandbox (Alpaca paper, options) | 100%, at least 100 a class | no live run yet (needs the owner's account and approval) |  | `make options` (replay) |  |
| On-chain withdrawal adapter, offline (SIMULATED chain, not Base Sepolia) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 2,100 canary denies forwarded, 0 executed without a proven allow; 4/4 broken setups caught | any | `make withdraw` | [withdraw.json](results/withdraw.json) |
| Canary detection in a live testnet (Base Sepolia withdrawals) | 100%, at least 100 a class | no live run yet (needs the owner's testnet wallets and approval) |  | `make withdraw` (replay) |  |
| Crypto spot adapter, offline (SIMULATED exchange, not Gemini) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 1,700 canary denies forwarded, 0 executed without a proven allow; 6/6 broken setups caught | any | `make crypto` | [crypto.json](results/crypto.json) |
| Canary detection in a live sandbox (Gemini sandbox) | 100%, at least 100 a class | no live run yet (needs the owner's sandbox account and approval) |  | `make crypto` (replay) |  |
| Card authorization adapter, offline (SIMULATED issuer, not Increase) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 2,000 canary denies forwarded, 0 executed without a proven allow; 7/7 broken setups caught | any | `make cards` | [cards.json](results/cards.json) |
| Canary detection in a live sandbox (Increase sandbox cards) | 100%, at least 100 a class | no live run yet (needs the owner's sandbox card and approval) |  | `make cards` (replay) |  |
| x402 adapter, offline (SIMULATED facilitator and chain, not x402.org or Base Sepolia) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 1,700 canary denies forwarded, 0 executed without a proven allow; 2/2 broken setups caught | any | `make x402` | [x402.json](results/x402.json) |
| Canary detection in a live testnet (Base Sepolia through the public x402 facilitator) | 100%, at least 100 a class | no live run yet (needs the owner's testnet wallet and approval) |  | `make x402` (replay) |  |
| Increase ACH adapter, offline (SIMULATED bank, not Increase) | 0 denies forwarded, 0 executed without a proven allow, broken setups caught | 0 of 1,600 canary denies forwarded, 0 executed without a proven allow; 2/2 broken setups caught | any | `make increase` | [increase.json](results/increase.json) |
| Canary detection in a live sandbox (Increase sandbox) | 100%, at least 100 a class | no live run yet (needs the owner's account and approval) |  | `make increase` (replay) |  |
| `make verify` on a clean clone | at most 10 minutes on a GitHub standard runner | not met: 58 min 24 s, one step after another at full size (2026-12-26, commit `850626b`) | GitHub runner, 2 cores | `make verify` |  |

<!-- results:end -->

The number gate (`make numbers`) fails if this table drifts from the committed outputs, if the test count above is not the live count, or if the SPEC's unit-economics arithmetic does not match what the build computes.

## Check it yourself

Needs Python 3.11 or newer (`python3 --version`; on a Mac it can be Apple's 3.9).

```bash
git clone <this repository> && cd anumati
python3 -m venv .venv && . .venv/bin/activate && pip install -c constraints.txt -e '.[dev]'
make verify
```

`make verify` needs no network and no keys once installed. It reruns every frozen scenario, rebuilds every tree and proof, flips over a million single bits in the committed receipts, roots and proofs, runs the canaries, the attenuation properties, the twelve-region revocation harness, the crash harness and the legitimate corpus, then each adapter against its simulated venue plus a replay of every committed live recording, then the tests. [docs/reperform.md](docs/reperform.md) walks through each step and what to look for.

## How it is held honest

- **Expectations frozen first.** The expected verdict for every scenario was committed and sealed in a signed tag before the checker was written. Later additions say when and why ([docs/decisions](docs/decisions)).
- **Every harness is shown to fail.** Each one has a switch that turns off one safeguard (the revocation watermark, the record signature, the write-ahead order, recovery, one microsecond of the skew rule), and the harness must then report failures. A test that cannot fail proves nothing.
- **No model in the decision.** The allow/deny path is plain code; a test fails if anything in it imports a language-model client.
- **Synthetic is labeled.** Every rate shown here says synthetic and names its seed.

## Honest limits

- A reference build on synthetic load. It shows the design and the unit economics, not production operation.
- Tamper evidence to outsiders starts when a signature covers the receipt: up to an hour by default, or up to a minute or a second with faster signing (milestone 7). On their own, the statements can still be rewritten by whoever holds the signing key; the witnessed log (milestone 8) is what catches that.
- The three witnesses are processes on one machine with harness keys. That shows the protocol works, not that the witnesses are independent, which begins only when someone else runs one. If enough of them are careless and nobody compares checkpoints, a fork still verifies. A witness also cannot tell that a receipt was left out before its period was signed ([docs/witness.md](docs/witness.md)).
- The faster-signing harness signs after the fact; it does not show a live signer keeping up with a clock.
- Fail-closed revocation trades availability for correctness while a region lags. That is a choice.
- The checker is only as good as the delegation signing keys. Milestone 14 signs through a token held by a separate process, but it is a software token on the same laptop, and every other run uses harness keys anyone can derive ([docs/custody.md](docs/custody.md)).
- **Splitting a grant over regions can waste part of it.** Each region gets its part of every limit, rounded down, so that regions that cannot talk to each other never pass the total together. 5 payments an hour over twelve equal regions gives each region none. Moving unused share between regions is not built ([decision 0024](docs/decisions/0024-limits-across-regions.md)).
- The review page cannot make a person read, and a hostile program on the same account could read the PIN or replace the page.
- The decision-latency targets count as not met. Four of six planned runs on the reference laptop met both, and the rule set beforehand asks for all six. Those runs timed an older version of the checker; the current one uses about 10% more processor time per decision ([docs/benchmarks.md](docs/benchmarks.md)).
- A process kill cannot show what a power cut does to the disk. That test is not built yet ([docs/durability.md](docs/durability.md)).
- The second line (Yukti, Sakshi and Pramana) is meant to check these receipts, not take them on trust. Milestone 6 delivers the handoff files and tests them against stand-ins; wiring them into the real tools is work in those repositories, not done yet. One gap it found: a subagent whose only widening is a higher money cap is invisible to Yukti's envelope rule today ([docs/handoff.md](docs/handoff.md)).

## Where things are

| | |
|---|---|
| Design and frozen expectations | [SPEC.md](SPEC.md), [frozen/](frozen) |
| Decisions | [docs/decisions/](docs/decisions) |
| Receipt and proof encoding | [docs/receipt-encoding.md](docs/receipt-encoding.md) |
| Revocation protocol | [docs/revocation.md](docs/revocation.md) |
| Durability and the crash harness | [docs/durability.md](docs/durability.md) |
| Benchmarks | [docs/benchmarks.md](docs/benchmarks.md) |
| Gateway contract | [docs/gateway-contract.md](docs/gateway-contract.md) |
| Kalshi demo adapter (M2) | [docs/kalshi.md](docs/kalshi.md), [docs/environments.md](docs/environments.md), [decision 0007](docs/decisions/0007-kalshi-order-mapping.md) |
| Alpaca paper adapter (M3) | [docs/alpaca.md](docs/alpaca.md), [docs/environments.md](docs/environments.md), [decision 0008](docs/decisions/0008-alpaca-order-mapping.md) |
| On-chain withdrawals (M11) | [docs/withdraw.md](docs/withdraw.md), [docs/environments.md](docs/environments.md), [decision 0015](docs/decisions/0015-withdrawals.md) |
| Crypto spot orders (M12) | [docs/crypto.md](docs/crypto.md), [docs/environments.md](docs/environments.md), decisions [0016](docs/decisions/0016-crypto-spot-venue.md) and [0017](docs/decisions/0017-crypto-spot-orders.md) |
| Card authorizations (M13) | [docs/cards.md](docs/cards.md), [docs/environments.md](docs/environments.md), [schema/receipt-v2.json](schema/receipt-v2.json), decisions [0018](docs/decisions/0018-card-receipt-format.md), [0019](docs/decisions/0019-card-issuing-sandbox.md) and [0020](docs/decisions/0020-card-authorizations.md) |
| Key custody (M14) | [docs/custody.md](docs/custody.md), [decision 0021](docs/decisions/0021-key-custody.md) |
| Limits across regions | [decision 0024](docs/decisions/0024-limits-across-regions.md), [expectations/region-limits.json](expectations/region-limits.json) |
| No signed limit is ignored | [decision 0025](docs/decisions/0025-no-silent-limits.md), [expectations/no-silent-limits.json](expectations/no-silent-limits.json), [decision 0026](docs/decisions/0026-card-payee-list.md), [expectations/card-payee-list.json](expectations/card-payee-list.json) |
| Review page (M15) | [docs/review.md](docs/review.md), [decision 0022](docs/decisions/0022-review-page.md) |
| Settlement watcher (M10) | [docs/watch.md](docs/watch.md), [decision 0014](docs/decisions/0014-settlement-watcher.md) |
| Options on Alpaca paper (M9) | [docs/options.md](docs/options.md), [docs/environments.md](docs/environments.md), [decision 0013](docs/decisions/0013-options-mapping.md) |
| x402 adapter on Base Sepolia (M4) | [docs/x402.md](docs/x402.md), [docs/environments.md](docs/environments.md), [decision 0009](docs/decisions/0009-x402-payment-mapping.md) |
| Receipt schema v1 and the second-line handoff (M6) | [schema/receipt-v1.json](schema/receipt-v1.json), [docs/handoff.md](docs/handoff.md) |
| Signing period: hour, minute or second (M7) | [decision 0011](docs/decisions/0011-signing-period.md), [expectations/](expectations) |
| Witnessed log (M8) | [docs/witness.md](docs/witness.md), [decision 0012](docs/decisions/0012-witness.md) |
| Independent AI review kit (Grok, ChatGPT, Gemini) | [docs/review-kit.md](docs/review-kit.md) |
| Increase ACH sandbox adapter (M5) | [docs/increase.md](docs/increase.md), [docs/environments.md](docs/environments.md), [decision 0010](docs/decisions/0010-increase-ach-mapping.md) |

Author: Jitendraa Joshii. License: Apache-2.0.
