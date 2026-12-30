# Anumati. Standard library plus pytest; no network needed.
PY ?= python3

.PHONY: misbehaving one-decider tricked-agent payment-life dishonest-operator deep-attacks silent-limits region-limits review review-page custody cards crypto withdraw watch test freeze-check scenarios evidence tamper canaries attenuation revocation crash contract legit numbers bench kalshi alpaca x402 increase options periods witness verify

test:
	@echo "== $@"
	$(PY) -m pytest -q

freeze-check:
	@echo "== $@"
	$(PY) -I tools/freeze.py --check

scenarios:
	@echo "== $@"
	PYTHONPATH=src $(PY) -m anumati.harness --report build/scenarios/report.json

# Build the trees and the signed hour over every frozen receipt, then check every
# proof with the self-contained verifier (python -I: it cannot import the package).
evidence:
	@echo "== $@"
	PYTHONPATH=src $(PY) -m anumati.harness --evidence build/evidence > /dev/null
	$(PY) -I src/anumati/verify.py build/evidence/proofs.jsonl --key keys/hour-signer.json

# Addendum evidence integrity: flip every bit of every byte of every frozen-run
# proof (receipts, roots, paths, signed statements, signatures), one at a time,
# through the standalone verifier. Fails on any survivor or below the frozen
# 1,000,000 target. Report: build/tamper/report.json
tamper: evidence
	@echo "== $@"
	@mkdir -p build/tamper
	@$(PY) tools/tamper.py > build/tamper/run.log; s=$$?; grep -E "mutations|SURVIVED|note" build/tamper/run.log; exit $$s

# M7, decision 0011: the same receipts signed every hour, minute and second. Exact
# counts against expectations/signing-periods.json, twelve planted cases, a bit-flip
# sweep of every faster proof and of the statement chain, and the measured cost.
# Report: build/periods/report.json
periods: evidence
	@echo "== $@"
	@mkdir -p build/periods
	@PYTHONPATH=src $(PY) -m anumati.periods > build/periods/run.log; s=$$?; cat build/periods/run.log; exit $$s

# M8, decision 0012: three separate witness processes co-sign the statement log only
# when it extends what they last signed. Honest run, every planted fork, rollback and
# split view, consistency proofs for every size pair to 65, and a bit-flip sweep.
# Report: build/witness/report.json
witness: evidence
	@echo "== $@"
	@mkdir -p build/witness
	@PYTHONPATH=src $(PY) -m anumati.witness_run > build/witness/run.log; s=$$?; cat build/witness/run.log; exit $$s

# SPEC Part D: every frozen check scenario as a canary class, 10,000 renamed
# attempts each (the frozen local target), every verdict confirmed by its
# inclusion proof. Fails unless every class passes. Report: build/canary/report.json
CANARY_ARGS ?=
# SPEC B6 to B8 and the addendum's revocation rule: twelve region processes,
# the published delay distribution, a partition and forged records. Fails on
# any allow after a revocation's effective time, or a p99 visibility over 2 s
# in the baseline. Report: build/revocation/report.json
revocation:
	@echo "== $@"
	@mkdir -p build/revocation
	@PYTHONPATH=src $(PY) -m anumati.regions > build/revocation/run.log; s=$$?; cat build/revocation/run.log; exit $$s

# SPEC B5 made durable: a region answers only after the decision's receipt is
# flushed to its log. 200 lives of a node, each ended by SIGKILL (timers and exact
# failpoints, including torn writes), then an audit of the log against every answer
# the callers received. Fails on a lost answer, a double allow, an exceeded limit, a
# reused nonce, a replay that differs, or a restart that does not fail closed.
# Report: build/crash/report.json; method in docs/durability.md
CRASH_ARGS ?=
crash:
	@echo "== $@"
	@mkdir -p build/crash
	@PYTHONPATH=src $(PY) -m anumati.crash $(CRASH_ARGS) > build/crash/run.log; s=$$?; cat build/crash/run.log; exit $$s

# The gateway contract: ordered cases run through the real check() and durable log
# (including a region restart), written to contract/gateway-contract.json with its
# SHA-256. Fails if the checker now produces anything different, so a change the
# gateway relies on cannot land silently. docs/gateway-contract.md
contract:
	@echo "== $@"
	@PYTHONPATH=src $(PY) -m anumati.contract --check

# Addendum correctness: false denies on the legitimate corpus, exactly 0. A seeded,
# byte-replayable corpus (synthetic: market open overlapping a crypto spike, 50,000/s
# simulated peak, subagent bursts, skewed regions, a feed stall, a revocation storm),
# about 15% of it sitting exactly on a limit, decided by the real check() in all
# twelve regions, every receipt proven by the standalone verifier. Fails on any deny,
# an edge tag that is not exact, or a rail execution without a proven allow.
# Report: build/legit/report.json
LEGIT_ARGS ?=
legit:
	@echo "== $@"
	@mkdir -p build/legit
	@PYTHONPATH=src $(PY) -m anumati.generator $(LEGIT_ARGS) > build/legit/run.log; s=$$?; cat build/legit/run.log; exit $$s

# M2, offline: the Kalshi demo adapter against a SIMULATED exchange (not Kalshi),
# its exact replay, two broken setups that must be caught by reconciling the
# exchange's own records, and a replay of every committed live recording under
# recordings/kalshi-demo/. No network, no keys. A live run is never part of verify:
# docs/kalshi.md. Report: build/kalshi/report.json
kalshi:
	@echo "== $@"
	@mkdir -p build/kalshi
	@PYTHONPATH=src $(PY) tools/adapter_check.py kalshi > build/kalshi/run.log; s=$$?; cat build/kalshi/run.log; exit $$s

# M3, offline: the Alpaca paper adapter against a SIMULATED broker (not Alpaca),
# the same checks as make kalshi, and a replay of every committed live recording
# under recordings/alpaca-paper/. No network, no keys. docs/alpaca.md.
# Report: build/alpaca/report.json
alpaca:
	@echo "== $@"
	@mkdir -p build/alpaca
	@PYTHONPATH=src $(PY) tools/adapter_check.py alpaca > build/alpaca/run.log; s=$$?; cat build/alpaca/run.log; exit $$s

# M4, offline: the x402 adapter against a SIMULATED facilitator and chain (not
# x402.org, not Base Sepolia), the same checks as make kalshi, and a replay of every
# committed live recording under recordings/x402-base-sepolia/. No network, no keys.
# docs/x402.md. Report: build/x402/report.json
x402:
	@echo "== $@"
	@mkdir -p build/x402
	@PYTHONPATH=src $(PY) tools/adapter_check.py x402 > build/x402/run.log; s=$$?; cat build/x402/run.log; exit $$s

# M5, offline: the Increase ACH adapter against a SIMULATED bank (not Increase),
# with a return on one transfer, the same checks as make kalshi, and a replay of
# every committed live recording under recordings/increase-sandbox/. No network,
# no keys. docs/increase.md. Report: build/increase/report.json
increase:
	@echo "== $@"
	@mkdir -p build/increase
	@PYTHONPATH=src $(PY) tools/adapter_check.py increase > build/increase/run.log; s=$$?; cat build/increase/run.log; exit $$s

# M9, offline: option orders on the Alpaca adapter against a SIMULATED broker (not
# Alpaca), the same checks as make kalshi plus two broken setups of its own: a long
# call exercised at expiry, and a gateway that ignores the contract rules. No network,
# no keys. docs/options.md. Report: build/options/report.json
options:
	@echo "== $@"
	@mkdir -p build/options
	@PYTHONPATH=src $(PY) tools/adapter_check.py options > build/options/run.log; s=$$?; cat build/options/run.log; exit $$s

# M10, decision 0014: the settlement watcher on a SIMULATED chain (not Base Sepolia).
# Planted thefts, reorganizations and endpoint faults, 300 random schedules compared
# with the chain's final state, four weakened watchers that must fail. No network, no
# keys. docs/watch.md. Report: build/watch/report.json
watch:
	@echo "== $@"
	@mkdir -p build/watch
	@PYTHONPATH=src $(PY) -m anumati.watch_run > build/watch/run.log; s=$$?; cat build/watch/run.log; exit $$s

# M11, decision 0015: on-chain withdrawals against a SIMULATED chain (not Base Sepolia):
# lookalike and mistyped destinations, wrong chains, four broken gateways. No network,
# no real keys. docs/withdraw.md. Report: build/withdraw/report.json
withdraw:
	@echo "== $@"
	@mkdir -p build/withdraw
	@PYTHONPATH=src $(PY) tools/adapter_check.py withdraw > build/withdraw/run.log; s=$$?; cat build/withdraw/run.log; exit $$s

# M12, decisions 0016 and 0017: crypto spot orders against a SIMULATED exchange (not Gemini):
# a full run, its replay, and six broken setups that must be caught. No network, no keys.
# docs/crypto.md. Report: build/crypto/report.json
crypto:
	@echo "== $@"
	@mkdir -p build/crypto
	@PYTHONPATH=src $(PY) tools/adapter_check.py crypto > build/crypto/run.log; s=$$?; cat build/crypto/run.log; exit $$s

# M13, decisions 0018 to 0020: card authorizations against a SIMULATED issuer (not Increase):
# four approvals, 20 canary classes, exact replay, seven broken setups. The first live run is
# in docs/cards.md. Report: build/cards/report.json
cards:
	@echo "== $@"
	@mkdir -p build/cards
	@PYTHONPATH=src $(PY) tools/adapter_check.py cards > build/cards/run.log; s=$$?; cat build/cards/run.log; exit $$s

# M14, decision 0021: signing keys in a PKCS#11 token (SoftHSM: software, not hardware), held by
# separate signer processes. 25 frozen cases and five broken setups. Not part of verify: it needs
# python-pkcs11 and a SoftHSM build. docs/custody.md. Report: build/custody/report.json
custody:
	@mkdir -p build/custody
	@PYTHONPATH=src $(PY) -m anumati.custody_run > build/custody/run.log; s=$$?; cat build/custody/run.log; exit $$s

# M15, decision 0022: the page where a person reads, approves and revokes, driven over HTTP against twelve
# SIMULATED regions. 29 frozen cases, six broken setups. No network, throwaway keys. docs/review.md.
# With keys in SoftHSM: make review REVIEW_ARGS=--token. Report: build/review/report.json
REVIEW_ARGS ?=
review:
	@echo "== $@"
	@mkdir -p build/review
	@PYTHONPATH=src $(PY) -m anumati.review_run $(REVIEW_ARGS) > build/review/run.log; s=$$?; cat build/review/run.log; exit $$s

# The same page for a person to try, until Ctrl-C. Practice only: made-up agents, no real money.
review-page:
	@PYTHONPATH=src $(PY) -m anumati.review_run --serve

# SPEC G6 and G13, addendum reperformance: the unit-economics table recomputed from
# the build, proof sizes against 32 x ceil(log2 n), the README results block against
# the committed outputs in results/, the README test count against pytest, and every
# deterministic number in results/ against this run's reports. tools/numbers.py
numbers:
	@echo "== $@"
	@PYTHONPATH=src $(PY) tools/numbers.py --fresh

# Addendum performance measures and SPEC B3, local harness only: decision
# latency at sustained load (open loop, every core), per-node throughput,
# cold single-proof verification and tree build, every decision flushed to its
# durable log (group commit). Fails if a measured number
# misses its frozen target. Not yet part of verify: tail latency needs a quiet
# machine (docs/benchmarks.md). Report: build/bench/report.json
bench:
	@mkdir -p build/bench
	@PYTHONPATH=src $(PY) -m anumati.bench $(BENCH_ARGS) > build/bench/run.log; s=$$?; cat build/bench/run.log; exit $$s

canaries:
	@echo "== $@"
	@mkdir -p build/canary
	@PYTHONPATH=src $(PY) -m anumati.canary $(CANARY_ARGS) > build/canary/run.log; s=$$?; tail -2 build/canary/run.log; exit $$s

# SPEC A2/A7: 100,000 generated delegation chains (the frozen target) through the
# real checker; four properties checked against oracles written from the SPEC
# text. Fails on any violation or below target. Report: build/attenuation/report.json
attenuation:
	@echo "== $@"
	@mkdir -p build/attenuation
	@PYTHONPATH=src $(PY) tools/attenuation.py > build/attenuation/run.log; s=$$?; grep -E "chains \(|^P[1-4] |note" build/attenuation/run.log; exit $$s

# SPEC B4, decisions 0023 and 0024: 20,000 generated grant chains spent in twelve SIMULATED regions that
# never talk to each other. No total may pass its limit, and six broken checkers must be caught.
# Report: build/region-limits/report.json
region-limits:
	@echo "== $@"
	@mkdir -p build/region-limits
	@PYTHONPATH=src $(PY) -m anumati.region_limits > build/region-limits/run.log; s=$$?; cat build/region-limits/run.log; exit $$s

# Everything in M1: the lock check, every frozen scenario through the real checker,
# the evidence trees with offline proof checks, the tamper sweep, the canary suite,
# the attenuation properties, the twelve-region revocation harness, the crash
# harness, the gateway contract, the legitimate corpus, the number gate, the tests;
# from M2 and M3, each adapter offline and every committed live recording replayed.
# Decision 0025: a signed limit is enforced or refused, never ignored. 20,000 generated
# grant chains, each with one limit nobody has heard of: signing and loading must name
# it, and past both it must stop the payments it is about and no others. Then the written
# cases and eight checkers that are broken on purpose. Report: build/silent-limits/report.json
# An exchange that misbehaves, behind the real runs; then each safeguard removed in turn (tests/generated/RULES.md).
misbehaving:
	@echo "== $@"
	@mkdir -p build/misbehaving
	@PYTHONPATH=src:tests $(PY) -m generated.drive --worlds 1500 > build/misbehaving/run.log; s=$$?; cat build/misbehaving/run.log; exit $$s
	@PYTHONPATH=src:tests $(PY) -m generated.remove > build/misbehaving/remove.log; s=$$?; cat build/misbehaving/remove.log; exit $$s

# One decider at a time across machines and backups (decision 0027): every order of events up to a
# stated size, then real processes under failure, then each safeguard removed in turn.
one-decider:
	@echo "== $@"
	@mkdir -p build/one-decider
	@PYTHONPATH=src $(PY) -m anumati.quorum_model --quick --report build/one-decider/orders.json
	@PYTHONPATH=src:tests $(PY) tests/generated/one_decider.py > build/one-decider/attack.json; s=$$?; cat build/one-decider/attack.json; exit $$s
	@$(PY) tests/generated/remove_deciders.py > build/one-decider/remove.log; s=$$?; cat build/one-decider/remove.log; exit $$s

# An agent wholly in an attacker's hands (decision 0028): it must get through with the grants of
# before, and send nothing wrongly with one grant for each bill. Then each safeguard removed in turn.
tricked-agent:
	@echo "== $@"
	@mkdir -p build/tricked-agent
	@! PYTHONPATH=src:tests $(PY) tests/generated/tricked_agent.py --grants list > build/tricked-agent/before.json; s=$$?; cat build/tricked-agent/before.json; exit $$s
	@PYTHONPATH=src:tests $(PY) tests/generated/tricked_agent.py --worlds 1000 > build/tricked-agent/desk.json; s=$$?; cat build/tricked-agent/desk.json; exit $$s
	@$(PY) tests/generated/remove_bills.py > build/tricked-agent/remove.log; s=$$?; cat build/tricked-agent/remove.log; exit $$s

# What became of a payment after the yes (decision 0029): as it was before, then followed, then without each safeguard.
payment-life:
	@mkdir -p build/payment-life
	@! PYTHONPATH=src:tests $(PY) tests/generated/payment_life.py --way today --worlds 200 > build/payment-life/before.json; s=$$?; cat build/payment-life/before.json; exit $$s
	@PYTHONPATH=src:tests $(PY) tests/generated/payment_life.py --worlds 200 > build/payment-life/followed.json; s=$$?; cat build/payment-life/followed.json; exit $$s
	@$(PY) tests/generated/remove_life.py > build/payment-life/remove.log; s=$$?; cat build/payment-life/remove.log; exit $$s

# The person who runs Anumati edits its history (decision 0030): the audit as it was, with notaries outside, then without each part.
dishonest-operator:
	@mkdir -p build/dishonest-operator
	@! PYTHONPATH=src:tests $(PY) tests/generated/dishonest_operator.py --audit today > build/dishonest-operator/before.json; s=$$?; cat build/dishonest-operator/before.json; exit $$s
	@PYTHONPATH=src:tests $(PY) tests/generated/dishonest_operator.py --seeds 100 > build/dishonest-operator/outside.json; s=$$?; cat build/dishonest-operator/outside.json; exit $$s
	@$(PY) tests/generated/remove_operator.py > build/dishonest-operator/remove.log; s=$$?; cat build/dishonest-operator/remove.log; exit $$s

# What Anumati believed without checking (decision 0031): several people in one region, wrong clocks and tricked agents,
# judged by books of its own. Then without each safeguard. The recorded attacks of others need a copy of AgentDojo, which
# is not in this repository: python3 tests/generated/outside_banking.py --data DIR
deep-attacks:
	@echo "== $@"
	@mkdir -p build/deep-attacks
	@PYTHONPATH=src:tests $(PY) tests/generated/deep_attacks.py --worlds 1000 > build/deep-attacks/attack.json; s=$$?; cat build/deep-attacks/attack.json; exit $$s
	@$(PY) tests/generated/remove_deep.py > build/deep-attacks/remove.log; s=$$?; cat build/deep-attacks/remove.log; exit $$s

silent-limits:
	@echo "== $@"
	@mkdir -p build/silent-limits
	@PYTHONPATH=src $(PY) -m anumati.silent_limits > build/silent-limits/run.log; s=$$?; cat build/silent-limits/run.log; exit $$s

verify: freeze-check scenarios evidence tamper periods witness canaries attenuation region-limits silent-limits revocation crash contract legit kalshi alpaca x402 increase options withdraw crypto cards watch review misbehaving one-decider tricked-agent payment-life dishonest-operator deep-attacks numbers test

# SPEC Part G, G12: lint and strict types (needs the dev extras: pip install -c constraints.txt -e '.[dev]').
# CI runs this on every push; not part of verify, so a clean clone without the dev
# tools can still run verify.
lint:
	@ruff check src tests tools && mypy src/anumati

# SPEC Part G, G10: re-read every third-party fact from its primary source (network).
# The offline half runs in verify through tests/test_release_and_facts.py.
facts:
	@$(PY) tools/check_facts.py
