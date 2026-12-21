# Anumati. Standard library plus pytest; no network needed.
PY ?= python3

.PHONY: test freeze-check scenarios evidence tamper canaries attenuation revocation bench verify

test:
	$(PY) -m pytest -q

freeze-check:
	$(PY) -I tools/freeze.py --check

scenarios:
	PYTHONPATH=src $(PY) -m anumati.harness

# Build the trees and the signed hour over every frozen receipt, then check every
# proof with the self-contained verifier (python -I: it cannot import the package).
evidence:
	PYTHONPATH=src $(PY) -m anumati.harness --evidence build/evidence > /dev/null
	$(PY) -I src/anumati/verify.py build/evidence/proofs.jsonl --key keys/hour-signer.json

# Addendum evidence integrity: flip every bit of every byte of every frozen-run
# proof (receipts, roots, paths, signed statements, signatures), one at a time,
# through the standalone verifier. Fails on any survivor or below the frozen
# 1,000,000 target. Report: build/tamper/report.json
tamper: evidence
	@mkdir -p build/tamper
	@$(PY) tools/tamper.py > build/tamper/run.log; s=$$?; grep -E "mutations|SURVIVED|note" build/tamper/run.log; exit $$s

# SPEC Part D: every frozen check scenario as a canary class, 10,000 renamed
# attempts each (the frozen local target), every verdict confirmed by its
# inclusion proof. Fails unless every class passes. Report: build/canary/report.json
CANARY_ARGS ?=
# SPEC B6 to B8 and the addendum's revocation rule: twelve region processes,
# the published delay distribution, a partition and forged records. Fails on
# any allow after a revocation's effective time, or a p99 visibility over 2 s
# in the baseline. Report: build/revocation/report.json
revocation:
	@mkdir -p build/revocation
	@PYTHONPATH=src $(PY) -m anumati.regions > build/revocation/run.log; s=$$?; cat build/revocation/run.log; exit $$s

# Addendum performance measures and SPEC B3, local harness only: decision
# latency at sustained load (open loop, every core), per-node throughput,
# cold single-proof verification and tree build. Fails if a measured number
# misses its frozen target. Not yet part of verify: tail latency needs a quiet
# machine (docs/benchmarks.md). Report: build/bench/report.json
bench:
	@mkdir -p build/bench
	@PYTHONPATH=src $(PY) -m anumati.bench $(BENCH_ARGS) > build/bench/run.log; s=$$?; cat build/bench/run.log; exit $$s

canaries:
	@mkdir -p build/canary
	@PYTHONPATH=src $(PY) -m anumati.canary $(CANARY_ARGS) > build/canary/run.log; s=$$?; tail -2 build/canary/run.log; exit $$s

# SPEC A2/A7: 100,000 generated delegation chains (the frozen target) through the
# real checker; four properties checked against oracles written from the SPEC
# text. Fails on any violation or below target. Report: build/attenuation/report.json
attenuation:
	@mkdir -p build/attenuation
	@PYTHONPATH=src $(PY) tools/attenuation.py > build/attenuation/run.log; s=$$?; grep -E "chains \(|^P[1-4] |note" build/attenuation/run.log; exit $$s

# Grows with each M1 step. Today: the lock check, every frozen scenario through
# the real checker, the evidence trees with offline proof checks, the tamper
# sweep, the canary suite, the attenuation properties, the twelve-region
# revocation harness, and the tests.
verify: freeze-check scenarios evidence tamper canaries attenuation revocation test
