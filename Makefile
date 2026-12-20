# Anumati. Standard library plus pytest; no network needed.
PY ?= python3

.PHONY: test freeze-check scenarios evidence canaries attenuation verify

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

# SPEC Part D: every frozen check scenario as a canary class, 10,000 renamed
# attempts each (the frozen local target), every verdict confirmed by its
# inclusion proof. Fails unless every class passes. Report: build/canary/report.json
CANARY_ARGS ?=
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
# the real checker, the evidence trees with offline proof checks, the canary
# suite, the attenuation properties, and the tests.
verify: freeze-check scenarios evidence canaries attenuation test
