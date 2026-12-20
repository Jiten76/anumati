# Anumati. Standard library plus pytest; no network needed.
PY ?= python3

.PHONY: test freeze-check scenarios evidence verify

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

# Grows with each M1 step. Today: the lock check, every frozen scenario through
# the real checker, the evidence trees with offline proof checks, and the tests.
verify: freeze-check scenarios evidence test
