# Anumati. Standard library plus pytest; no network needed.
PY ?= python3

.PHONY: test freeze-check verify

test:
	$(PY) -m pytest -q

freeze-check:
	$(PY) -I tools/freeze.py --check

# Grows with each M1 step. Today: the lock check and the full test suite.
verify: freeze-check test
