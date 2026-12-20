# Anumati. Standard library plus pytest; no network needed.
PY ?= python3

.PHONY: test freeze-check scenarios verify

test:
	$(PY) -m pytest -q

freeze-check:
	$(PY) -I tools/freeze.py --check

scenarios:
	PYTHONPATH=src $(PY) -m anumati.harness

# Grows with each M1 step. Today: the lock check, every frozen scenario through
# the real checker, and the full test suite.
verify: freeze-check scenarios test
