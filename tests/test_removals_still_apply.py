"""Every safeguard that a removal list takes out is still in the code, once.

The lists in tests/generated take a safeguard out and ask whether a test notices. When the code is rewritten and a
list is not, that safeguard is no longer tried. The lists take long and run on GitHub; this says it at once.
"""
from __future__ import annotations

import sys
from importlib import import_module
from pathlib import Path

import pytest

GENERATED = Path(__file__).parent / "generated"
SRC = Path(__file__).resolve().parents[1] / "src" / "anumati"


@pytest.mark.parametrize("name", sorted(p.stem for p in GENERATED.glob("remove_*.py")))
def test_every_safeguard_is_still_in_the_code(name, monkeypatch):
    monkeypatch.setattr(sys, "path", [str(GENERATED), *sys.path])
    cuts = [x for x in import_module(name).SAFEGUARDS if x[2]]
    assert cuts
    gone = {what: n for what, file, old, *_ in cuts if (n := (SRC / file).read_text().count(old)) != 1}
    assert not gone, f"{name}: taken out of the code, or there more than once: {gone}"
