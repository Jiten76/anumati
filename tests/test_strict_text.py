"""A value followed by a newline is not the value. In Python, ``$`` also matches just before a final newline; ``\\Z`` does not."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from anumati.adapters import options as op
from anumati.adapters import x402 as x
from anumati.adapters.base import AdapterRefused
from anumati.ids import derive_action_id

SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.mark.parametrize("field", ["payTo", "amount", "asset"])
def test_x402_refuses_a_trailing_newline(field: str) -> None:
    req = x.usdc_requirement("0x" + "ab" * 20, 100)
    with pytest.raises(AdapterRefused):
        x.to_action({**req, field: req[field] + "\n"})


def test_option_prices_and_symbols_refuse_a_trailing_newline() -> None:
    with pytest.raises(AdapterRefused):
        op.price_cents("5.10\n")
    with pytest.raises(AdapterRefused):
        op.parse_symbol("SPY270120C00600000\n")


def test_ids_are_exactly_64_characters() -> None:
    from anumati import ids
    good = derive_action_id("agent:a", "k")
    assert ids._HEX64.match(good) and not ids._HEX64.match(good + "\n")


def test_no_pattern_in_the_source_ends_with_a_dollar_sign() -> None:
    bad = [f"{p.name}:{n}" for p in SRC.rglob("*.py") for n, line in enumerate(p.read_text().splitlines(), 1) if re.search(r"re\.(compile|match)\(.*\$[\"']", line)]
    assert not bad
