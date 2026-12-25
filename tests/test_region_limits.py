"""Decision 0024: a grant's limits hold across regions that cannot talk to each other."""

from __future__ import annotations

import ast
import inspect
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from anumati import region_limits as R
from anumati.scope import region_part, shares_sound

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def sample() -> Counter[str]:
    return R.run(1500, seed=5)


def test_partitioned_cap_never_exceeded_under_partition(sample: Counter[str]) -> None:
    """SPEC B4: no total, count, market or merchant limit is passed by regions that never talk."""
    assert R.judge(sample) == [] and R.exceeded(sample) == {}


def test_the_sample_reaches_what_it_is_for(sample: Counter[str]) -> None:
    assert all(sample[f"exact_{k}"] > 5 for k in R.OVER) and sample["spent_out"] > 300
    assert all(sample[f"hops_{n}"] > 100 for n in (1, 2, 3)) and all(sample[f"kind_{k}"] > 100 for k in R.KINDS)


@pytest.mark.parametrize("which", R.EXPECTED["broken_checkers_must_be_caught"] | R.ADDED)
def test_each_broken_checker_breaks_a_total(which: str) -> None:
    assert R.exceeded(R.run(1000, weaken=which)), which


def test_a_checker_that_denies_too_much_is_caught() -> None:
    from unittest import mock
    with mock.patch.dict(R.BROKEN, {"strict": ("region_part", lambda limit, b, r: region_part(limit, b, r) - 1)}):
        c = R.run(200, weaken="strict")
    assert c["denied_though_every_part_had_room"] and any("denied_though" in x for x in R.judge(c))


def test_card_merchant_cases_are_as_frozen() -> None:
    assert all(x["as_expected"] for x in R.cards()), R.cards()


def test_the_judges_do_not_use_the_rule_they_judge() -> None:
    names = {a.name for n in ast.walk(ast.parse(Path(R.__file__).read_text())) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert not names & {"region_part", "shares_sound", "over_region_part"}
    assert "C." not in inspect.getsource(R.Tally) and "BROKEN" not in inspect.getsource(R.Tally)


@pytest.mark.parametrize("shares", [{"r01": 1, "r02": 1}, {"r01": 7, "r02": 0, "r03": 5}, {f"r{i:02d}": i for i in range(1, 13)}, {"r01": 0}, {}])
def test_parts_never_add_up_to_more_than_the_whole(shares: dict[str, int]) -> None:
    body = {"region_shares_minor": shares, "limits": {"notional_cap_minor": 100}}
    assert shares_sound(body)
    for limit in range(60):
        parts = [region_part(limit, body, r) for r in shares]
        assert sum(parts) <= limit and all(type(p) is int and p >= 0 for p in parts) and region_part(limit, body, "r12" if "r12" not in shares else "r99") == 0
    if len([s for s in shares.values() if s]) == 1:
        assert max(region_part(9, body, r) for r in shares) == 9


@pytest.mark.parametrize(("shares", "sound"), [({"r01": 60, "r02": 40}, True), ({"r01": 60, "r02": 41}, False), ({"r01": 200, "r02": -100}, False), ({"r01": 0}, True), ({}, True),
                                               ({"r01": 1, "r02": "5"}, False), ({"r01": 1, "r02": None}, False), ({"r01": True}, False)])
def test_when_shares_are_sound(shares: dict[str, Any], sound: bool) -> None:
    assert shares_sound({"region_shares_minor": shares, "limits": {"notional_cap_minor": 100}}) is sound


def test_a_malformed_share_in_another_region_denies_and_does_not_raise() -> None:
    from anumati.check import RegionState, check
    from anumati.grants import Registry, harness_private_key
    from anumati.harness import load_anyway
    key, reg = harness_private_key("human:h"), Registry()
    reg.add_key("human:h", key.public_key())
    h = load_anyway(reg, {"grantor": "human:h", "grantee": "agent:a", "parent": None, "rails": ["order"], "scope": R.SCOPES["equity"], "nonce": "n",
                            "limits": {"notional_cap_minor": 100, "per_action_cap_minor": 100, "velocity": {"max_actions": 9, "per_seconds": 60}},
                            "region_shares_minor": {"r01": 50, "r02": "5"}, "not_before_us": R.T0, "expires_us": R.T0 + R.S}, key).grant_hash
    a = {"action_id": "a" * 64, "by": "agent:a", "grant": h, "principal_account": "human:h", "rail": "order", "venue": "sim", "amount_minor": 1, "currency": "USD",
         "side": "buy", "instrument_class": "us_equity", "client_ts_us": R.T0, "policy_version": R.POLICY.version}
    assert check(a, R.T0, RegionState("r01", {R.POLICY.version}, R.T0), reg, R.POLICY).reason.value == "region_share_exhausted"


def test_the_attenuation_tool_starts_as_make_starts_it() -> None:
    """Run as a script, tools/ comes first on the path and tools/numbers.py hides the standard module of that name."""
    import os
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "tools/attenuation.py", "--help"], cwd=ROOT, env={**os.environ, "PYTHONPATH": "src"}, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-300:]
