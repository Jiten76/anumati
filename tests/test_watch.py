"""M10: the settlement watcher, on a simulated chain. Expectations were frozen first; ``make watch`` runs all of them at full size."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from anumati import watch_run as R
from anumati.adapters import evm
from anumati.adapters import x402 as x
from anumati.watch import APPROVAL, CANCELED, ProofFolder, StateError, Watcher, load_state, main
from anumati.watch_sim import START_BLOCK

T_FINAL = 200


@pytest.fixture(scope="module")
def world() -> Iterator[R.World]:
    with tempfile.TemporaryDirectory() as d:
        yield R.World(Path(d))


@pytest.fixture
def r(world: R.World, tmp_path: Path) -> R.Run:
    return R.Run(world, tmp_path, None).honest()


def _alerts(rep: dict[str, Any]) -> list[tuple[str, str]]:
    return sorted((a["kind"], a["status"]) for a in rep["alerts"].values())


def test_event_topics_are_the_published_ones() -> None:
    assert APPROVAL == "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"  # ERC-20
    assert x.TRANSFER == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    assert CANCELED == evm.topic("AuthorizationCanceled(address,bytes32)")


def test_every_planted_case_is_as_frozen(world: R.World, tmp_path: Path) -> None:
    got = R.planted(world, tmp_path, None)
    assert set(got) == {"honest", *R.EXP["planted"], *R.EXP["must_stay_quiet"], *R.EXP["known_limit_not_caught"]}
    assert not {n: c for n, c in got.items() if not c["pass"]}
    assert all(c["pass"] for c in R.refusals(world, tmp_path).values())


def test_random_schedules_agree_with_the_chain(world: R.World, tmp_path: Path) -> None:
    got = R.schedules(world, tmp_path, None, 25)
    assert (got["missed"], got["false_alerts"], got["wrong_settled"]) == (0, 0, 0), got["failing_seeds"]


@pytest.mark.parametrize("seed", [20261248, 20261340, 20261358, 20261374, 20262185, 20262225, 20262235])
def test_schedules_that_once_raised_a_false_alert(world: R.World, tmp_path: Path, seed: int) -> None:
    """While reads did not add up, the watcher concluded something from a missing half, or from one payment seen before and after a reorganization."""
    got = R.random_schedule(world, tmp_path, seed, None)
    assert (got["missed"], got["false"], got["wrong_settled"]) == (0, 0, 0)


@pytest.mark.parametrize("how", R.WEAKEN)
def test_each_weakened_watcher_fails(world: R.World, tmp_path: Path, how: str) -> None:
    assert set(R.WEAKEN) == set(R.EXP["weakened_runs_must_fail"])
    assert any(not c["pass"] for c in R.planted(world, tmp_path, how).values())


# ------------------------------------------------------------ logs that move no money

def test_an_approval_left_out_at_first_is_found_when_its_block_is_final(r: R.Run) -> None:
    r.on(20.5, lambda: r.chain.add("approve", [r.chain.approval(R.THIEF, 5)]))  # type: ignore[arg-type,return-value]
    r.on(20.5, lambda: r.chain.leave_out_kind.add(APPROVAL))
    r.on(40.5, lambda: r.chain.leave_out_kind.clear())
    rep = r.go(T_FINAL)
    assert _alerts(rep) == [("approval_outside_gateway", "open")]
    a = next(iter(rep["alerts"].values()))
    assert 100 < a["raised_at_us"] / 1e6 - a["block_time_s"] < 130  # only at finality: the balance could not show it


def test_a_missing_authorization_raises_an_alert_that_the_second_read_explains(r: R.Run) -> None:
    r.on(18.5, lambda: r.chain.leave_out_kind.add(x.AUTHORIZATION_USED))
    r.on(21, lambda: r.chain.leave_out_kind.clear())
    rep = r.go(T_FINAL)
    assert _alerts(rep) == [("transfer_without_authorization", "explained")]
    assert len(rep["settled"]) == 6


# ------------------------------------------------------------ alerts, state and restarts

def test_an_outage_right_after_a_failed_read_still_raises_stalled(r: R.Run) -> None:
    r.on(18.5, lambda: setattr(r.chain, "leave_out", lambda h: True))
    r.on(20.5, lambda: setattr(r.chain, "down", True))
    assert ("stalled", "open") in _alerts(r.go(100))


def test_an_alert_that_was_reorged_away_reopens_if_the_transfer_returns(r: R.Run) -> None:
    c = r.chain
    r.on(20.5, lambda: R.void(c.add("theft", [c.transfer(R.THIEF, 9)])))
    kept: dict[str, Any] = {}

    def away() -> None:
        kept.update({h: dict(t) for h, t in c.txs.items() if t["block"] >= R.block_at(20)})
        c.reorg(R.block_at(20), lambda h: None)

    r.on(24.5, away)
    r.on(28.5, lambda: c.txs.update({h: {**t, "block": c.head() + 1} for h, t in kept.items()}))
    assert _alerts(r.go(40)) == [("transfer_without_authorization", "open")]


def test_a_late_proof_is_noted_and_the_alert_stays(world: R.World, r: R.Run) -> None:
    r.proofs = [(at + 200, p) for at, p in world.proofs]
    r.w.feed = R.Feed(r.proofs, r.chain)
    rep = r.go(340)
    assert _alerts(rep) == [("no_proven_allow", "proven_late")] * 6
    assert len(rep["settled"]) == 6


def test_the_first_block_of_the_watch_may_be_replaced(r: R.Run) -> None:
    r.on(3, lambda: r.chain.reorg(START_BLOCK - 5, lambda h: r.chain.txs[h]["block"]))
    rep = r.go()
    assert not rep["alerts"] and len(rep["settled"]) == 6


def test_state_is_never_half_written_or_overwritten(world: R.World, r: R.Run) -> None:
    r.go(20)
    good = r.path.read_bytes()
    assert load_state(r.path) == r.w.state
    for cut in (0, 1, len(good) // 2, len(good) - 1):
        r.path.write_bytes(good[:cut])
        with pytest.raises(StateError):
            r.restart()
    r.path.write_bytes(good)
    with pytest.raises(StateError, match="exists"):
        r._start(Watcher.begin)


def test_a_malformed_answer_is_a_failed_read_not_a_crash(r: R.Run) -> None:
    real = r.chain._answer
    for junk in ({}, [], "0x", "zz", None, 7, [{"topics": []}]):
        r.chain._answer = lambda m, p, junk=junk: junk if m != "eth_chainId" else real(m, p)  # type: ignore[method-assign,misc]
        r.w.read()
    r.chain._answer = real  # type: ignore[method-assign]
    assert not r.go(10)["alerts"]


# ------------------------------------------------------------ the live command

def test_live_needs_explicit_approval(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANUMATI_WATCH_LIVE", raising=False)
    with pytest.raises(SystemExit, match="ANUMATI_WATCH_LIVE"):
        main(["--wallet", R.THIEF, "--proofs", str(tmp_path), "--state", str(tmp_path / "s.json")])


def test_proof_folder_reads_each_file_once_and_again_when_it_changes(tmp_path: Path) -> None:
    f = ProofFolder(tmp_path)
    p = tmp_path / "proofs.jsonl"
    p.write_text(json.dumps({"n": 1}) + "\n")
    assert f() == [{"n": 1}] and f() == []
    p.write_text('{"n": 1}\n{"n": 2')
    assert f() == []  # half written
    p.write_text('{"n": 1}\n{"n": 2}\n')
    assert f() == [{"n": 1}, {"n": 2}]
