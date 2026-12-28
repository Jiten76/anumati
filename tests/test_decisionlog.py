"""The durable decision log: write-ahead order, recovery, torn tails, corruption, failed flushes."""

from __future__ import annotations

import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from anumati import decisionlog
from anumati.check import Policy, RegionState, check, record
from anumati.crash import BASE_US, REGION, STEP_US, build_workload, make_action
from anumati.crash import main as crash_main
from anumati.decisionlog import HEADER, DecisionLog, LogCorrupt, LogFailed, LogInUse, frame, payload_of, read_frames, recover
from anumati.harness import _receipt_body, load_frozen
from anumati.ids import synthetic_action_id
from anumati.receipt import seal

POLICY_DOC, _ = load_frozen()
POLICY = Policy.from_frozen(POLICY_DOC)


def _state() -> RegionState:
    return RegionState(region=REGION, policy_versions={POLICY_DOC["policy_version"]}, revocation_watermark_us=-1)


def _body(a, res, t, st):
    return _receipt_body(a, res, t, st, POLICY_DOC)


def _run(path: Path, n: int = 400, seed: int = 7, batch: int = 5, level: str = "os"):
    """Decide n actions through the log in batches; return (live state, receipts, registry, actions by id)."""
    reg, leaves = build_workload(40, seed)
    rng = random.Random(seed)
    state = _state()
    log, _ = DecisionLog.open(path, state, reg, level=level)
    receipts, items, t, sent = [], [], BASE_US, {}
    for i in range(n):
        t += STEP_US
        a = make_action(rng, i, rng.choice(leaves))
        if receipts and rng.random() < 0.05:
            a = sent[rng.choice(receipts)["action"]["action_id"]]  # a resend
        sent.setdefault(a["action_id"], a)
        items.append(({**a, "client_ts_us": t}, t))
        if len(items) == batch:
            state.revocation_watermark_us = t
            receipts += log.decide(items, state, reg, POLICY, _body)
            items = []
    log.close()
    return state, receipts, reg, sent


def _same_state(a: RegionState, b: RegionState) -> None:
    assert a.ledger == b.ledger
    assert a.decided_action_ids == b.decided_action_ids
    assert a.nonce_bindings == b.nonce_bindings


def test_logged_path_decides_exactly_like_the_in_memory_path(tmp_path):
    state, receipts, reg, sent = _run(tmp_path / "r01.log")
    ref = _state()
    for r in receipts:
        t = r["decided_at"]["t_us"]
        a = {**sent[r["action"]["action_id"]], "client_ts_us": t}
        ref.revocation_watermark_us = r["revocation_watermark_us"] or -1
        res = check(a, t, ref, reg, POLICY)
        assert seal(_body(a, res, t, ref))["receipt_id"] == r["receipt_id"]
        record(res, a, t, ref)
    _same_state(state, ref)
    assert {r["decision"] for r in receipts} == {"allow", "deny"}


def test_recovery_rebuilds_the_live_state(tmp_path):
    path = tmp_path / "r01.log"
    live, receipts, reg, _ = _run(path)
    rec = _state()
    rep = recover(path, rec, reg)
    assert rep.records == len(receipts) and rep.torn_bytes == 0
    _same_state(live, rec)


def test_reopened_log_continues_the_sequence(tmp_path):
    path = tmp_path / "r01.log"
    _run(path, n=100)
    reg, _ = build_workload(40, 7)
    st = _state()
    log, rep = DecisionLog.open(path, st, reg, level="os")
    assert log.seq == rep.records == 100
    log.close()
    docs, _, torn = read_frames(path.read_bytes())
    assert [d["seq"] for d in docs] == list(range(1, 101)) and not torn


@pytest.mark.parametrize("cut", [1, HEADER.size - 1, HEADER.size, HEADER.size + 10, -1])
def test_torn_tail_is_saved_and_truncated(tmp_path, cut):
    path = tmp_path / "r01.log"
    _, receipts, reg, _ = _run(path, n=50)
    good = path.read_bytes()
    last = frame(payload_of(len(receipts) + 1, receipts[0]))
    torn = last[:cut] if cut > 0 else last[:-1]
    path.write_bytes(good + torn)
    st = _state()
    rep = recover(path, st, reg)
    assert rep.records == len(receipts) and rep.torn_bytes == len(torn)
    assert path.read_bytes() == good
    assert Path(rep.torn_file).read_bytes() == torn


def test_zero_filled_tail_counts_as_torn(tmp_path):
    path = tmp_path / "r01.log"
    _, receipts, reg, _ = _run(path, n=50)
    good = path.read_bytes()
    path.write_bytes(good + b"\x00" * 4096)
    rep = recover(path, _state(), reg)
    assert rep.records == len(receipts) and path.read_bytes() == good


def test_bit_flip_before_the_end_refuses_to_start(tmp_path):
    path = tmp_path / "r01.log"
    _, _, reg, _ = _run(path, n=50)
    data = bytearray(path.read_bytes())
    data[len(data) // 3] ^= 0x01
    path.write_bytes(bytes(data))
    with pytest.raises(LogCorrupt):
        recover(path, _state(), reg)
    assert path.read_bytes() == bytes(data)  # refused, not repaired


def test_missing_record_in_the_middle_refuses_to_start(tmp_path):
    path = tmp_path / "r01.log"
    _, receipts, reg, _ = _run(path, n=50)
    frames = [frame(payload_of(i, r)) for i, r in enumerate(receipts, start=1)]
    path.write_bytes(b"".join(frames[:10] + frames[11:]))
    with pytest.raises(LogCorrupt, match="seq"):
        recover(path, _state(), reg)


def test_receipt_edited_with_its_frame_hash_refuses_to_start(tmp_path):
    path = tmp_path / "r01.log"
    _, receipts, reg, _ = _run(path, n=20)
    edited = [dict(r) for r in receipts]
    edited[5] = {**edited[5], "action": {**edited[5]["action"], "amount_minor": 1}}  # frame hash recomputed, leaf hash not
    path.write_bytes(b"".join(frame(payload_of(i, r)) for i, r in enumerate(edited, start=1)))
    with pytest.raises(LogCorrupt, match="leaf_hash"):
        recover(path, _state(), reg)


def test_another_regions_log_refuses_to_start(tmp_path):
    path = tmp_path / "r01.log"
    _, _, reg, _ = _run(path, n=20)
    other = RegionState(region="r02", policy_versions={"p1"}, revocation_watermark_us=-1)
    with pytest.raises(LogCorrupt, match="region"):
        recover(path, other, reg)


def test_failed_flush_poisons_the_log(tmp_path, monkeypatch):
    reg, leaves = build_workload(5, 1)
    st = _state()
    log, _ = DecisionLog.open(tmp_path / "r01.log", st, reg, level="os")
    st.revocation_watermark_us = BASE_US
    a = {**make_action(random.Random(1), 1, leaves[0]), "client_ts_us": BASE_US}

    def boom(fd, level):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(decisionlog, "flush_fd", boom)
    with pytest.raises(LogFailed):
        log.decide([(a, BASE_US)], st, reg, POLICY, _body)
    monkeypatch.undo()
    with pytest.raises(LogFailed):  # never retried: the region must restart and recover
        log.decide([({**a, "action_id": synthetic_action_id("x2")}, BASE_US)], st, reg, POLICY, _body)


def test_new_log_is_flushed_with_its_directory(tmp_path, monkeypatch):
    seen = []
    real = decisionlog.flush_fd
    monkeypatch.setattr(decisionlog, "flush_fd", lambda fd, level: (seen.append(level), real(fd, level)))
    reg, _ = build_workload(2, 1)
    log, _ = DecisionLog.open(tmp_path / "new" / "r01.log", _state(), reg, level="full")
    log.close()
    assert len(seen) >= 2  # the file, then the directory entry


def test_unknown_flush_level_is_refused(tmp_path):
    reg, _ = build_workload(2, 1)
    with pytest.raises(ValueError):
        DecisionLog.open(tmp_path / "r01.log", _state(), reg, level="sometimes")


def test_crash_harness_short_run_loses_and_doubles_nothing(tmp_path):
    report = tmp_path / "crash" / "report.json"
    crash_main(["--kills", "12", "--actions", "600", "--roots", "40", "--report", str(report)])
    import json

    rep = json.loads(report.read_text())
    assert rep["lives"] >= 12
    assert rep["lost_answers"] == rep["allowed_twice"] == rep["nonces_reused"] == rep["replay_divergence"] == 0
    assert not rep["limits_exceeded"]
    assert [p for p in rep["problems"] if not p.startswith("workload never produced")] == []
    assert os.path.exists(rep["log"])


# ------------------------------------------------------------ one writer (outside review, 2026-12-27)

def test_a_second_writer_is_refused_and_changes_nothing(tmp_path):
    path = tmp_path / "r01.log"
    reg, _ = build_workload(40, 7)
    first, _ = DecisionLog.open(path, _state(), reg, level="os")
    path.write_bytes(b"\x00" * 7)  # a frame the first writer has half written: only its owner may repair the log
    second = _state()
    with pytest.raises(LogInUse):
        DecisionLog.open(path, second, reg, level="os")
    assert path.read_bytes() == b"\x00" * 7 and not list(tmp_path.glob("*.torn-*")) and not second.decided_action_ids
    first.close()
    DecisionLog.open(path, _state(), reg, level="os")[0].close()  # free again once the owner is gone


def _other_process(path: Path, body: str) -> subprocess.CompletedProcess[str]:
    code = ("import sys; from pathlib import Path; from anumati.decisionlog import DecisionLog, LogInUse\n"
            "from anumati.check import RegionState; from anumati.grants import Registry\n"
            "def open_log(): return DecisionLog.open(Path(sys.argv[1]), RegionState(region=sys.argv[2], policy_versions=set(), "
            "revocation_watermark_us=-1), Registry(), level='os')\n" + body)
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")}
    return subprocess.run([sys.executable, "-c", code, str(path), REGION], capture_output=True, text=True, timeout=60, env=env)


def test_another_process_is_refused_while_the_log_is_open(tmp_path):
    path = tmp_path / "r01.log"
    reg, _ = build_workload(40, 7)
    log, _ = DecisionLog.open(path, _state(), reg, level="os")
    body = "try: open_log(); print('opened')\nexcept LogInUse: print('refused')"
    assert _other_process(path, body).stdout.strip() == "refused"
    log.close()
    assert _other_process(path, body).stdout.strip() == "opened"


def test_a_killed_process_leaves_no_lock_behind(tmp_path):
    path = tmp_path / "r01.log"
    done = _other_process(path, "import os, signal; log = open_log(); os.kill(os.getpid(), signal.SIGKILL)")
    assert done.returncode == -9
    reg, _ = build_workload(40, 7)
    DecisionLog.open(path, _state(), reg, level="os")[0].close()


def test_a_refused_log_is_not_left_locked(tmp_path):
    path = tmp_path / "r01.log"
    _, _, reg, _ = _run(path, n=50)
    good = path.read_bytes()
    path.write_bytes(good[:60] + bytes([good[60] ^ 1]) + good[61:])
    with pytest.raises(LogCorrupt):
        DecisionLog.open(path, _state(), reg, level="os")
    path.write_bytes(good)
    log, rep = DecisionLog.open(path, _state(), reg, level="os")
    log.close()
    assert rep.records == 50


def test_a_forked_copy_cannot_write(tmp_path):
    path = tmp_path / "r01.log"
    _, receipts, reg, _ = _run(path, n=50)
    log, _ = DecisionLog.open(path, _state(), reg, level="os")
    before = path.read_bytes()
    log.owner = os.getpid() + 1  # what a forked child sees: the log it holds was opened by another process
    with pytest.raises(LogFailed):
        log.append(receipts[0])
    log.close()
    assert path.read_bytes() == before
