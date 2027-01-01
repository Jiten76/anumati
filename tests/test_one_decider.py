"""One decider at a time, across machines and backups (decision 0027). Real processes: each
"machine" has its own folder, and they share nothing but the network."""

from __future__ import annotations

import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from test_decider_service import CAP, REGION, ROOT, Service, _free_port, _http

from anumati.check import RegionState
from anumati.decider import load_grants
from anumati.decisionlog import HEADER, Copy, LogCorrupt, read_frames
from anumati.grants import Registry
from anumati.harness import FROZEN
from anumati.keeper import PAGE_BYTES, TERM, Keeper
from anumati.quorum import Quorum
from anumati.quorum_model import QUICK, WEAKENED, explore

DECIDERS, KEEPERS = ("a", "b"), ("k0", "k1", "k2")
ALLOW = 10_000  # ten of these are the whole limit


class Region(Service):
    """Three keepers and two deciders, each on its own disk."""

    def __init__(self, d: Path) -> None:
        super().__init__(d)
        self.ports |= {n: _free_port() for n in ("k0", "k1", "k2", "a", "b")}
        self.start("authority")

    def disk(self, name: str) -> Path:
        (self.d / name).mkdir(exist_ok=True)
        return self.d / name

    def run(self, name: str, *more: str) -> None:
        keepers = ",".join(f"http://127.0.0.1:{self.ports[k]}" for k in ("k0", "k1", "k2"))
        args = ["-m", "anumati.keeper"] if name[0] == "k" else [
            "-m", "anumati.decider", "--grants", str(self.d / "grants"), "--policy", str(FROZEN / "policy.json"),
            "--authority", f"http://127.0.0.1:{self.ports['authority']}", *(["--keepers", keepers] if "alone" not in more else [])]
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_GATEWAY_TOKENS": "gw=gw-test",
               "ANUMATI_KEEPER_TOKENS": "d=k-test", "ANUMATI_KEEPER_TOKEN": "k-test"}
        with open(self.d / f"{name}.err", "ab") as err:
            self.procs[name] = subprocess.Popen(
                [sys.executable, *args, "--region", REGION, "--data", str(self.disk(name)), "--host", "127.0.0.1",
                 "--port", str(self.ports[name]), *(m for m in more if m != "alone")], env=env, stderr=err)

    def up(self) -> None:
        for k in ("k0", "k1", "k2"):
            self.run(k)
        self.run("a")
        self.in_charge("a")
        self.run("b")

    def in_charge(self, name: str, within: float = 25) -> None:
        end = time.time() + within
        while time.time() < end:
            try:
                status, doc = _http(self.url(name, "/healthz"))
                if status == 200 and not doc.get("standby"):
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise AssertionError((self.d / f"{name}.err").read_text())

    def pay(self, name: str, key: str, amount: int = ALLOW, seen: dict | None = None) -> tuple[str, dict | None]:
        """The reason, or "" if there was no decision; and the log the answer is based on."""
        try:
            status, doc = _http(self.url(name, "/v1/check"), {"region": REGION, "action": self.action(key, amount), "seen": seen}, "gw-test")
        except OSError:
            return "", None
        return (str(doc["receipt"]["reason_code"]), doc["log"]) if status == 200 else ("", None)

    def stopped(self, name: str, within: float = 15) -> str:
        self.procs[name].wait(within)
        return (self.d / f"{name}.err").read_text()

    def spent(self, keeper: str) -> list[str]:
        """The payments allowed in a keeper's own file."""
        data, off, out = (self.d / keeper / f"{REGION}.kept").read_bytes(), 0, []
        while off < len(data):
            length, _ = HEADER.unpack_from(data, off)
            receipt = json.loads(data[off + HEADER.size + TERM:off + HEADER.size + length])["receipt"]
            off += HEADER.size + length
            if receipt["decision"] == "allow":
                out.append(receipt["action"]["action_id"])
        return out


class Switch:
    """One link. open: passes bytes. cut: refuses. mute: takes what is sent and passes nothing."""

    def __init__(self, port: int) -> None:
        self.to, self.how = port, "open"
        self.sock = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            c, _ = self.sock.accept()
            threading.Thread(target=self._pass, args=(c,), daemon=True).start()

    def _pass(self, c: socket.socket) -> None:
        try:
            if self.how == "cut":
                return
            with socket.create_connection(("127.0.0.1", self.to), timeout=2) as k:
                while self.how != "cut":
                    ready = select.select([c, k], [], [], 0.1)[0]
                    for s in ready:
                        data = s.recv(1 << 16)
                        if not data:
                            return
                        if self.how == "open":
                            (k if s is c else c).sendall(data)
        except OSError:
            pass
        finally:
            c.close()


class Switched(Region):
    def __init__(self, d: Path) -> None:
        super().__init__(d)
        self.switch = {(x, k): Switch(self.ports[k]) for x in DECIDERS for k in KEEPERS}

    def run(self, name: str, *more: str) -> None:
        if name in DECIDERS:  # the test's own class writes the keepers' real ports; put the switches there
            real = dict(self.ports)
            self.ports |= {k: self.switch[name, k].port for k in KEEPERS}
            try:
                super().run(name, *more)
            finally:
                self.ports = real
        else:
            super().run(name, *more)


@pytest.fixture
def region(tmp_path: Path) -> Iterator[Switched]:
    r = Switched(tmp_path)
    yield r
    for p in r.procs.values():
        if p.poll() is None:
            p.send_signal(signal.SIGKILL)
            p.wait()


def test_the_next_machine_takes_over_and_forgets_nothing(region):
    region.up()
    assert [region.pay("a", f"k{i}")[0] for i in range(6)] == ["ok"] * 6
    assert region.pay("b", "k0") == ("", None), "the one standing by decided a payment"
    region.kill("a")
    region.in_charge("b", 15)
    assert region.pay("b", "k3")[0] == "replayed"
    assert [region.pay("b", f"m{i}")[0] for i in range(5)] == ["ok"] * 4 + ["over_market_cap"]
    region.run("a")  # back with its old disk: stands by
    time.sleep(1.5)
    assert region.pay("a", "x") == ("", None)
    region.kill("b")
    region.in_charge("a", 15)
    assert region.pay("a", "m1")[0] == "replayed"


def test_one_that_was_frozen_and_replaced_answers_nothing(region):
    region.up()
    assert region.pay("a", "k0")[0] == "ok"
    region.procs["a"].send_signal(signal.SIGSTOP)
    late: list[str] = []
    calls = [threading.Thread(target=lambda n=n: late.append(region.pay("a", f"late{n}")[0])) for n in range(4)]
    for t in calls:
        t.start()
    region.in_charge("b", 15)
    assert [region.pay("b", f"m{i}")[0] for i in range(9)] == ["ok"] * 9
    region.procs["a"].send_signal(signal.SIGCONT)  # it does not know that time has passed
    assert "Replaced" in region.stopped("a") or "replaced" in (region.d / "a.err").read_text()
    for t in calls:
        t.join()
    assert late == [""] * 4
    time.sleep(1)
    assert len(set(region.spent("k0"))) == 10


@pytest.mark.parametrize("how", ["cut", "mute"])
def test_when_the_network_splits_only_the_side_with_two_keepers_answers(region, how):
    region.up()
    assert region.pay("a", "k0")[0] == "ok"
    for link in (("a", "k1"), ("a", "k2"), ("b", "k0")):
        region.switch[link].how = how
    late: list[str] = []
    t = threading.Thread(target=lambda: late.append(region.pay("a", "k1")[0]))
    t.start()
    region.in_charge("b", 20)
    assert region.pay("b", "k0")[0] == "replayed"
    assert [region.pay("b", f"m{i}")[0] for i in range(9)] == ["ok"] * 9
    assert region.pay("b", "one too many")[0] == "over_market_cap"
    t.join()
    assert late == [""], "the side with one keeper answered"
    for link in region.switch.values():
        link.how = "open"
    assert "eplaced" in region.stopped("a")


def test_a_keeper_that_missed_the_last_payments_is_not_followed(region):
    region.up()
    region.pay("a", "k0")
    region.kill("k2")
    for i in range(1, 4):
        assert region.pay("a", f"k{i}")[0] == "ok"
    region.kill("a")
    region.kill("k1")  # two of three are left, so the next one has to hear the one that missed them
    region.run("k2")
    region.in_charge("b", 20)
    assert [region.pay("b", f"k{i}")[0] for i in range(4)] == ["replayed"] * 4


def test_without_a_majority_no_answer_and_with_it_again_no_payment_twice(region):
    region.up()
    assert region.pay("a", "k0")[0] == "ok"
    region.kill("k1")
    assert region.pay("a", "k1")[0] == "ok", "one keeper lost must not matter"
    region.kill("k2")
    assert region.pay("a", "k2") == ("", None)
    region.run("k2")
    end = time.time() + 15
    while (why := region.pay("a", "k2")[0]) == "" and time.time() < end:
        time.sleep(0.1)
    assert why == "replayed"
    assert region.pay("a", "k3")[0] == "ok"
    region.run("k1")
    time.sleep(1.5)
    assert region.spent("k1") == region.spent("k0") == region.spent("k2")


@pytest.mark.parametrize("copy", ["older", "longer", "another"])
def test_a_machine_with_another_copy_of_the_log(region, copy):
    region.up()
    for i in range(3):
        region.pay("a", f"k{i}")
    mine = region.d / "a" / f"{REGION}.log"
    older = mine.read_bytes()
    for i in range(3, 6):
        region.pay("a", f"k{i}")
    newest = mine.read_bytes()
    region.kill("a")
    region.in_charge("b", 15)
    region.pay("b", "k6")
    region.kill("b")
    if copy == "older":
        mine.write_bytes(older)
    elif copy == "longer":  # decided and written here, and never secured: it still counts
        only = region.d / "b" / f"{REGION}.log"
        mine.write_bytes(only.read_bytes())
        for k in ("k0", "k1", "k2"):
            region.kill(k)
            kept = region.d / k / f"{REGION}.kept"
            data, ends, off = kept.read_bytes(), [], 0
            while off < len(data):
                off += HEADER.size + HEADER.unpack_from(data, off)[0]
                ends.append(off)
            kept.write_bytes(data[:ends[5]])
            region.run(k)
        time.sleep(0.5)
    else:
        first = HEADER.size + HEADER.unpack_from(newest, 0)[0]
        mine.write_bytes(newest[first:])  # a log that begins with another decision
    region.run("a")
    region.in_charge("a", 20)
    assert [region.pay("a", f"k{i}")[0] for i in range(7)] == ["replayed"] * 7
    assert [region.pay("a", f"m{i}")[0] for i in range(4)] == ["ok"] * 3 + ["over_market_cap"]
    assert bool(list(mine.parent.glob("*.aside-*"))) == (copy == "another"), "what is put aside is kept, nothing else is"


def test_an_old_backup_on_a_single_machine_is_found_at_the_next_payment(region):
    region.run("a", "alone")
    region.in_charge("a")
    region.pay("a", "k0")
    log = region.d / "a" / f"{REGION}.log"
    backup = log.read_bytes()
    seen = region.pay("a", "k1")[1]
    region.kill("a")
    newest = log.read_bytes()
    log.write_bytes(backup)
    region.run("a", "alone")
    region.in_charge("a")
    assert region.pay("a", "k2", seen=seen) == ("", None)
    assert "older copy" in region.stopped("a")
    region.run("a", "alone")
    assert "find the newer log" in region.stopped("a"), "it must not start again on the old copy"
    log.write_bytes(newest)
    region.run("a", "alone")
    region.in_charge("a")
    assert region.pay("a", "k2", seen=seen)[0] == "ok"


def test_keepers_put_back_do_not_get_a_payment_past_a_gateway(region):
    region.up()
    region.pay("a", "k0")
    old = {k: (region.d / k / f"{REGION}.kept").read_bytes() for k in ("k0", "k1")}
    for i in range(1, 10):
        seen = region.pay("a", f"k{i}")[1]
    for name in ("a", "k0", "k1", "k2"):
        region.kill(name)
    for k, data in old.items():
        (region.d / k / f"{REGION}.kept").write_bytes(data)
    shutil.rmtree(region.d / "b")
    region.run("k0")
    region.run("k1")
    if region.procs["b"].poll() is None:
        region.kill("b")
    region.run("b")
    region.in_charge("b", 20)
    assert region.pay("b", "again", seen=seen) == ("", None)
    assert "older copy" in region.stopped("b")


def test_a_keeper_that_forgot_is_noticed_and_filled(region):
    region.up()
    for i in range(3):
        region.pay("a", f"k{i}")
    region.kill("k0")
    for f in (region.d / "k0").iterdir():
        f.rename(region.d / f.name)
    region.run("k0")
    time.sleep(1.5)
    region.pay("a", "k3")
    time.sleep(1)
    assert "KEEPER FORGOT" in (region.d / "a.err").read_text()
    assert region.spent("k0") == region.spent("k1")


def test_two_that_start_at_once(region):
    for name in ("k0", "k1", "k2", "a", "b"):
        region.run(name)
    end = time.time() + 20
    got: list[tuple[str, str]] = []
    n = 0
    while time.time() < end and sum(r == "ok" for _, r in got) < 10:
        for name in ("a", "b"):
            if region.procs[name].poll() is not None:
                region.run(name)  # as a supervisor does
            got.append((name, region.pay(name, f"k{n}")[0]))
            n += 1
        time.sleep(0.02)
    for name in ("a", "b"):
        got += [(name, region.pay(name, f"z{i}")[0]) for i in range(3)]
    assert sum(r == "ok" for _, r in got) == 10, "exactly the limit"


def test_an_existing_log_moves_to_new_keepers_only_when_told(region):
    region.run("a", "alone")
    region.in_charge("a")
    seen = region.pay("a", "k0")[1]
    region.kill("a")
    for k in ("k0", "k1", "k2"):
        region.run(k)
    region.run("a")
    assert "keepers are empty" in region.stopped("a", 20)
    region.run("a", "--first-start")
    region.in_charge("a", 20)
    assert region.pay("a", "k0", seen=seen)[0] == "replayed"
    assert region.pay("a", "k1", seen=seen)[0] == "ok"


def _up_to_date(region: Region, name: str, within: float = 15) -> None:
    end, doc = time.time() + within, {}
    while time.time() < end:
        doc = _http(region.url(name, "/healthz"))[1]
        if doc.get("standby") and doc["missing"] == 0 and doc["withdrawals_read"]:
            return
        time.sleep(0.05)
    raise AssertionError(f"{doc}\n{(region.d / f'{name}.err').read_text()}")


def test_the_one_standing_by_already_has_what_was_decided(region):
    """Decision 0032. On rented machines the next decider read 1.1 million decisions from the first
    one on when it took over, and the region had no decider for more than 75 seconds."""
    region.up()
    for i in range(5):
        region.pay("a", f"k{i}")
    time.sleep(1)  # it looks at least every 0.7 s
    _up_to_date(region, "b")
    logs = [(region.d / n / f"{REGION}.log").read_bytes() for n in DECIDERS]
    assert logs[0] == logs[1] and len(read_frames(logs[1])[0]) == 5, "it waited until it was in charge"
    region.kill("a")
    region.in_charge("b", 15)
    assert region.pay("b", "k4")[0] == "replayed"
    assert [region.pay("b", f"m{i}")[0] for i in range(6)] == ["ok"] * 5 + ["over_market_cap"]


class Near:
    """A link to a keeper in this process."""

    def __init__(self, keeper: Keeper) -> None:
        self.url, self.keeper, self.down, self.reads = "near", keeper, False, []

    def ask(self, method, path, doc=None):
        if self.down:
            raise OSError("down")
        if path == "/v1/state":
            return self.keeper.state()
        if path == "/v1/promise":
            return self.keeper.promise(doc["term"])
        q = dict(x.split("=") for x in path.split("?")[1].split("&"))
        self.reads.append(int(q["after"]))
        return self.keeper.read(int(q["after"]), int(q["term"]) if "term" in q else None, q.get("before"))


@pytest.fixture
def standby(region, tmp_path):
    """Ten real decisions, and a decider standing by whose three keepers are in this process."""
    region.run("a", "alone")
    region.in_charge("a")
    for i in range(10):
        assert region.pay("a", f"k{i}", 100)[0] == "ok"
    region.kill("a")
    data, texts, off = (region.d / "a" / f"{REGION}.log").read_bytes(), [], 0
    while off < len(data):
        length = HEADER.unpack_from(data, off)[0]
        texts.append(data[off + HEADER.size:off + HEADER.size + length])
        off += HEADER.size + length
    keepers = [_keeper(tmp_path / f"near{n}") for n in range(3)]
    quorum = Quorum(REGION, ["http://a:1", "http://b:1", "http://c:1"], "t")
    quorum.links = [Near(k) for k in keepers]
    grants: Registry = load_grants(region.d / "grants")
    fresh = lambda: RegionState(region=REGION, policy_versions={"p1"}, revocation_watermark_us=-1)  # noqa: E731
    return texts, keepers, quorum, lambda name="s": Copy(tmp_path / name / f"{REGION}.log", fresh, grants, "os", quorum)


def _spent(copy: Copy) -> tuple[int, int]:
    return copy.rep.records, len(copy.state.decided_action_ids)


def test_taking_charge_reads_only_what_is_missing(standby):
    texts, keepers, quorum, make = standby
    for k in keepers:
        k.promise(5)
        k.store(5, 0, None, [(5, t) for t in texts[:8]])
    copy = make()
    while quorum.behind(quorum.states()) > 0:
        quorum.keep_up(quorum.states())
        copy.catch_up()
    assert _spent(copy) == (8, 8)
    for k in keepers:
        k.store(5, 8, k.tips[-1], [(5, t) for t in texts[8:]])
    for link in quorum.links:
        link.reads.clear()
    copy.take_charge(False)
    assert _spent(copy) == (10, 10)
    assert [n for link in quorum.links for n in link.reads] == [8], "it read again what it had"
    assert read_frames(copy.path.read_bytes())[0][-1] == json.loads(texts[-1])


def test_a_decision_that_lost_its_place_is_not_counted(standby):
    """What one standing by reads may still be replaced. It must notice, and spend nothing for it."""
    texts, keepers, quorum, make = standby
    for k in keepers:
        k.promise(5)
        k.store(5, 0, None, [(5, t) for t in texts[:6]])
    copy = make()
    quorum.keep_up(quorum.states())
    copy.catch_up()
    assert _spent(copy) == (6, 6)
    other = json.loads(texts[6])
    other["seq"] = 5  # another decision in the place of the fifth
    for k in keepers:
        k.promise(9)
        k.store(9, 4, k.tips[3], [(9, json.dumps(other, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())])
    copy.take_charge(False)
    ids = [json.loads(t)["receipt"]["action"]["action_id"] for t in texts]
    assert _spent(copy) == (5, 5)
    assert set(copy.state.decided_action_ids) == {*ids[:4], ids[6]}
    assert len(read_frames(copy.path.read_bytes())[0]) == 5
    aside = read_frames(next(copy.path.parent.glob("*.aside-*")).read_bytes())[0]
    assert [d["receipt"]["action"]["action_id"] for d in aside] == ids[4:6], "what lost its place is kept beside the log"


def test_taking_charge_in_the_middle_of_catching_up(standby):
    texts, keepers, quorum, make = standby
    for k in keepers:
        k.promise(5)
        k.store(5, 0, None, [(5, t) for t in texts])
    copy = make()
    whole = keepers[0].read(0, None)["records"]
    assert len(whole) == 10 and sum(len(t) for t in texts) < PAGE_BYTES // 8
    quorum._read(0, "", 4)
    copy.catch_up()
    assert _spent(copy) == (4, 4)
    quorum._read(0, "", 7)  # read, and not in the state yet
    quorum.links[0].down = True
    copy.take_charge(False)
    assert _spent(copy) == (10, 10) and not list(copy.path.parent.glob("*.aside-*"))


def test_only_what_a_majority_holds_is_followed(standby):
    texts, keepers, quorum, make = standby
    for k in keepers:
        k.promise(5)
        k.store(5, 0, None, [(5, t) for t in texts[:3]])
    keepers[1].store(5, 3, keepers[1].tips[-1], [(5, t) for t in texts[3:]])
    copy = make()
    quorum.keep_up(quorum.states())
    copy.catch_up()
    assert _spent(copy) == (3, 3) and quorum.behind(quorum.states()) == 0


def _keeper(path: Path) -> Keeper:
    return Keeper(REGION, path, level="os")


def test_a_damaged_length_in_the_middle_is_not_a_cut_off_write(tmp_path):
    """Until 2026-12-28 all records after it were put aside, and what they spent was forgotten."""
    k = _keeper(tmp_path)
    k.promise(7)
    k.store(7, 0, None, [(7, b'{"n":%d}' % n) for n in range(5)])
    os.close(k.fd)
    data = bytearray(k.path.read_bytes())
    data[k.ends[1] + 1] ^= 1  # the length of the third record is now far past the end
    k.path.write_bytes(data)
    with pytest.raises(LogCorrupt):
        _keeper(tmp_path)
    plain = bytearray(b"".join(HEADER.pack(9, __import__("hashlib").sha256(b).digest()) + b for b in (b'{"n": 10}', b'{"n": 11}', b'{"n": 12}')))
    assert len(read_frames(bytes(plain))[0]) == 3
    plain[HEADER.size + 9 + 1] ^= 1
    with pytest.raises(LogCorrupt):
        read_frames(bytes(plain))


def test_a_keeper_keeps_its_word_after_a_restart(tmp_path):
    k = _keeper(tmp_path)
    assert k.promise(5)["length"] == 0
    assert k.store(5, 0, None, [(5, b"{}"), (5, b"[]")])["held"] == 2
    os.close(k.fd)
    k.path.write_bytes(k.path.read_bytes() + b"\x00\x00\x00\x09half")
    k = _keeper(tmp_path)
    assert k.promise(5)["refused"] == "old" and k.store(4, 0, None, [])["refused"] == "old"
    assert (k.promise(6)["length"], k.store(6, 1, k.tips[0], [(6, b"1")])["held"]) == (2, 2)
    assert len(k.tips) == 2 and k.terms == [5, 6]
    asides = sorted(p.read_bytes()[-2:] for p in tmp_path.glob("*.aside-*"))
    assert asides == [b"[]", b"lf"], "a half write and a record that lost its place are both kept"


@pytest.mark.parametrize("case", QUICK, ids=str)
def test_every_order_of_events(case):
    got = explore(case)
    assert got["holds"], got
    assert got["states_that_release"] > 50


@pytest.mark.parametrize("case", WEAKENED, ids=lambda c: c.weaken)
def test_leaving_out_a_rule_is_noticed(case):
    """The same walk with one rule left out must find a way to break the region."""
    assert not explore(case)["holds"]


def test_the_limit_is_what_these_tests_think():
    assert CAP == 10 * ALLOW
