"""The person who runs Anumati can be caught (decision 0030): the notary and the audit, then real processes."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from generated.dishonest_operator import ATTACKS, History, nothing, play
from generated.dishonest_operator_outside import Outside
from generated.tricked_agent import POLICY, REGIONS
from test_decider_service import FROZEN, REGION, ROOT, _free_port, _http
from test_one_decider import Region

from anumati import keys
from anumati.decisionlog import frame, payload_of, read_frames
from anumati.grants import harness_private_key
from anumati.notary import Notary, Refused, genuine
from anumati.outside_audit import Outside as Known
from anumati.outside_audit import outside_audit, withdrawals
from anumati.receipt import seal
from anumati.revocation import Issuer, authority_key

H = [hashlib.sha256(bytes([i])).hexdigest() for i in range(9)]


def notary(d: Path, name: str = "n", clock: object = lambda: 5) -> Notary:
    return Notary(name, harness_private_key(name), d, level="os", clock=clock)  # type: ignore[arg-type]


def test_a_notary_signs_only_what_continues_what_it_saw(tmp_path):
    n = notary(tmp_path)
    one = n.seen("r01", 0, "", H[:3])
    mark = one["body"]["mark"]
    assert genuine(one, n.key.public_key()) and not genuine(one, harness_private_key("m").public_key())
    assert not genuine({**one, "body": {**one["body"], "seen_at_us": 4}}, n.key.public_key())
    for after, before in ((0, ""), (2, mark), (4, mark), (3, "ab" * 32), (3, "")):
        with pytest.raises(Refused):
            n.seen("r01", after, before, H[3:4])
    two = n.seen("r01", 3, mark, H[3:5])["body"]
    assert (two["length"], n.last("r01")) == (5, (5, two["mark"])) and n.last("other") == (0, "")
    # the same records in one go have the same mark; other records, or another order, do not
    assert notary(tmp_path / "x").seen("r01", 0, "", H[:5])["body"]["mark"] == two["mark"]
    assert notary(tmp_path / "y").seen("r01", 0, "", [H[1], H[0], *H[2:5]])["body"]["mark"] != two["mark"]


def test_a_notary_remembers_and_does_not_start_on_a_changed_file(tmp_path):
    n = notary(tmp_path)
    n.seen("r01", 0, "", H[:3])
    n.seen("r01", 3, n.last("r01")[1], H[3:4])
    path, last = tmp_path / "r01.seen", n.last("r01")
    whole = path.read_bytes()
    os.close(n.fds["r01"])
    path.write_bytes(whole + b'{"cut')
    n = notary(tmp_path)
    assert n.last("r01") == last and path.read_bytes() == whole
    os.close(n.fds["r01"])
    for bad in (whole.replace(b'"length":4', b'"length":5'), whole.splitlines(True)[1] + whole.splitlines(True)[0]):
        path.write_bytes(bad)
        with pytest.raises(SystemExit):
            notary(tmp_path)
    # its clock never runs backwards
    late = notary(tmp_path / "t", clock=iter([9, 3]).__next__)
    late.seen("r01", 0, "", H[:1])
    assert late.seen("r01", 1, late.last("r01")[1], H[1:2])["body"]["seen_at_us"] == 9


@pytest.mark.parametrize("name", list(ATTACKS))
def test_each_thing_an_operator_can_do_is_found(name, tmp_path):
    assert [bool(play(name, s, tmp_path / str(s), "outside")) for s in range(100, 102) if (tmp_path / str(s)).mkdir() is None] == [ATTACKS[name] is not nothing or "hides" in name or "tells" in name] * 2


def test_what_the_audit_did_before_found_none_of_it(tmp_path):
    assert not any(play(name, 7, tmp_path, "today") for name in ("writes a yes later and dates it back", "says yes to a payee nobody named"))


@pytest.fixture
def lived(tmp_path):
    out = Outside(tmp_path / "n")
    h = History(1, tmp_path, out.tell)
    h.live(8)
    h.withdraw()
    h.live(3)
    h.decider.log.close()
    return h, out


def test_one_notary_that_works_with_the_operator_hides_nothing_and_a_lost_one_costs_nothing(lived, tmp_path):
    h, out = lived
    assert out.audit(h) == []
    known = out.known()
    away = Known("n0", known[0].key, lambda *a: (_ for _ in ()).throw(OSError("away")))
    found = out.audit(h, known=[away, *known[1:]])
    assert len(found) == 2 and all("n0 cannot be used" in f for f in found), "named, and the two others are enough"
    # the operator changes the log and has one notary sign the new one
    rs = h.receipts()
    rs.pop(2)
    h.write(rs)
    bought = Notary("n0", harness_private_key("notary-0"), tmp_path / "bought", level="none", clock=lambda: out.now)
    for i, r in enumerate(rs, 1):
        out.now = r["decided_at"]["t_us"]
        bought.seen(REGIONS[0], i - 1, bought.last(REGIONS[0])[1], [hashlib.sha256(payload_of(i, r)).hexdigest()])
    page = lambda log, after, nonce: {"statements": bought.said.get(log, [])[after:], "now": bought.fresh(log, nonce)}  # noqa: E731
    found = out.audit(h, known=[Known("n0", bought.key.public_key(), page), *known[1:]])
    assert any("n1 saw" in f for f in found) and any("not seen by 2 notaries" in f for f in found)
    with pytest.raises(ValueError):
        out.audit(h, known=[known[0], known[0], known[1]])
    with pytest.raises(ValueError):
        out.audit(h, need=1)


def test_an_old_answer_of_a_notary_is_not_taken_for_a_new_one(lived):
    h, out = lived
    known = out.known()
    old = {log: known[0].ask(log, 0, "their-nonce") for log in (REGIONS[0], "withdrawals")}
    for lie in (lambda log, after, nonce: old[log],  # an answer kept from before
                lambda log, after, nonce: {**known[0].ask(log, after, nonce), "statements": known[0].ask(log, after, nonce)["statements"][:-1]},
                lambda log, after, nonce: known[1].ask(log, after, nonce),
                lambda log, after, nonce: known[0].ask("withdrawals" if log == REGIONS[0] else REGIONS[0], after, nonce)):
        found = out.audit(h, known=[Known("n0", known[0].key, lie), *known[1:]])
        assert found and all("n0 cannot be used" in f for f in found)


def test_a_receipt_that_says_something_else_than_the_rules_is_named(lived):
    h, out = lived
    rs = h.receipts()
    i = next(i for i, r in enumerate(rs) if r["decision"] == "allow")
    body = {k: v for k, v in rs[i].items() if k not in ("receipt_id", "leaf_hash", "root_ref")}
    for over, said in (({"principal_ref": "f" * len(body["principal_ref"])}, "principal_ref"), ({"revocation_watermark_us": body["revocation_watermark_us"] + 1}, "said nothing")):
        h.write([*rs[:i], seal({**body, **over}), *rs[i + 1:]])
        assert any(said in f for f in out.audit(h)), over


def test_a_withdrawal_that_was_never_shown_to_anyone_is_found_by_the_one_who_made_it(lived):
    """The authority hands the person a signed record and writes another history, for the notaries too."""
    h, _ = lived
    issuer = Issuer()
    lines = [json.dumps(issuer.issue(r["body"]["issued_at_us"], "heartbeat")).encode() for r in h.withdrawals]
    pub = authority_key().public_key()
    assert withdrawals(lines, pub, [])[1] == []
    assert "not in the file" in withdrawals(lines, pub, [h.held])[1][0]
    assert "not in the file" in withdrawals(lines[:2], pub, [h.held])[1][0]
    assert withdrawals([json.dumps(r).encode() for r in h.withdrawals], pub, [h.held])[1] == []
    forged = {**h.held, "signature": "0" * 128}
    assert "not signed" in withdrawals(lines, pub, [forged])[1][0]


def test_lab_keys_are_named(lived):
    h, out = lived
    lines = [json.dumps(r, sort_keys=True, separators=(",", ":")).encode() for r in h.withdrawals]
    got = outside_audit(REGIONS[0], h.path.read_bytes(), lines, h.reg, POLICY, authority_key().public_key(), out.known())
    assert len(got["failures"]) == 2 and all("lab key" in f for f in got["failures"])


def test_a_key_file(tmp_path):
    pub = keys.new(tmp_path / "k")
    assert keys.private(tmp_path / "k").public_key().public_bytes_raw().hex() == pub and not keys.anyone_has("n", keys.public(pub))
    with pytest.raises(FileExistsError):
        keys.new(tmp_path / "k")
    (tmp_path / "k").chmod(0o644)
    with pytest.raises(SystemExit):
        keys.private(tmp_path / "k")


# ---------------------------------------------------------------- real processes


class Watched(Region):
    """Two deciders, three keepers, an authority with a key of its own, and three notaries."""

    def __init__(self, d: Path) -> None:
        self.d = d
        self.pub = {n: keys.new(d / f"{n}.key") for n in ("authority", "n0", "n1", "n2")}
        self.nports = {n: _free_port() for n in ("n0", "n1", "n2")}
        self.nprocs: dict[str, subprocess.Popen[bytes]] = {}
        for n in self.nports:
            self.notary(n)
        os.environ["ANUMATI_NOTARIES"] = ",".join(f"http://127.0.0.1:{p}" for p in self.nports.values())
        super().__init__(d)

    def notary(self, n: str) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_HERALD_TOKENS": f"{REGION}=h-test,withdrawals=h-test"}
        self.nprocs[n] = subprocess.Popen([sys.executable, "-m", "anumati.notary", "--name", n, "--key", str(self.d / f"{n}.key"), "--data", str(self.d / n),
                                           "--host", "127.0.0.1", "--port", str(self.nports[n])], env=env, stderr=open(self.d / f"{n}.err", "ab"))

    def start(self, name: str, wait: bool = True) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_OPERATOR_TOKENS": "op=op-test"}
        self.procs[name] = subprocess.Popen([sys.executable, "-m", "anumati.authority", "--host", "127.0.0.1", "--port", str(self.ports[name]), "--file", str(self.d / "rev.jsonl"),
                                             "--key", str(self.d / "authority.key")], env=env, stderr=open(self.d / "authority.err", "ab"))

    def run(self, name: str, *more: str) -> None:
        super().run(name, *more, *(["--authority-key", self.pub["authority"]] if name[0] != "k" else []))

    def audit(self, log: Path, *more: str) -> tuple[int, list[str]]:
        done = subprocess.run([sys.executable, "-m", "anumati.outside_audit", "--region", REGION, "--log", str(log), "--withdrawals", str(self.d / "rev.jsonl"),
                               "--policy", str(FROZEN / "policy.json"), "--grants", str(self.d / "grants"), "--authority-key", self.pub["authority"], "--lab",
                               *(x for n, p in self.nports.items() for x in ("--notary", f"{n}=http://127.0.0.1:{p}={self.pub[n]}")), *more],
                              env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True)
        assert done.stdout, done.stderr
        return done.returncode, json.loads(done.stdout)["failures"]

    def told(self, n: str, length: int, within: float = 15) -> None:
        end = time.time() + within
        while time.time() < end:
            try:
                if _http(f"http://127.0.0.1:{self.nports[n]}/v1/last?log={REGION}")[1]["length"] == length:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise AssertionError((n, length, (self.d / "a.err").read_text()))


@pytest.fixture
def watched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Watched]:
    monkeypatch.setenv("ANUMATI_NOTARIES", "")
    monkeypatch.setenv("ANUMATI_HERALD_TOKEN", "h-test")
    w = Watched(tmp_path)
    yield w
    for p in [*w.procs.values(), *w.nprocs.values()]:
        if p.poll() is None:
            p.kill()
            p.wait()


def test_real_servers_with_crashes_pass_and_a_change_is_found(watched):
    w = watched
    w.up()
    assert [w.pay("a", f"k{i}")[0] for i in range(3)] == ["ok"] * 3
    w.told("n0", 3)
    w.nprocs["n0"].kill()  # a notary dies, and nothing waits for it
    w.nprocs["n0"].wait()
    assert w.pay("a", "k3")[0] == "ok"
    w.told("n1", 4)
    w.kill("a")
    w.in_charge("b", 20)
    assert w.pay("b", "k3")[0] == "replayed"
    assert w.pay("b", "k4")[0] == "ok"
    w.kill("authority")
    w.start("authority")
    w.notary("n0")
    for n in w.nports:
        w.told(n, 6)
    log = w.disk("b") / f"{REGION}.log"
    assert w.audit(log, "--late-s", "60") == (0, [])
    # the wrong token shows a notary nothing
    assert _http(f"http://127.0.0.1:{w.nports['n1']}/v1/seen", {"log": REGION, "after": 6, "mark": "", "digests": [H[0]]}, "op-test")[0] == 401
    # now the operator takes one payment out of every copy and starts the region again on it
    w.kill("b")
    docs = [d["receipt"] for d in read_frames(log.read_bytes())[0]]
    docs.pop(1)
    alone = w.disk("alone") / f"{REGION}.log"
    alone.write_bytes(b"".join(frame(payload_of(i, r)) for i, r in enumerate(docs, 1)))
    w.ports["alone"] = _free_port()
    w.run("alone", "alone")
    w.in_charge("alone")
    assert w.pay("alone", "new")[0] == "ok"
    end = time.time() + 10
    while "SAW ANOTHER" not in (w.d / "alone.err").read_text() and time.time() < end:
        time.sleep(0.05)
    assert (w.d / "alone.err").read_text().count("SAW ANOTHER") == 3
    code, found = w.audit(alone)
    assert code == 1 and sum("changed" in f for f in found) == 3
