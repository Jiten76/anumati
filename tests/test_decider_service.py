"""The region decider as a service: real processes, real HTTP, kill -9."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from anumati.adapters.runner import grants_doc
from anumati.authority import Authority, now_us, tokens
from anumati.decider import Decider, load_grants
from anumati.decisionlog import read_frames
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.harness import FROZEN, load_frozen
from anumati.ids import derive_action_id
from anumati.payment_audit import audit

ROOT = Path(__file__).resolve().parents[1]
HUMAN, AGENT, REGION = "human:t-owner", "agent:t-bot", "r01"
CAP = 100_000


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http(url: str, body: object = None, token: str | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


class Service:
    decider_more: tuple[str, ...] | list[str] = ()

    def __init__(self, d: Path) -> None:
        self.d = d
        reg = Registry()
        for p in (HUMAN, AGENT):
            reg.add_key(p, harness_private_key(p).public_key())
        now = now_us()
        self.grant = reg.add(sign_grant({
            "grantor": HUMAN, "grantee": AGENT, "parent": None, "rails": ["order"], "nonce": "svc-0",
            "scope": {"order": {"instrument_classes": ["event_contract"], "sides": ["buy"], "venues": ["v"], "market_caps_minor": {"M": CAP}}},
            "limits": {"notional_cap_minor": CAP, "per_action_cap_minor": 10_000, "velocity": {"max_actions": 10_000, "per_seconds": 3600}},
            "region_shares_minor": {REGION: CAP}, "not_before_us": now - 60_000_000, "expires_us": now + 3_600_000_000}, harness_private_key(HUMAN)))
        (d / "grants").mkdir()
        (d / "grants" / "g.json").write_text(json.dumps(grants_doc(reg, {"main": self.grant})))
        self.ports = {"authority": _free_port(), "decider": _free_port()}
        self.procs: dict[str, subprocess.Popen[bytes]] = {}

    def start(self, name: str, wait: bool = True) -> None:
        args = {"authority": ["--file", str(self.d / "rev.jsonl")],
                "decider": ["--region", REGION, "--data", str(self.d), "--grants", str(self.d / "grants"),
                            "--policy", str(FROZEN / "policy.json"), "--authority", f"http://127.0.0.1:{self.ports['authority']}", *self.decider_more]}[name]
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_GATEWAY_TOKENS": "gw=gw-test", "ANUMATI_OPERATOR_TOKENS": "op=op-test"}
        self.procs[name] = subprocess.Popen([sys.executable, "-m", f"anumati.{name}", "--host", "127.0.0.1", "--port", str(self.ports[name]), *args],
                                            env=env, stderr=open(self.d / f"{name}.err", "ab"))
        end = time.time() + 15
        while wait and time.time() < end:
            try:
                if _http(self.url(name, "/healthz"))[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        assert not wait, (self.d / f"{name}.err").read_text()

    def url(self, name: str, path: str) -> str:
        return f"http://127.0.0.1:{self.ports[name]}{path}"

    def kill(self, name: str) -> None:
        self.procs[name].send_signal(signal.SIGKILL)
        self.procs[name].wait()

    def action(self, key: str, amount: int = 1_000, **over: object) -> dict:
        return {"action_id": derive_action_id(AGENT, key), "by": AGENT, "grant": self.grant, "principal_account": HUMAN, "policy_version": "p1",
                "client_ts_us": now_us(), "rail": "order", "venue": "v", "instrument_class": "event_contract", "currency": "USD",
                "market": "M", "side": "buy", "quantity": 1, "amount_minor": amount, **over}

    def check(self, key: str, amount: int = 1_000, token: str | None = "gw-test", region: str = REGION, **over: object) -> tuple[int, dict]:
        return _http(self.url("decider", "/v1/check"), {"region": region, "action": self.action(key, amount, **over)}, token)

    def reason(self, key: str, amount: int = 1_000) -> str:
        status, doc = self.check(key, amount)
        assert status == 200, doc
        return str(doc["receipt"]["reason_code"])

    def logged(self) -> list[dict]:
        return [d["receipt"] for d in read_frames((self.d / f"{REGION}.log").read_bytes())[0]]


@pytest.fixture
def svc(tmp_path):
    s = Service(tmp_path)
    s.start("authority")
    s.start("decider")
    yield s
    for p in s.procs.values():
        p.kill()
        p.wait()


def test_only_a_gateway_gets_an_answer_and_only_for_this_region(svc):
    assert svc.check("a", token=None)[0] == 401
    assert svc.check("a", token="op-test")[0] == 401
    assert svc.check("a", region="r02")[0] == 409
    assert svc.check("a", amount=-1)[0] == 400
    assert svc.check("a", surprise="x")[0] == 400
    assert svc.logged() == []  # none of them used up the id
    assert svc.reason("a") == "ok"


def test_the_receipt_is_on_disk_when_the_answer_arrives(svc):
    _, doc = svc.check("k")
    assert svc.logged()[-1] == doc["receipt"]


def test_fifty_copies_of_one_payment_at_once_give_one_allow(svc):
    with ThreadPoolExecutor(50) as pool:
        got = list(pool.map(lambda _: svc.reason("same"), range(50)))
    assert sorted(got) == ["ok"] + ["replayed"] * 49


def test_payments_at_once_never_pass_the_limit(svc):
    with ThreadPoolExecutor(40) as pool:
        got = list(pool.map(lambda i: svc.reason(f"o{i}", 1_000), range(150)))
    assert got.count("ok") == CAP // 1_000 and len(got) == 150


def test_killed_under_load_nothing_is_allowed_twice_or_forgotten(svc):
    answers: dict[str, list[str]] = {}
    lock, stop = threading.Lock(), threading.Event()

    def client(n: int) -> None:
        i = 0
        while not stop.is_set():
            key, i = f"c{n}-{i}", i + 1
            for _ in range(40):  # one key until an answer comes, as an agent retries
                try:
                    status, doc = svc.check(key, 100)
                except OSError:
                    status = 0
                if status == 200:
                    with lock:
                        answers.setdefault(key, []).append(doc["receipt"]["reason_code"])
                    break
                time.sleep(0.05)

    threads = [threading.Thread(target=client, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for _ in range(4):
        time.sleep(0.4)
        svc.kill("decider")
        svc.start("decider")
    stop.set()
    for t in threads:
        t.join()
    allowed = [r["action"]["action_id"] for r in svc.logged() if r["decision"] == "allow"]
    assert len(allowed) == len(set(allowed)) and len(allowed) * 100 <= CAP
    told_ok = {derive_action_id(AGENT, k) for k, v in answers.items() if "ok" in v}
    assert len(told_ok) > 20 and told_ok <= set(allowed)  # every answer given survived the kill


def test_a_second_decider_for_the_region_does_not_start(svc):
    second = subprocess.run([sys.executable, "-m", "anumati.decider", "--region", REGION, "--data", str(svc.d), "--grants", str(svc.d / "grants"),
                             "--policy", str(FROZEN / "policy.json"), "--authority", "http://127.0.0.1:9", "--port", "0"],
                            env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_GATEWAY_TOKENS": "gw=gw-test"}, capture_output=True, timeout=30)
    assert second.returncode != 0 and b"LogInUse" in second.stderr
    assert svc.reason("still-works") == "ok"


def test_a_revocation_stops_payments_and_survives_both_restarts(svc):
    assert svc.reason("before") == "ok"
    url = svc.url("authority", "/v1/revoke")
    assert _http(url, {"grant": svc.grant})[0] == 401
    assert _http(url, {"grant": "x"}, "op-test")[0] == 400
    first = _http(url, {"grant": svc.grant}, "op-test")
    assert first[0] == 201 and _http(url, {"grant": svc.grant}, "op-test") == (200, first[1])
    time.sleep(2.1)  # T
    assert svc.reason("after") == "revoked"
    for name in ("authority", "decider"):
        svc.kill(name)
    svc.start("authority")
    svc.start("decider")
    assert svc.reason("after-restart") == "revoked"


def test_a_silent_authority_stops_payments_and_a_start_without_one_decides_nothing(svc):
    svc.kill("authority")
    time.sleep(2.6)
    assert svc.reason("silent") == "stale_revocation_view"
    svc.kill("decider")
    svc.start("decider", wait=False)
    end = time.time() + 15
    status = 0
    while time.time() < end and not status:
        try:
            status, _ = svc.check("early")
        except OSError:
            time.sleep(0.05)
    assert status == 503
    svc.start("authority")
    end = time.time() + 10
    while time.time() < end and svc.check("early")[0] == 503:
        time.sleep(0.1)
    # the 503 used up no id: the key is decided for the first time, or was by the loop above
    assert [r["reason_code"] for r in svc.logged() if r["action"]["action_id"] == derive_action_id(AGENT, "early")][0] == "ok"


def test_a_failed_flush_gives_no_answer_and_stops_the_decider(tmp_path, monkeypatch):
    s = Service(tmp_path)
    stopped: list[str] = []
    d = Decider(REGION, tmp_path / "r01.log", load_grants(tmp_path / "grants"), load_frozen()[0], stopped.append, level="os")
    monkeypatch.setattr("anumati.decider.ANSWER_S", 0.5)

    def broken(fd: int, level: str) -> None:
        raise OSError("disk")
    monkeypatch.setattr("anumati.decisionlog.flush_fd", broken)
    threading.Thread(target=d.loop, daemon=True).start()
    assert d.check(s.action("x")).receipt is None
    assert stopped and "disk" in stopped[0]


def test_the_authority_drops_a_half_written_record_and_refuses_an_edited_one(tmp_path):
    path = tmp_path / "rev.jsonl"
    a = Authority(path, level="os")
    a.issue("heartbeat")
    a.issue("revoke", "a" * 64)
    os.close(a.fd)
    whole = path.read_bytes()
    path.write_bytes(whole + b'{"body": {"seq"')
    b = Authority(path, level="os")
    assert path.read_bytes() == whole and b.issue("heartbeat")[0]["body"]["seq"] == 3
    os.close(b.fd)
    path.write_bytes(whole.replace(b"a" * 64, b"b" * 64))
    with pytest.raises(SystemExit):
        Authority(path, level="os")


def test_an_empty_token_is_not_a_credential():
    with pytest.raises(SystemExit):
        tokens("gw=")


def test_the_audit_reports_what_the_venue_did_beyond_the_receipts(svc):
    for k in ("p1", "p2", "p3"):
        assert svc.reason(k) == "ok"
    log, reg = (svc.d / f"{REGION}.log").read_bytes(), load_grants(svc.d / "grants")

    def order(n: int, key: str, **over: object) -> dict:
        return {"order_id": f"V{n}", "client_order_id": derive_action_id(AGENT, key), "market": "M", "side": "buy", "qty": 1, "cost_minor": 1_000, **over}

    good = [order(1, "p1"), order(2, "p2")]
    lines = [{"outcome": "forwarded", "anumati": {"action_id": r["action"]["action_id"], "receipt_id": r["receipt_id"]}} for r in svc.logged()]
    clean = audit(log, reg, good, lines)
    assert clean["pass"] and clean["proofs_verified"] == 3 and len(clean["allowed_not_executed"]) == 1
    assert not audit(log, reg, [*good, order(3, "p1")])["pass"]  # paid twice on one receipt
    assert not audit(log, reg, [*good, order(3, "never")])["pass"]
    assert not audit(log, reg, [order(1, "p1", cost_minor=9_000)])["pass"]
    assert not audit(log, reg, good, lines[:1])["pass"]  # the gateway logged only one
    assert audit(log, reg, good, lines[:1], explained_gaps=1)["pass"]
    assert not audit(log, reg, good, [{**x, "anumati": {**x["anumati"], "receipt_id": "0" * 64}} for x in lines])["pass"]
