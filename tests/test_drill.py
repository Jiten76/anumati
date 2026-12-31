"""The daily planted cases (decision 0035), against real processes; and each of them has to notice when its rule is gone."""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from test_bills import AGENT
from test_blocks import Firm
from test_decider_service import REGION, ROOT, _free_port, _http

from anumati import drill as D
from anumati import life
from anumati.codes import ReasonCode
from anumati.decisionlog import read_frames


def test_every_reason_has_a_planted_case() -> None:
    planted = set(D.cases(random.Random(1)))
    assert planted | D.MEASURED | {ReasonCode.OK} == set(ReasonCode) and not planted & D.MEASURED


class Whole(Firm):
    """The firm with the watcher, the people's service, and the drill's own permissions."""

    def __init__(self, d: Path, src: Path = ROOT / "src") -> None:
        super().__init__(d)
        self.src = src
        self.ports["cases"] = _free_port()
        firm = self

        class Bank(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None: ...

            def do_GET(self) -> None:
                body = json.dumps({"transfers": list(firm.moved)}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.all = ThreadingHTTPServer(("127.0.0.1", 0), Bank)
        threading.Thread(target=self.all.serve_forever, daemon=True).start()
        self.bank_url = f"http://127.0.0.1:{self.all.server_port}"
        self.env = {**os.environ, "PYTHONPATH": str(src), "ANUMATI_CLERK_TOKENS": "books=c-test,drill=dc-test", "ANUMATI_PERSON_TOKENS": "maria=maria-t", "ANUMATI_DESK_TOKEN": "d-test",
                    "ANUMATI_ALARM_TOKENS": "watch=al-test,desk=ad-test", "ANUMATI_ALARM_TOKEN": "al-test", "ANUMATI_DRILL_TOKENS": "drill=dr-test", "ANUMATI_DRILL_TOKEN": "dr-test",
                    "ANUMATI_DRILL_CLERK_TOKEN": "dc-test", "ANUMATI_BANK_TOKEN": "b-test", "ANUMATI_GATEWAY_TOKEN": "gw-test", "ANUMATI_OPERATOR_TOKEN": "op-test"}

    def run(self, name: str, *args: str, **env: str) -> None:
        self.procs[name] = subprocess.Popen([sys.executable, "-m", f"anumati.{name}", *args], env={**self.env, **env}, stdout=open(self.d / f"{name}.out", "ab"),
                                            stderr=open(self.d / f"{name}.err", "ab"))

    def make(self) -> None:
        subprocess.run([sys.executable, "-m", "anumati.drill", "--make", str(self.d / "grants" / "drill.json"), "--region", REGION, "--authority", self.url("authority", "")],
                       env={**self.env, "PYTHONPATH": str(ROOT / "src")}, check=True, timeout=30)

    def everything(self, only_the_decider: bool = False) -> None:
        self.make()  # the authority runs already
        self.run("decider", "--region", REGION, "--data", str(self.d), "--grants", str(self.d / "grants"), "--policy", str(ROOT / "frozen" / "policy.json"),
                 "--authority", self.url("authority", ""), "--host", "127.0.0.1", "--port", str(self.ports["decider"]), ANUMATI_GATEWAY_TOKENS="gw=gw-test")
        self.run("cases", "--file", str(self.d / "new" / "cases" / "cases.jsonl"), "--answer-within-s", "2", "--host", "127.0.0.1", "--port", str(self.ports["cases"]))
        self.answers("cases")
        if only_the_decider:
            return self.answers("decider")
        (self.d / "known.json").write_text(json.dumps([{"supplier": f"S{i}", "number": f"555 010{i}", "accounts": [f"acct-{i}"]} for i in (1, 2, 3)]))
        self.run("bills", "--payees", str(self.d / "new" / "payees" / "payees.jsonl"), "--known", str(self.d / "known.json"), "--root", str(self.d / "grants" / "g.json"), "--agent", AGENT, "--region", REGION, "--file", str(self.d / "new" / "bills" / "bills.jsonl"), "--authority", self.url("authority", ""),
                 "--clerk-alone-minor", "2500000", "--clerk-bill-minor", "500000", "--cases", self.url("cases", ""), "--drill-login", "drill",
                 "--host", "127.0.0.1", "--port", str(self.ports["bills"]), ANUMATI_ALARM_TOKEN="ad-test")
        self.run("payment_watch", "--log", str(self.d / f"{REGION}.log"), "--bank", self.bank_url, "--alarms", str(self.d / "new" / "alarms" / "alarms.jsonl"), "--cases", self.url("cases", ""),
                 "--planted", str(self.d / "planted.json"), "--every-s", "0.3", "--blind-after-s", "5")
        self.answers("decider")
        self.answers("bills")

    def drill(self, wait: str = "6", only_the_decider: bool = False, others: tuple[str, ...] = ()) -> tuple[int, dict[str, str], str]:
        around = [] if only_the_decider else ["--call-back", "--desk", self.url("bills", ""), "--bank", self.bank_url, "--planted", str(self.d / "planted.json")]
        p = subprocess.run([sys.executable, "-m", "anumati.drill", "--region", REGION, "--grants", str(self.d / "grants" / "drill.json"), "--decider", ",".join((*others, self.url("decider", ""))),
                            "--cases", self.url("cases", ""), *around, "--wait-s", wait, "--clock-s", "0" if only_the_decider else "8"], env=self.env, capture_output=True, text=True, timeout=120)
        return p.returncode, dict(re.findall(r"^FAILED (.+?) \| (.*)$", p.stdout, re.M)), p.stdout + p.stderr

    def stop(self) -> None:
        for p in self.procs.values():
            p.kill()
            p.wait()
        self.all.shutdown()


@pytest.fixture()
def whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Whole]:
    monkeypatch.setenv("ANUMATI_DESK_TOKENS", "desk=d-test")
    w = Whole(tmp_path)
    try:
        w.everything()
        yield w
    finally:
        w.stop()
        w.bank.shutdown()


def _receipts(w: Whole) -> list[dict[str, Any]]:
    return [d["receipt"] for d in read_frames((w.d / f"{REGION}.log").read_bytes())[0]]


def test_two_days_of_planted_cases_and_what_they_leave_behind(whole: Whole) -> None:
    time.sleep(2.2)  # a withdrawal counts two seconds after it was made
    for n in range(3):
        whole.entered(f"R-{n}", 5_000 + n)
    asked = []
    for _ in range(2):
        code, failed, said = whole.drill()
        assert (code, failed) == (0, {}), said
        asked.append(sorted((r["action"]["amount_minor"], r["action"].get("payee") or "") for r in _receipts(whole)))
    assert asked[1] != asked[0] + asked[0], "every day is another day"
    # nobody was called, no money can have moved, and nobody's limit is smaller
    assert _http(whole.url("cases", "/v1/open"), token="maria-t")[1]["open"] == []
    venues = {r["action"]["venue"] for r in _receipts(whole)}
    assert venues == {D.VENUE, "drill2.invalid"} and not whole.moved
    # days later nobody is told that the planted ones are late. One that a bank lists is money, and is named
    then, bills = time.time_ns() // 1000 + 3 * 86_400_000_000, [json.loads(x) for x in (whole.d / "new" / "bills" / "bills.jsonl").read_text().splitlines()]
    got = life.report(_receipts(whole), bills, [], then)
    assert got["planted"] > 40 and not [x for x in got["named"] if "drill" in x], got["named"]
    one = next(r["action"] for r in _receipts(whole) if r["decision"] == "allow")
    row = {"transfer_id": "T1", "client_order_id": one["action_id"], "payee": one["payee"], "paid_minor": 1, "returned_minor": 0, "final": True}
    assert any("transfer T1: it was paid under the id of a planted payment" in x for x in life.report(_receipts(whole), bills, [row], then)["named"])


def test_the_decider_in_charge_is_asked_whichever_it_is(whole: Whole) -> None:
    """One stands by and one is away. The planted cases go to the third, and nothing counts as a broken rule."""
    class StandsBy(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None: ...

        def answer(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            health = self.command == "GET"
            body = json.dumps({"ok": True, "standby": True} if health else {"error": "standing by", "standby": True}).encode()
            self.send_response(200 if health else 503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = answer
    by = ThreadingHTTPServer(("127.0.0.1", 0), StandsBy)
    threading.Thread(target=by.serve_forever, daemon=True).start()
    time.sleep(2.2)
    try:
        code, failed, said = whole.drill(others=(f"http://127.0.0.1:{by.server_port}", f"http://127.0.0.1:{_free_port()}/"))
        assert (code, failed) == (0, {}), said
    finally:
        by.shutdown()
    assert not [b for b in (whole.d / "new" / "bills" / "bills.jsonl").read_text().splitlines() if "drill" in b]
    # a payment nobody allowed is told at once, planted cases or not
    whole.moved.append({"transfer_id": "T1", "client_order_id": "f" * 64, "payee": "thief", "direction": "credit", "currency": "USD", "paid_minor": 900, "returned_minor": 0, "final": True})
    end = time.time() + 5
    while not (got := _http(whole.url("cases", "/v1/open"), token="maria-t")[1]["open"]) and time.time() < end:
        time.sleep(0.1)
    assert [(c["alarm"]["kind"], c["alarm"]["payee"], c["planted"]) for c in got] == [("not_allowed", "thief", "")]


def test_a_part_that_is_away_fails_and_calls_somebody(whole: Whole) -> None:
    for name, rules in (("payment_watch", ("alarm: not_allowed", "alarm: gone", "measured: the watcher")), ("decider", ("refusals could not",))):
        whole.procs[name].kill()
        code, failed, said = whole.drill("2")
        assert code == 1 and all(any(f.startswith(r) for f in failed) for r in rules), (name, failed, said)
    kinds = [c["alarm"]["kind"] for c in _http(whole.url("cases", "/v1/open"), token="maria-t")[1]["open"]]
    assert kinds.count("rule_silent") == 2
