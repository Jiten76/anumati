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
from test_bills import AGENT, HUMAN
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
                    "ANUMATI_DRILL_CLERK_TOKEN": "dc-test", "ANUMATI_BANK_TOKEN": "b-test", "ANUMATI_GATEWAY_TOKEN": "dt-test", "ANUMATI_OPERATOR_TOKEN": "op-test"}

    def run(self, name: str, *args: str, **env: str) -> None:
        self.procs[name] = subprocess.Popen([sys.executable, "-m", f"anumati.{name}", *args], env={**self.env, **env}, stdout=open(self.d / f"{name}.out", "ab"),
                                            stderr=open(self.d / f"{name}.err", "ab"))

    def make(self) -> None:
        subprocess.run([sys.executable, "-m", "anumati.drill", "--make", str(self.d / "grants" / "drill.json"), "--region", REGION, "--authority", self.url("authority", "")],
                       env={**self.env, "PYTHONPATH": str(ROOT / "src")}, check=True, timeout=30)

    def everything(self, only_the_decider: bool = False) -> None:
        self.make()  # the authority runs already
        self.run("decider", "--region", REGION, "--data", str(self.d), "--grants", str(self.d / "grants"), "--policy", str(ROOT / "frozen" / "policy.json"),
                 "--authority", self.url("authority", ""), "--drill-login", "drill", "--host", "127.0.0.1", "--port", str(self.ports["decider"]), ANUMATI_GATEWAY_TOKENS="gw=gw-test,drill=dt-test")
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


def test_the_tests_own_logins_are_worth_nothing_to_a_thief(whole: Whole) -> None:
    """They lie in a service that always runs. Whoever takes them enters no bill, withdraws none, uses none up, and is noticed."""
    time.sleep(2.2)
    now = time.time_ns() // 1000

    def bill(number: str, token: str, amount: int = 4_321, **more: Any) -> tuple[int, Any]:
        return _http(whole.url("bills", "/v1/bills"), {"payee": "acct-1", "number": number, "amount_minor": amount, "currency": "USD", "from_us": now - 1, "until_us": now + 3_600_000_000, **more}, token)
    status, real = bill("REAL", "c-test")
    assert status == 201
    for n, more in enumerate(({}, {"planted": "20261231-000000-abcdef"})):
        assert bill(f"INVENTED-{n}", "dc-test", 5_001 + n, **more)[0] == 409
    assert bill("REAL", "dc-test")[0] == 409, "nor does it learn the permission of a bill that stands"
    assert _http(whole.url("bills", "/v1/withdraw"), {"payee": "acct-1", "number": "REAL"}, "dc-test")[0] == 403
    assert _http(whole.url("bills", "/v1/payees/ask"), {"supplier": "S1", "account": "acct-9", "why": "x"}, "dc-test")[0] == 403
    end, seen = time.time() + 6, []
    while not seen and time.time() < end:
        seen = [c for c in _http(whole.url("cases", "/v1/open"), token="maria-t")[1]["open"] if c["alarm"]["kind"] == "drill_login_used"]
        time.sleep(0.2)
    assert seen and not seen[0]["planted"], "whatever it says of itself, a person is told"

    def check(token: str) -> tuple[int, Any]:
        a = {"action_id": D.derive_action_id(AGENT, os.urandom(8).hex()), "by": AGENT, "grant": real["grant"], "principal_account": HUMAN, "policy_version": "p1", "client_ts_us": time.time_ns() // 1000,
             "rail": "ach", "venue": "bank", "currency": "USD", "direction": "credit", "payee_class": "supplier", "payee": "acct-1", "amount_minor": 4_321}
        return _http(whole.url("decider", "/v1/check"), {"region": REGION, "action": a}, token)
    assert check("dt-test")[0] == 403
    status, got = check("gw-test")
    assert status == 200 and got["receipt"]["reason_code"] == "ok", ("the bill's one payment is still there", got)


@pytest.mark.parametrize("stolen", ["dr-test", "ad-test"])
def test_nobody_can_answer_the_watcher_before_it_speaks(whole: Whole, stolen: str) -> None:
    """The name of an alarm can be worked out. Filed first, as a planted one or as something dull, it must not swallow the real one."""
    from anumati.cases import alarm_id
    run = "20261231-000000-abcdef"
    assert _http(whole.url("cases", "/v1/drill/begin"), {"run": run}, "dr-test")[0] == 201
    first = {"id": alarm_id("not_allowed", "T-9", "no payment was allowed under its id"), "kind": "clock_test", "why": "nothing happened", "planted": run}
    _http(whole.url("cases", "/v1/alarms"), first, stolen)
    whole.moved.append({"transfer_id": "T-9", "client_order_id": "x9", "payee": "acct-mule", "direction": "credit", "currency": "USD", "paid_minor": 99_900, "returned_minor": 0, "final": True})
    end, seen = time.time() + 8, []
    while not seen and time.time() < end:
        seen = [c for c in _http(whole.url("cases", "/v1/open"), token="maria-t")[1]["open"] if c["alarm"].get("payee") == "acct-mule"]
        time.sleep(0.2)
    assert seen and not seen[0]["planted"], "a person hears of the theft"
    assert _http(whole.url("cases", "/v1/answer"), {"id": seen[0]["id"], "what": "handled outside", "why": "called the bank"}, "maria-t")[0] == 200


def test_the_daily_test_cannot_speak_for_the_watcher(whole: Whole) -> None:
    said = {"id": "a1", "kind": "not_allowed", "why": "x"}
    assert _http(whole.url("cases", "/v1/alarms"), said, "dr-test")[0] == 403
    assert _http(whole.url("cases", "/v1/alarms"), {"id": "clock-r9", "kind": "clock_test", "why": "x", "planted": "r9"}, "dr-test")[0] == 403, "a run that was not begun"
    assert _http(whole.url("cases", "/v1/alive"), {}, "dr-test")[0] == 401
    assert "ANUMATI_ALARM_TOKEN" not in (ROOT / "src" / "anumati" / "drill.py").read_text(), "it does not need that credential"
