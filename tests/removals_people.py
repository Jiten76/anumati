"""Takes the safeguards out of the block, the alarm desk and the bookkeeper's limits, one at a time, in a copy.

    PYTHONPATH=src:tests python tests/removals_people.py [--jobs 2] [--only WORDS]

Unlike ``removals.py`` this asks the tests, not the daily planted cases. A change that no test notices is printed as
NOT NOTICED and the script ends with 1. The copy is first tested unchanged, so that a broken copy does not count as noticed.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCKS, CASES, BILLS = ("anumati/blocks.py", "tests/test_blocks.py"), ("anumati/cases.py", "tests/test_cases.py"), ("anumati/bills.py", "tests/test_bills.py")
PAYEES, DESK = ("anumati/payees.py", "tests/test_payees.py"), ("anumati/bills.py", "tests/test_payees.py")
#: what is gone, where, what is there, what stands there instead
CUTS: list[tuple[str, tuple[str, str], str, str]] = [
    ("a login's block starts at its time", BLOCKS, 'entered_us >= scope.get("since_us", 0)', "True"),
    ("a payee's block is for that payee", BLOCKS, 'bool(scope["payee"] == payee)', "True"),
    ("the person agreed to a sum", BLOCKS, 'if plan["stops_minor"] > most:', "if False:"),
    ("bills entered since the plan count", BLOCKS, "if now_minor > most:", "if False:"),
    ("everything needs two people", BLOCKS, 'return "all" in scope or had', "return had"),
    ("small blocks add up", BLOCKS, "had + total > self.alone_minor", "total > self.alone_minor"),
    ("the second person is another one", BLOCKS, 'if person in [c["by"] for c in waits["confirmed"]]:', "if False:"),
    ("a request grows old", BLOCKS, 'if now_us() - waits["asked_us"] > WAITS_US:', "if False:"),
    ("lifting a large one needs two", BLOCKS, 'if len(b["confirmed"]) > 1 or b["sum_minor"] > self.alone_minor:', "if False:"),
    ("a second block still holds a bill", BLOCKS, "continue  # another block stands", "pass"),
    ("what the books withdrew does not go on", BLOCKS, 'if e["withdrawn"]:\n                stops.write', "if False:\n                stops.write"),
    ("a crash does not leave half a block", BLOCKS, "if b[\"state\"] == \"stands\" and self._result(b) is None:", "if False:"),
    ("withdrawals that could not be sent are sent later", BLOCKS, "            self._later(b)\n            return 202", "            return 202"),
    ("a changed line stops the start", BLOCKS, 'if doc.get("before") != self.mark:', "if False:"),
    ("the reader names a changed line", BLOCKS, 'if doc.pop("before") != before:', 'if doc.pop("before") is None:'),
    ("the kept mark shows a missing end", BLOCKS, "if a.mark and a.mark not in marks:", "if False:"),
    ("a bill that cannot go on does not hold the others", BLOCKS, "except (BillRefused, OSError) as x:", "except OSError as x:"),
    ("why is needed", BLOCKS, 'if what in ("", "lift") and not (isinstance(why, str) and why.strip()):', "if False:"),
    ("no block helps against the bank's key", BLOCKS, 'if alarm.get("kind") in ("not_allowed", "gone") and not alarm.get("allowed"):', "if False:"),
    ("what was already paid is not counted as stopped", BLOCKS, 'outcome="already paid" if was else "stopped"', 'outcome="stopped"'),
    ("an unanswered alarm goes on", CASES, "where = self.first if not c[\"told\"] else self.after", "where = self.first"),
    ("a message that failed is still due", CASES, "break  # nor will the others go there now", "pass"),
    ("a late daily test is an alarm", CASES, "now - self.drilled > self.drill_within_s", "False"),
    ("a restart does not reset that clock", CASES, 'self.drilled = self.log.lines[0]["t"]', "self.drilled = self.began"),
    ("a silent watcher is an alarm", CASES, "if now - max(at, self.began) > (self.watcher_within_s or 0):", "if False:"),
    ("a restart remembers who has to report", CASES, 'self.alive.setdefault(d["who"], d["t"])', "pass"),
    ("a failed planted case is an alarm", CASES, "        if wrong:\n", "        if False:\n"),
    ("only an open run is planted", CASES, "< 3600}", "< 1e12 or True}"),
    ("an answer is one of three, with a reason", CASES, 'if doc.get("what") not in WHAT or', "if False or"),
    ("the answer comes from a person", CASES, '"/v1/answer": people', '"/v1/answer": {**senders, **people}'),
    ("a day's limit for bookkeepers", BILLS, "if had + amount_minor > self.clerk_alone_minor:", "if False:"),
    ("a limit for one bill", BILLS, "and amount_minor > self.clerk_bill_minor:", "and False:"),
    ("an unnamed account shows although the day is used up", BILLS, 'raise BillRefused("; ".join([x for x in (wide, self._uncalled(payee)) if x] + why))', 'raise BillRefused("; ".join(why or [wide]), person=bool(why))'),
    ("a stopped scope signs nothing", BILLS, "if stop := self.stops.on(payee, loose, by):", "if stop := None:"),
    ("no bill without a call", PAYEES, 'return "nobody has called back about this account"', 'return ""'),
    ("a closed account is not paid", PAYEES, '"" if x["state"] == "open" else "this account was closed"', '""'),
    ("the desk asks whether somebody called", DESK, "if uncalled := self._uncalled(payee):", 'if uncalled := "":'),
    ("paying again asks it too", DESK, 'self._wide(body) or self._uncalled(bill["payee"])', "self._wide(body)"),
    ("a bill that waits for a call is not odd", ("anumati/blocks.py", "tests/test_payees.py"), "not (person or stopped or waits)", "not (person or stopped)"),
    ("whoever asked does not call", PAYEES, 'if r["by"] == by:', "if False:"),
    ("the second caller is another one", PAYEES, 'if any(c["by"] == by for c in r["calls"]):', "if False:"),
    ("only a person records a call", PAYEES, "        if not person:\n", "        if False:\n"),
    ("the number on record is called", PAYEES, 'if "number" in doc or "source" in doc:', "if False:"),
    ("the number is the one from before the request", PAYEES, '"call": self._whom(r)', '"call": self.suppliers.get(plain(r["supplier"]), {}).get("number") or self._whom(r)'),
    ("what was read out is compared", PAYEES, 'if plain(heard) != plain(r["value"]):', "if False:"),
    ("three wrong ones end it", PAYEES, 'if r["wrong"] >= WRONG:', "if False:"),
    ("the number from the request is not called", PAYEES, 'if r["said_number"] and plain(number) == plain(r["said_number"]):', "if False:"),
    ("a lost number is named to the callers", PAYEES, 'if r["lost"]:\n            return', 'if False:\n            return'),
    ("a lost number is named in the alarm", PAYEES, '**({"said_to_be_lost": r["lost"]} if r["lost"] else {}),', ""),
    ("the callers see what it closes", PAYEES, '"closes": r["replaces"], ', ""),
    ("only the desk signs for an agent", DESK, 'if desk and body["grantor"] != desk:', "if False:"),
    ("also what the authority hands out", ("anumati/decider.py", "tests/test_payees.py"), "one_payment(g.body, self.desk)", "one_payment(g.body)"),
    ("also what lies in the folder", ("anumati/decider.py", "tests/test_payees.py"), 'one_payment(g["body"], desk)', 'one_payment(g["body"])'),
    ("the caller is not shown what is asked", PAYEES, '"have_them_read_out": f"the {r[\'what\']}"}', '"have_them_read_out": r["value"]}'),
    ("a young number needs two", PAYEES, 'call and now - s["since_us"] >= YOUNG_US', "call"),
    ("a lost number needs two", PAYEES, "if s is not None and call and now", "if s is not None and now"),
    ("two people have to find the same number", PAYEES, 'if r["calls"] and plain(r["calls"][0]["number"]) != plain(number):', "if False:"),
    ("a new number is confirmed at the old one", PAYEES, 'if what == "number" and (s is None or lost or replaces):', "if False:"),
    ("one supplier has one name", PAYEES, 'if s is not None and s["supplier"] != name:', "if False:"),
    ("an account has one supplier", PAYEES, 'if x is None or x["state"] == "open" or owner != name:', "if False:"),
    ("nobody replaces another supplier's account", PAYEES, 'if replaces and self.accounts.get(replaces, {}).get("supplier") != name:', "if False:"),
    ("a request grows old there too", PAYEES, 'and self.now() - r["at_us"] > OPEN_US', "and False"),
    ("a login does not flood", PAYEES, ">= MOST_OPEN:", ">= 10**9:"),
    ("the supplier's no is final", PAYEES, 'if doc["said"] == "no":', "if False:"),
    ("a failed call is an alarm", PAYEES, 'elif r["state"] != "confirmed":', "elif False:"),
    ("a restart tells again", PAYEES, "for r in self.asked.values():\n            self._tell(r)", "return"),
    ("the first list is read once", PAYEES, "if not self.log.lines:", "if True:"),
    ("odd bills are counted", ("anumati/bills.py", "tests/test_cases.py"), "n < self.ODD and", "True and"),
    ("a flood of bills is counted", ("anumati/bills.py", "tests/test_cases.py"), "len(did) < self.fast)", "True)"),
    ("the test's login signs nothing", ("anumati/bills.py", "tests/test_drill.py::test_the_tests_own_logins_are_worth_nothing_to_a_thief"), "only_try=tests)", "only_try=False)"),
    ("the test's login only tries bills", ("anumati/bills.py", "tests/test_drill.py::test_the_tests_own_logins_are_worth_nothing_to_a_thief"), 'if tests and self.path != "/v1/bills":', "if False:"),
    ("a stolen test login is noticed", ("anumati/bills.py", "tests/test_drill.py::test_the_tests_own_logins_are_worth_nothing_to_a_thief"), "behaviour.used_by_another(by, now_us())", "pass"),
    ("the test's login uses up nobody's permission", ("anumati/decider.py", "tests/test_drill.py::test_the_tests_own_logins_are_worth_nothing_to_a_thief"), "if drill and who == drill:", "if False:"),
    ("one service's alarm does not swallow another's", ("anumati/cases.py", "tests/test_drill.py::test_nobody_can_answer_the_watcher_before_it_speaks"), 'had["alarm"].get("from") == a.get("from")', "True"),
    ("the test's login files its clock alarm only", ("anumati/cases.py", "tests/test_drill.py::test_the_daily_test_cannot_speak_for_the_watcher"), "if caller(self.headers, senders) is None and not all(", "if False and not all("),
    ("each planted run is counted by itself", ("anumati/bills.py", "tests/test_cases.py"), "if login == self.drill and planted != self.run:", "if False:"),
]


def tested(file: str, test: str, there: str, instead: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="removal-", ignore_cleanup_errors=True) as folder:
        d = Path(folder)
        for part in ("src", "tests", "schema", "keys", "expectations", "contract", "frozen"):
            shutil.copytree(ROOT / part, d / part, ignore=shutil.ignore_patterns("__pycache__"))
        for one in ("pyproject.toml", "SPEC.md"):
            shutil.copy(ROOT / one, d)
        if there:
            p = d / "src" / file
            text = p.read_text()
            if text.count(there) != 1:
                return False, f"is in {file} {text.count(there)} times"
            p.write_text(text.replace(there, instead))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", test, *(["tests/test_blocks.py"] if "stop :=" in there else [])],
                           cwd=d, env={**os.environ, "PYTHONPATH": "src:tests"}, capture_output=True, text=True, timeout=400)
        why = [x for x in r.stdout.splitlines() if x.startswith(("FAILED", "ERROR", "E  "))]
        return r.returncode == 0, (why or ["passed"])[-1][:200]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    cuts = [c for c in CUTS if a.only in c[0]]
    missed = 0
    with ThreadPoolExecutor(a.jobs) as pool:
        whole = sorted({c[1] for c in cuts})
        for (_, test), (ok, why) in zip(whole, pool.map(lambda w: tested(*w, "", ""), whole), strict=True):
            if not ok:
                print(f"{test} fails with nothing taken out: {why}")
                return 2
        for (name, *_), (ok, why) in zip(cuts, pool.map(lambda c: tested(*c[1], c[2], c[3]), cuts), strict=True):
            missed += ok or why.startswith("is in ")
            print(f"{'NOT NOTICED' if ok or why.startswith('is in ') else 'noticed    '} {name}\n              {why}", flush=True)
    print(f"{len(cuts)} taken out, {missed} not noticed")
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
