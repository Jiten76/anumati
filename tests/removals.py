"""Take one rule at a time out of a copy of the services, run the daily planted cases against it, and see if they notice.

    PYTHONPATH=src:tests python tests/removals.py [--jobs 4] [--only TEXT]

Every line of ``check.py`` that refuses a payment is one removal, found by itself, so a rule that is added later is tried too.
The first run has nothing removed and has to pass. ``NOT_PLANTED`` names what the planted cases cannot show, and why.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_drill import ROOT, Whole

NOT_PLANTED = {
    "revocation view cannot cover now - T": "would need the region cut off; its age is measured",
    "chain, unread)": "a permission with a limit that nobody enforces is not even loaded, so there is none to plant",
    'f"rail {rail} not granted"': "a permission with rules for a kind it does not grant is not loaded, and without rules the next line refuses",
    "event-contract order names no market": "the next rule refuses it for the same reason: no grant caps a market without a name",
    "is not one the checker knows": "no grant can name such a kind of payment, so the rule before it refuses",
}
# a rule that still refuses, but has gone blind to some payments, and the services around the decider
MORE: list[tuple[str, str, str, str]] = [
    ("payees are compared without case", "check.py", 'action.get("payee") not in scope["payee_allowlist"]', 'str(action.get("payee")).lower() not in [x.lower() for x in scope["payee_allowlist"]]'),
    ("payees are compared without spaces", "check.py", 'action.get("payee") not in scope["payee_allowlist"]', 'str(action.get("payee")).strip() not in scope["payee_allowlist"]'),
    ("payees are compared by their beginning", "check.py", 'action.get("payee") not in scope["payee_allowlist"]', 'not any(x.startswith(str(action.get("payee"))) for x in scope["payee_allowlist"])'),
    ("payees look alike", "check.py", 'action.get("payee") not in scope["payee_allowlist"]', 'str(action.get("payee")).replace("\\u0430", "a") not in scope["payee_allowlist"]'),
    ("one cent too much is let through", "check.py", 'any(amount > g.body["limits"]["per_action_cap_minor"]', 'any(amount > g.body["limits"]["per_action_cap_minor"] + 1'),
    ("everything is refused", "check.py", "    refuse_malformed(action)\n", '    refuse_malformed(action)\n    return _deny(ReasonCode.EXPIRED, [], "")\n'),
    *((f"the watcher does not look at the {k}", "life.py", 'for k in ("payee", "direction", "currency")', f'for k in {tuple(x for x in ("payee", "direction", "currency") if x != k)!r}')
      for k in ("payee", "direction", "currency")),
    ("the watcher does not look at the amount", "life.py", "    if paid > amount:\n        problems", "    if False:\n        problems"),
    ("the watcher lets one cent more pass", "life.py", "    if paid > amount:\n        problems", "    if paid > amount + 1:\n        problems"),
    ("the watcher does not see one id used twice", "life.py", "    if len(found) > 1:", "    if False:"),
    ("the watcher passes over what it cannot read", "life.py", '("the bank\'s record of it cannot be read",)', "()"),
    ("the watcher names no unknown payment", "payment_watch.py", '("no payment was allowed under its id",) if action is None', "() if action is None"),
    ("the watcher skips payments without an id", "payment_watch.py", "        for aid, found in under.items():\n", '        for aid, found in under.items():\n            if aid in ("", "None"):\n                continue\n'),
    ("the watcher skips payments of nothing", "payment_watch.py", "        for t in transfers:\n            seen[", '        for t in transfers:\n            if not t.get("paid_minor"):\n                continue\n            seen['),
    ("the watcher misses nothing that vanished", "payment_watch.py", "in self.listed.keys() - seen.keys()", "in set[str]()"),
    ("the watcher reads the first five only", "payment_watch.py", "        self._judge([*transfers, *rows])\n        self.judged = len(transfers)", "        self._judge([*transfers[:5], *rows])\n        self.judged = len(transfers[:5])"),
    ("the watcher never says it is blind", "payment_watch.py", "self.now() - self.saw >= self.blind_after_s", "False"),
    ("the watcher sends nothing", "payment_watch.py", "sender.waits.append(alarm)", "pass"),
    ("the desk signs for any payee", "bills.py", "if wide := self._wide(self._body(bill, amount_minor, from_us, first)):", "if wide := \"\":"),
    ("no call to the supplier", "payees.py", 'return "nobody has called back about this account"', 'return ""'),
    ("no limit for one bill", "bills.py", "amount_minor > self.clerk_bill_minor", "False"),
    ("no limit for a day", "bills.py", "had + amount_minor > self.clerk_alone_minor", "False"),
    ("no alarm about a bookkeeper", "bills.py", "self.did[login] = []\n        self.tell({", "self.did[login] = []\n        (lambda _: None)({"),
    ("an unanswered alarm goes no further", "cases.py", "where = self.first if not c[\"told\"] else self.after\n            try:", "where = self.first if not c[\"told\"] else self.after\n            if c[\"told\"]:\n                continue\n            try:"),
]


def removals() -> list[tuple[str, str, str]]:
    """(name, file, the whole file without the rule)."""
    src = ROOT / "src" / "anumati"
    lines = (src / "check.py").read_text().splitlines(keepends=True)
    out = [("nothing", "check.py", "".join(lines))]
    for n, line in enumerate(lines):
        if m := re.match(r"( +)return _deny\((.*)", line):
            out.append((f"check.py:{n + 1} {m[2][:90]}", "check.py", "".join([*lines[:n], f"{m[1]}pass\n", *lines[n + 1:]])))
    for name, file, old, new in MORE:
        text = (src / file).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"{name}: {text.count(old)} places, one is needed")
        out.append((name, file, text.replace(old, new)))
    return out


def tried(x: tuple[str, str, str]) -> tuple[str, bool, str]:
    name, file, text = x
    with tempfile.TemporaryDirectory(prefix="removal-", ignore_cleanup_errors=True) as folder:
        return tried_in(Path(folder), name, file, text)


def tried_in(d: Path, name: str, file: str, text: str) -> tuple[str, bool, str]:
    shutil.copytree(ROOT / "src", d / "src")
    (d / "src" / "anumati" / file).write_text(text)
    (d / "run").mkdir()
    w = Whole(d / "run", d / "src")
    small = file == "check.py" and name != "nothing"  # the refusals need the decider only
    try:
        w.everything(small)
        for i in range(0 if small else 6):  # more at the bank than the planted ones, and all of it allowed
            grant = w.entered(f"R-{i}", 1_000 + i)
            paid = next((x for n in range(5) if (x := w.can_pay(grant, f"R-{i}-{n}", 1_000 + i)) not in ("clock_skew", "stale_revocation_view")), "")
            if paid != "ok":
                raise SystemExit(f"{name}: a real bill was not paid: {paid}")
        time.sleep(2.2)  # until the withdrawal counts
        code, failed, said = w.drill("4", small)
        if small:
            failed = {k: v for k, v in failed.items() if k.startswith("refus")}
            code = len(failed)
        return name, code != 0, "; ".join(f"{k}: {v}" for k, v in failed.items())[:230] or said[-300:]
    except (AssertionError, OSError) as e:
        return name, name != "nothing", f"it did not even start: {str(e)[-200:]}"
    finally:
        w.stop()
        w.bank.shutdown()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    os.environ["ANUMATI_DESK_TOKENS"] = "desk=d-test"
    todo = [x for x in removals() if a.only in x[0] or x[0] == "nothing"]
    first = tried(todo[0])
    if first[1]:
        print(f"with nothing removed it fails, so nothing below would mean anything: {first[2]}")
        return 1
    missed = 0
    with ThreadPoolExecutor(a.jobs) as pool:
        for name, seen, how in pool.map(tried, todo[1:]):
            why = next((v for k, v in NOT_PLANTED.items() if k in name), "")
            missed += not seen and not why
            print(f"{'noticed    ' if seen else 'not planted' if why else 'NOT NOTICED'} {name}\n              {why or how}", flush=True)
    print(f"{len(todo) - 1} rules taken out, {missed} not noticed")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
