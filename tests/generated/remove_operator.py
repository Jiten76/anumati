"""Does something notice when a part of the outside audit is gone (decision 0030)?

Run: python3 tests/generated/remove_operator.py [--only TEXT]
"""

from __future__ import annotations

import sys

from remove_deciders import main

A, N = "outside_audit.py", "notary.py"
SAFEGUARDS = [
    ("nothing removed", A, "", "", "operator or notary or notaries or real or rules or lab or key or did"),
    ("the marks are compared", A, 'if s["mark"] != marks[s["length"]]:', "if False:", "operator_can_do"),
    ("missing records are named", A, 'if s["length"] > len(digests):', 'if s["length"] > len(digests) and at < 0:', "operator_can_do"),
    ("a record's date against the notary's clock", A, 'times[i] += dates_us[i] - AHEAD_US <= s["seen_at_us"] <= dates_us[i] + late_s * S', "times[i] += 1", "operator_can_do"),
    ("silence is named", A, "    if short:\n", "    if False:\n", "operator_can_do"),
    ("records excused for being young are counted", A, "            not_yet[log] = len(short) - len(late)", "            pass", "counted_and_then_named"),
    ("every yes is judged again", A, '        if r["decision"] == "allow":', "        if False:", "operator_can_do"),
    ("the receipt is the one that comes out", A, "if differ or set(r) - set(want) - set(DERIVED):", "if False:", "something_else"),
    ("what a yes had heard", A, "            if mark not in issued:", "            if False:", "something_else"),
    ("withdrawals up to that moment", A, "                if w[\"issued_at_us\"] <= mark:", "                if False:", "operator_can_do"),
    ("the person's own copy of a withdrawal", A, 'elif h["body"] not in records[h["body"]["seq"] - 1:h["body"]["seq"]]:', "elif False:", "never_shown"),
    ("a notary's answer is fresh", A, '(now["body"]["schema"], now["body"]["log"], now["body"]["nonce"]) != (FRESH, log, nonce)', "False", "old_answer"),
    ("a notary's statements are all there", A, 'if (now["body"]["length"], now["body"]["mark"]) != ((bodies[-1]["length"], bodies[-1]["mark"]) if bodies else (0, "")):', "if False:", "old_answer"),
    ("more than half of the notaries", A, "need <= len(notaries) / 2", "False", "works_with"),
    ("each notary has its own key", A, "len({n.key.public_bytes_raw() for n in notaries}) != len(notaries)", "False", "works_with"),
    ("lab keys are named", A, "    if not lab:", "    if False:", "lab_keys"),
    ("the notaries are asked before the files are read", A, '        bodies, why = said.get(n.name, {}).get(log, ([], "it was not asked"))', "        bodies, why = statements(n, log)", "can_run_while"),
    ("half a record at the end is read again", A, "            if not read_frames(data)[2]:", "            if True:", "still_being_written"),
    ("a notary continues only what it saw", N, "            if after != length:", "            if False:", "signs_only"),
    ("a notary compares the mark", N, "            if mark != now:", "            if False:", "signs_only"),
    ("a notary checks its own file", N, "if not genuine(doc, self.key.public_key()) or", "if", "remembers"),
    ("a notary's list and its latest are of one moment", N, """        with self.lock:
            return {"statements": self.said.get(log, [])[after:after + PAGE], "now": self._fresh(log, nonce)}""",
     """        page = self.said.get(log, [])[after:after + PAGE]
        return {"statements": page, "now": self.fresh(log, nonce)}""", "while_records_come_in"),
    ("a notary asks for the log's token", N, "if caller(self.headers, {log: heralds[log]} if log in heralds else {}) is None:", "if False:", "real_servers"),
    ("a server says that a notary saw another log", "herald.py", "if at and self.marks[at - 1] != mark:", "if False:", "real_servers"),
    ("a key file is private", "keys.py", "    if path.stat().st_mode & 0o077:", "    if False:", "key_file"),
]

if __name__ == "__main__":
    sys.exit(main(SAFEGUARDS, "tests/test_operator.py"))
