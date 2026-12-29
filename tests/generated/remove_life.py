"""Does something notice when a safeguard of a payment's life is gone (decision 0029)?

Run: python3 tests/generated/remove_life.py [--only TEXT]
"""

from __future__ import annotations

import sys

from remove_deciders import main

SAFEGUARDS = [
    ("nothing removed", "life.py", "", "", "not small_size or small_size"),
    ("a payment that the bank does not know counts as paid", "life.py", "return Life(NOT_THERE, amount, 0, ())", "return Life(FINAL, 0, 0, ())", "bank_says"),
    ("one that is not final counts in full", "life.py", "net if final else max(net, amount)", "net", "bank_says"),
    ("only the bank's word final", "bills.py", "if life.state != FINAL or life.problems:", "if life.problems:", "may_be_paid_again"),
    ("a contradiction stops it", "bills.py", "if life.state != FINAL or life.problems:", "if life.state != FINAL:", "may_be_paid_again"),
    ("only what is missing", "bills.py", 'missing = bill["amount_minor"] - held', 'missing = bill["amount_minor"]', "may_be_paid_again"),
    ("no second permission while the first can be used", "bills.py", 'if not got["allowed"] and not got["over"]:', "if False:", "may_be_paid_again"),
    ("every earlier permission is asked about", "bills.py", "for e in self.entries if identity(e) == identity(bill)}", "for e in [bill]}", "small_size"),
    ("a letter counts only after the permission is over", "bills.py", 'life.state == NOT_THERE and got["over"] and', "life.state == NOT_THERE and", "may_be_paid_again"),
    ("a letter counts only after ten days", "bills.py", 'and now_us - p["at_us"] >= NEVER_AFTER_US:', ":", "may_be_paid_again"),
    ("only a person", "bills.py", '                    if person is None:\n                        return self.answer(403, {"error": "only a person can have a bill paid again"})', "                    pass", "came_back"),
    ("the bank answers about this payment", "bills.py", 'or t.get("client_order_id") != action_id for t in got', "for t in got", "another_payment"),
    ("a withdrawn payment does not stand", "decider.py", "not_in_force(grants, now_us, self.state, self.policy) is None", "True", "asking_again"),
    ("the first yes is for exactly this payment", "decider.py", "any(action.get(k) != v for k, v in first[\"action\"].items())", "False", "asking_again"),
    ("the first yes was under this grant", "decider.py", 'first["delegation_chain"][-1] != action["grant"]', "False", "asking_again"),
    ("nothing is left out of the comparison", "decider.py", "        if {k for k, v in action.items() if v is not None} - set(ENVELOPE) != {k for k, v in first[\"action\"].items() if v is not None}:\n            return None\n", "", "asking_again"),
    ("only a decider in charge says what was paid", "decider.py", "                    decider.log.quorum.confirm()", "                    pass", "frozen"),
    ("a desk's credential", "decider.py", "if caller(self.headers, desks or {}) is None:", "if False:", "came_back"),
    ("a payment that is late is named", "life.py", "if now.state != FINAL and now_us", "if False and now_us", "report_names"),
    ("a bill that is short is named", "life.py", "elif missing and not b[\"withdrawn\"]:", "elif False:", "report_names"),
    ("money nobody approved is named", "life.py", "    for cid, left in at_bank.items():", "    for cid, left in ():", "report_names"),
]

if __name__ == "__main__":
    sys.exit(main(SAFEGUARDS, "tests/test_life.py"))
