"""Does something notice when a safeguard of the bills desk is gone (decision 0028)?

Run: python3 tests/generated/remove_bills.py [--only TEXT]
"""

from __future__ import annotations

import sys

from remove_deciders import main

SAFEGUARDS = [
    ("nothing removed", "bills.py", "", "", "not small_size or small_size"),
    ("one payment for a bill", "bills.py", '"velocity": {"max_actions": 1,', '"velocity": {"max_actions": 9,', "paid_once"),
    ("the bill's own payee", "bills.py", '"payee_allowlist": [payee], RAILS', '"payee_allowlist": root["scope"][self.rail]["payee_allowlist"], RAILS', "paid_once"),
    ("the bill's own amount", "bills.py", '"per_action_cap_minor": amount_minor,', '"per_action_cap_minor": 2 * amount_minor,', "paid_once or small_size"),
    ("a corrected bill shares the nonce", "bills.py", '{"payee": payee, "number": loose})', '{"payee": payee, "number": loose, "a": amount_minor})', "corrected"),
    ("the number is read loosely", "bills.py", "        loose = same_number(number)\n", "        loose = number\n", "one_grant"),
    ("a bill that looks like another waits", "bills.py", "[] if alike is None or another else", "[] if True else", "one_grant or two_accounts"),
    ("only a person says it is another", "bills.py", "if another and person is None:", "if False:", "who_may"),
    ("only the books enter bills", "bills.py", "if person is None and caller(self.headers, clerks) is None:", "if False:", "who_may"),
    ("the person's grant covers the bill", "bills.py", '(wide)}" if wide else ""', '(wide)}" if False else ""', "did_not_sign"),
    ("a withdrawn bill is revoked", "bills.py", 'out.post("/v1/revoke", {"grant": standing.grant_hash})', "pass", "corrected"),
    ("a bill is on disk", "bills.py", "        if self.fd is not None:\n            line", "        if False:\n            line", "remembers"),
    ("a bill stays in its region", "bills.py", '!= {self.region}:\n            raise SystemExit(f"bill', '!= {self.region} and False:\n            raise SystemExit(f"bill', "another_region"),
    ("no open grant from a file", "decider.py", 'why = None if open_grants else one_payment(g["body"], desk)', "why = None", "stops_the_start"),
    ("no open grant from the authority", "decider.py", "why = None if self.open_grants else one_payment(g.body, self.desk)", "why = None", "stolen_desk"),
    ("a signature is checked before a grant is kept", "decider.py", "if why is None and not signature_ok(g, self.registry.keys.get(g.grantor)):", "if False:", "stolen_desk"),
    ("an unknown grant is asked for first", "decider.py", '                        decider.feed.find(doc["action"].get("grant"))', "                        pass", "as_soon_as"),
    ("no verdict without the authority", "decider.py", 'return self.answer(503, {"error": f"grants cannot be read: {type(e).__name__}"})', "pass", "not_judged"),
    ("grants handed out are on disk", "authority.py", "if os.write(self.grants_fd, line) != len(line):", "if False:", "as_soon_as"),
    ("the audit compares who was paid", "payment_audit.py", 'for k in ("payee", "direction")', "for k in ()", "audit_knows"),
    ("a desk withdraws only its own", "authority.py", "if desk is not None and grant not in authority.known:", "if False:", "who_may"),
]

if __name__ == "__main__":
    sys.exit(main(SAFEGUARDS, "tests/test_bills.py"))
