"""Does something notice when a safeguard of decision 0031 is gone?

Run: python3 tests/generated/remove_deep.py [--only TEXT]
"""

from __future__ import annotations

import sys

from remove_deciders import main

SAFEGUARDS = [
    ("nothing removed", "check.py", "", "", "not no_call_stops"),
    ("a permission ends when the authority's clock says so", "check.py", "late_us = max(now_us, state.revocation_watermark_us)", "late_us = now_us", "check_itself"),
    ("the decider goes by the later clock", "decider.py", "return max(self.clock(), self.authority_us())", "return self.clock()", "hide_the_silence or many_people"),
    ("time goes on while the authority is silent", "decider.py", "return date + now - self.heard[1] if", "return date if", "hide_the_silence"),
    ("over only when both clocks say so", "decider.py", "min(self.clock(), self.authority_us()), self.registry", "self.now(), self.registry", "ran_ahead_does_not_pay"),
    ("not ready while records are unread", "decider.py", "if not more and self.view", "if self.view", "every_withdrawal"),
    ("the authority doubts a jump", "authority.py", "if steady - self.parted_at < DOUBT_S * 1_000_000:", "if False:", "short_jump"),
    ("and believes one that stays", "authority.py", "if steady - self.parted_at < DOUBT_S * 1_000_000:", "if True:", "real_change"),
    ("a bill is exact", "bills.py", " FLOOR: amount_minor,", "", "in_full or many_people"),
    ("the least amount is enforced", "check.py", 'if any(amount < g.body["limits"].get(FLOOR, 0) for g in chain):', "if False:", "in_full"),
    ("an agent cannot lower it", "scope.py", "if FLOOR in pl and cl.get(FLOOR, 0) < pl[FLOOR]:", "if False:", "cannot_lower"),
    ("a least amount above the most is refused", "limits.py", "elif whole(cap) and limits[FLOOR] > cap:", "elif False:", "cannot_lower"),
    ("another person's bill number is another", "decisionlog.py", "state.nonce_bindings.setdefault((human, nonce), h)", 'state.nonce_bindings.setdefault(("", nonce), h)', "two_desks or many_people"),
    ("a second try keeps the nonce", "bills.py", 'if seen else {})}', 'if True else {})}', "third_time"),
    ("a bill paid in part waits for a person", "bills.py", 'if any(e["grant"]["nonce"] != first for e in self._entries(bill)):', "if False:", "came_back"),
    ("half a character is refused", "check.py", '''elif isinstance(value, str) and any("\\ud800" <= c <= "\\udfff" for c in value):''', "elif False:", "no_call_stops"),
    ("a number that no receipt holds is refused", "check.py", "if not whole(value):", "if False:", "no_call_stops"),
    ("a kind of payment that no receipt holds is refused", "decisionlog.py", 'if action["rail"] not in KNOWN:', "if False:", "no_call_stops"),
    ("a yes to a bank payment names somebody", "payment_audit.py", ' or action.get("rail") == "ach"', "", "names_nobody"),
    ("the audit compares the currency", "payment_audit.py", '**({"currency": action["currency"]} if "currency" in order else {})', "**{}", "audit_compares"),
]

if __name__ == "__main__":
    sys.exit(main(SAFEGUARDS, "tests/test_deep_attacks.py"))
