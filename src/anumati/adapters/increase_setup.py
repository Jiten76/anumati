"""One-time Increase sandbox setup for M5, run by the owner in their own terminal.

    INCREASE_SANDBOX_API_KEY=... PYTHONPATH=src python -m anumati.adapters.increase_setup

Creates, in the owner's sandbox (simulated money only):

1. an account ``anumati-harness`` that the run originates from, with an Account Number;
2. an account ``anumati-linked`` with an Account Number, standing in for the human's
   own account at another bank;
3. an External Account on the harness side that points at (2): the human's
   "own linked account", the only counterparty the run's grant names;
4. a simulated inbound wire of $1,000.00 into (1), so it can send credits.

Every create carries a fixed Idempotency-Key, so running it again returns the same
objects instead of making new ones (Increase answers a repeated key with the
original object). The account and routing numbers move from Increase's response
straight into the External Account request: they are never printed, logged or
recorded. It prints the two ids the run needs.
"""

from __future__ import annotations

import sys
from typing import Any

from anumati.adapters import increase as inc

FUND_CENTS = 1_000_00
KEY_PREFIX = "anumati-setup-m5-v1"


def _post(t: inc.LiveTransport, path: str, body: dict[str, Any], key: str) -> dict[str, Any]:
    st, resp = t.request("POST", path, None, {**body, inc.IDEMPOTENCY: f"{KEY_PREFIX}-{key}"})
    if st != 200 or not isinstance(resp, dict) or not resp.get("id"):
        kind = resp.get("type") if isinstance(resp, dict) else None
        raise SystemExit(f"POST {path} failed: HTTP {st} {kind}")
    return resp


def main() -> int:
    t = inc.LiveTransport(setup=True)
    harness = _post(t, "/accounts", {"name": "anumati-harness"}, "account-harness")
    harness_num = _post(t, "/account_numbers", {"account_id": harness["id"], "name": "anumati-harness"}, "number-harness")
    linked = _post(t, "/accounts", {"name": "anumati-linked"}, "account-linked")
    linked_num = _post(t, "/account_numbers", {"account_id": linked["id"], "name": "anumati-linked"}, "number-linked")
    external = _post(t, "/external_accounts", {"routing_number": linked_num["routing_number"],
                                                "account_number": linked_num["account_number"],
                                                "description": "anumati linked (sandbox)", "account_holder": "individual",
                                                "funding": "checking"}, "external-linked")
    _post(t, "/simulations/inbound_wire_transfers", {"account_number_id": harness_num["id"], "amount": FUND_CENTS}, "fund-harness")
    print("Sandbox ready. In the terminal you run the live command from:")
    print(f"export {inc.ENV_ACCOUNT}='{harness['id']}'")
    print(f"export {inc.ENV_EXTERNAL}='{external['id']}'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
