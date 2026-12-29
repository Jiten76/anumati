"""The bills desk: one signed grant for each bill, so an agent can pay only what is owed (decision 0028).

Run: PYTHONPATH=src python3 -m anumati.bills --root DIR/root.json --agent agent:NAME --region r01
         --file DIR/bills.jsonl --authority http://host:8096 [--port 8098]

A person grants to the desk (``platform:...``): these payees, this much for one bill and in all.
Whoever keeps the books enters bills; the agent cannot. For each bill the desk signs the agent a
grant for one payment to one payee, up to the bill's amount, between its dates. ``check()`` already
enforces the rest: the chain starts with the person and only narrows.

* **Paid once.** The grant's nonce comes from the payee and the bill's number, so two grants for
  one bill, whatever happened between them, can lead to one payment. Every bill belongs to one
  region, because regions do not share what they have seen.
* **The number is read loosely.** ``INV-0017``, ``inv 17`` and ``INV/17`` are one bill.
* **A bill that looks like another** is refused until a person says that it is another one: the
  same payee, amount and currency within 20 days, or the same number and amount for another payee,
  which is what one bill looks like when a supplier has two accounts.
* **A changed bill** is refused while the first stands. Withdraw that one, then enter the new one.
  If the first was already paid, the new one cannot be.

A bill is on disk before it is published, and published before it is answered. Entering the same
bill again gives the same grant, so whoever got no answer asks again.

What it cannot see: whether a bill is true. If the books are fooled, a payee the person named is
paid for nothing. An account the person did not name never is.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
import re
import threading
import unicodedata
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anumati.authority import JsonHandler, Server, caller, tokens
from anumati.canonical import leaf_hash
from anumati.decisionlog import flush_fd
from anumati.grants import Grant, harness_private_key, sign_grant
from anumati.limits import whole
from anumati.scope import widenings

S = 1_000_000
ALIKE_US = 20 * 86_400 * S
RAILS = {"ach": "currencies", "wallet_spend": "assets"}  # where a payee is an account, and where its currency stands
FIELDS = ("payee", "number", "amount_minor", "currency", "from_us", "until_us")


class BillRefused(ValueError):
    """Nothing was signed. ``person`` is true if a person may say that it is right after all."""

    def __init__(self, why: str, person: bool = False) -> None:
        super().__init__(why)
        self.person = person


def same_number(number: str) -> str:
    """The bill's number without what people write differently: case, spaces, marks, leading zeros."""
    # a mark between two digits does part them: 2026-1 is not 20261
    parted = re.sub(r"(?<=\d)[^\w]+(?=\d)", "-", unicodedata.normalize("NFKC", number).casefold())
    kept = "".join(c for c in parted if c.isalnum() or c == "-")
    kept = re.sub(r"(?<!\d)-|-(?!\d)", "", kept)
    return re.sub(r"(?<!\d)0+(?=\d)", "", kept)


def one_payment(body: Mapping[str, Any]) -> str | None:
    """Why this grant lets an agent decide for itself what is owed, or None.

    Only for kinds of payment whose payee is an account. An order or a card purchase has no bill."""
    for rail in body["rails"]:
        if rail not in RAILS or str(body["grantee"]).startswith(("platform:", "human:")):
            continue
        if len(body["scope"].get(rail, {}).get("payee_allowlist", [])) != 1:
            return f"it lets {body['grantee']} choose whom to pay by {rail}"
        v = body["limits"]["velocity"]
        if v["max_actions"] != 1 or v["per_seconds"] * S < body["expires_us"] - body["not_before_us"]:
            return f"it lets {body['grantee']} pay more than once by {rail}"
    return None


class Desk:
    def __init__(self, root: Grant, key: Ed25519PrivateKey, agent: str, region: str, path: Path | None = None, level: str = "full") -> None:
        body = root.body
        self.rail = body["rails"][0] if len(body["rails"]) == 1 else ""
        if self.rail not in RAILS:
            raise SystemExit(f"the desk's grant must be for one of {', '.join(RAILS)}, and nothing else")
        if not body["scope"][self.rail].get("payee_allowlist"):
            raise SystemExit("the desk's grant names no payees: anyone could then be entered as one")
        if set(k for k, v in body["region_shares_minor"].items() if v) != {region}:
            raise SystemExit(f"the desk's grant must give all of its money to {region}: a bill is paid in one region only")
        self.root, self.key, self.agent, self.region, self.level = root, key, agent, region, level
        self.lock = threading.Lock()
        self.bills: dict[tuple[str, str], dict[str, Any]] = {}  # (payee, number read loosely) -> the last entry
        self.entries: list[dict[str, Any]] = []
        self.fd: int | None = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            data = path.read_bytes()
            good = data.rfind(b"\n") + 1
            for line in data[:good].splitlines():
                self._keep(json.loads(line))
            if good != len(data):  # cut off while being written, so never published
                os.ftruncate(self.fd, good)
                flush_fd(self.fd, level)

    def _keep(self, e: dict[str, Any]) -> None:
        if set(e["grant"]["region_shares_minor"]) != {self.region}:
            raise SystemExit(f"bill {e['number']} belongs to another region, and only that one knows whether it was paid")
        self.entries.append(e)
        self.bills[e["payee"], same_number(e["number"])] = e

    def _write(self, e: dict[str, Any]) -> None:
        if self.fd is not None:
            line = json.dumps(e, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            if os.write(self.fd, line) != len(line):
                os._exit(70)  # the file's end is unknown: start again and read it
            flush_fd(self.fd, self.level)
        self._keep(e)

    def enter(self, payee: str, number: str, amount_minor: int, currency: str, from_us: int, until_us: int, another: bool = False) -> Grant:
        bill = dict(zip(FIELDS, (payee, number, amount_minor, currency, from_us, until_us), strict=True))
        if not all(isinstance(bill[f], str) and bill[f] for f in ("payee", "number", "currency")):
            raise BillRefused("payee, number and currency must be text")
        if not all(whole(bill[f]) for f in ("amount_minor", "from_us", "until_us")) or amount_minor == 0 or until_us <= from_us:
            raise BillRefused("the amount must be above zero and the dates in order, in whole numbers")
        loose = same_number(number)
        if not loose:
            raise BillRefused("the bill's number has no letter or digit")
        with self.lock:
            old = self.bills.get((payee, loose))
            if old is not None and not old["withdrawn"]:
                if all(old[f] == bill[f] for f in FIELDS if f != "number"):
                    return self.grant_of(old)
                raise BillRefused(f"bill {old['number']} of this payee is already entered, and differs. Withdraw it first")
            # a withdrawn one counts too: it may have been paid first
            alike = next((e for (p, n), e in self.bills.items() if e["amount_minor"] == amount_minor and e["currency"] == currency
                          and (p, n) != (payee, loose) and (n == loose or p == payee and abs(e["from_us"] - from_us) < ALIKE_US)), None)
            if alike is not None and not another:
                raise BillRefused(f"it looks like bill {alike['number']} of {alike['payee']}, for the same amount", person=True)
            root = self.root.body
            scope = {**root["scope"][self.rail], "payee_allowlist": [payee], RAILS[self.rail]: [currency]}
            body = {
                "grantor": root["grantee"], "grantee": self.agent, "parent": self.root.grant_hash, "rails": [self.rail], "scope": {self.rail: scope},
                "limits": {"notional_cap_minor": amount_minor, "per_action_cap_minor": amount_minor,
                           "velocity": {"max_actions": 1, "per_seconds": max(root["limits"]["velocity"]["per_seconds"], (until_us - from_us) // S + 1)}},
                "region_shares_minor": {self.region: amount_minor},
                "not_before_us": max(from_us, root["not_before_us"]), "expires_us": until_us,
                "nonce": "bill-" + leaf_hash({"payee": payee, "number": loose})}
            wide = widenings(body, root)
            if wide:
                raise BillRefused(f"the person's grant does not cover it: {', '.join(wide)}")
            grant = sign_grant(body, self.key)
            self._write({**bill, "withdrawn": False, "grant": body, "signature_hex": grant.signature.hex()})
            return grant

    @staticmethod
    def grant_of(e: Mapping[str, Any]) -> Grant:
        return Grant(e["grant"], bytes.fromhex(e["signature_hex"]))

    def standing(self, payee: str, number: str) -> Grant | None:
        e = self.bills.get((payee, same_number(number)))
        return None if e is None or e["withdrawn"] else self.grant_of(e)

    def withdrawn(self, payee: str, number: str) -> None:
        """To be called once the revocation of its grant was issued, never before."""
        with self.lock:
            self._write({**self.bills[payee, same_number(number)], "withdrawn": True})


class Publisher:
    """The authority hands grants and revocations to every decider."""

    def __init__(self, url: str, token: str) -> None:
        self.url, self.token = url.rstrip("/"), token

    def post(self, path: str, doc: Any) -> None:
        req = urllib.request.Request(self.url + path, json.dumps(doc).encode(), {"Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=5) as r:
            r.read()

    def grant(self, g: Grant) -> None:
        self.post("/v1/grants", {"body": g.body, "signature_hex": g.signature.hex()})


def serve(desk: Desk, out: Publisher, clerks: Mapping[str, str], people: Mapping[str, str], host: str, port: int) -> Server:
    class Handler(JsonHandler):
        def do_GET(self) -> None:
            self.answer(200 if self.path == "/healthz" else 404, {"ok": self.path == "/healthz"})

        def do_POST(self) -> None:
            try:
                doc = self.body()
            except ValueError:
                self.close_connection = True
                return self.answer(400, {"error": "invalid JSON body"})
            person = caller(self.headers, people)
            if person is None and caller(self.headers, clerks) is None:
                return self.answer(401, {"error": "a credential of the books is needed"})
            if not isinstance(doc, dict):
                return self.answer(400, {"error": "a bill is an object"})
            try:
                if self.path == "/v1/bills":
                    another = doc.pop("another", False)
                    if set(doc) != set(FIELDS) or type(another) is not bool:
                        return self.answer(400, {"error": f"a bill has {', '.join(FIELDS)}"})
                    if another and person is None:
                        return self.answer(403, {"error": "only a person can say that it is another bill"})
                    g = desk.enter(**doc, another=another)
                    out.grant(g)
                    return self.answer(201, {"grant": g.grant_hash})
                if self.path == "/v1/withdraw":
                    payee, number = doc.get("payee"), doc.get("number")
                    standing = desk.standing(payee, number) if isinstance(payee, str) and isinstance(number, str) else None
                    if standing is None:
                        return self.answer(404, {"error": "no such bill stands"})
                    out.post("/v1/revoke", {"grant": standing.grant_hash})
                    desk.withdrawn(str(payee), str(number))
                    return self.answer(200, {"withdrawn": standing.grant_hash})
            except BillRefused as e:
                return self.answer(409, {"error": str(e), "a_person_can_allow_it": e.person})
            except (OSError, urllib.error.URLError) as e:
                return self.answer(503, {"error": f"not published, ask again: {type(e).__name__}"})
            self.answer(404, {"error": "not found"})

    return Server((host, port), Handler)


def main() -> None:
    ap = argparse.ArgumentParser(description="Anumati bills desk")
    ap.add_argument("--root", type=Path, required=True, help="the person's grant to the desk, in a grants file")
    ap.add_argument("--agent", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--file", type=Path, required=True)
    ap.add_argument("--authority", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8098)
    a = ap.parse_args()
    clerks, people = tokens(os.environ.get("ANUMATI_CLERK_TOKENS", "")), tokens(os.environ.get("ANUMATI_PERSON_TOKENS", ""))
    given = [Grant(g["body"], bytes.fromhex(g["signature_hex"])) for g in json.loads(a.root.read_text())["grants"]]
    roots = [g for g in given if g.grantee.startswith("platform:")]
    if len(roots) != 1:
        raise SystemExit(f"{a.root} must hold one grant to a platform: desk")
    desk = Desk(roots[0], harness_private_key(roots[0].grantee), a.agent, a.region, a.file)  # a lab key, as everywhere here
    out = Publisher(a.authority, os.environ.get("ANUMATI_DESK_TOKEN", ""))
    print(f"{len(desk.bills)} bills, the person's grant runs out {datetime.datetime.fromtimestamp(roots[0].body['expires_us'] / S, datetime.UTC):%Y-%m-%d}", flush=True)
    serve(desk, out, clerks, people, a.host, a.port).serve_forever()


if __name__ == "__main__":
    main()
