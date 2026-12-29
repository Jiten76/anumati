"""Was the history changed, and was every yes one that the person allowed? (decision 0030)

Run by somebody other than the operator, with the person's keys and grants as the person gave them:

    PYTHONPATH=src python3 -m anumati.outside_audit --region r01 --log r01.log --withdrawals revocations.jsonl \\
        --policy policy.json --grants DIR [--handed-out revocations.jsonl.grants] [--held held.jsonl] \\
        --authority-key HEX --notary n1=http://a:8099=HEX --notary ... --need 2

It may run while payments go on: the notaries are asked first and the files are read after, so an
honest file holds at least what the notaries saw. If the files are copied to the auditor's machine,
keep that order: ``--ask-first FILE`` stores the notaries' answers, then have the files copied, then
run it with ``--answers FILE``.

The log and the withdrawals come from the operator and are not believed:

* **The notaries.** Asked directly, never through the operator. The marks of the files must be the
  ones they saw, no record may be missing, and at least ``--need`` of them must have seen each record
  within ``--late-s`` of its own date. Younger records may still be on their way: they are no
  failure, and ``not_seen_yet`` says how many there are. Run it again later to have them judged.
* **The rules.** Every yes is judged again, in order, with the grants, the withdrawals and what had
  been spent. The receipt must be the one that comes out.
* **Withdrawals.** Each is signed and numbered. ``--held`` are the records the person was handed when
  they withdrew; they must be in the file.
* **Keys** that anyone can derive are named, unless ``--lab``.

It does not compare with the bank: :mod:`anumati.payment_audit` does. Run both. What neither can
find is in ``docs/decisions/0030-a-dishonest-operator.md``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from anumati.check import Policy, RegionState, check
from anumati.decider import load_grants
from anumati.decisionlog import LogCorrupt, apply_receipt, mark_after, payload_of, read_frames
from anumati.grants import Registry
from anumati.harness import _receipt_body
from anumati.keys import anyone_has, public
from anumati.notary import FRESH, PAGE, SCHEMA, genuine
from anumati.payment_audit import add_handed_out
from anumati.receipt import verify_leaf
from anumati.revocation import AUTHORITY, record_ok

LATE_S = 300
AHEAD_US = 5_000_000  # clocks differ
S = 1_000_000
DERIVED = ("receipt_id", "leaf_hash", "root_ref")


@dataclass(frozen=True)
class Outside:
    """One notary as the auditor knows it. ``ask(log, after, nonce)`` reaches it."""

    name: str
    key: Ed25519PublicKey
    ask: Callable[[str, int, str], Mapping[str, Any]]


def over_http(url: str) -> Callable[[str, int, str], Mapping[str, Any]]:
    def ask(log: str, after: int, nonce: str) -> Mapping[str, Any]:
        with urllib.request.urlopen(f"{url.rstrip('/')}/v1/statements?" + urllib.parse.urlencode({"log": log, "after": after, "nonce": nonce}), timeout=30) as r:
            out: Mapping[str, Any] = json.load(r)
            return out
    return ask


Said = tuple[list[dict[str, Any]], str | None]


def statements(n: Outside, log: str) -> Said:
    """Everything this notary says about a log, or why it cannot be used."""
    nonce = secrets.token_hex(16)
    said: list[dict[str, Any]] = []
    try:
        while True:
            got = n.ask(log, len(said), nonce)
            said += got["statements"]
            if len(got["statements"]) < PAGE:
                break
        now = got["now"]
        if not genuine(now, n.key) or (now["body"]["schema"], now["body"]["log"], now["body"]["nonce"]) != (FRESH, log, nonce):
            return [], "its answer is not fresh, or not its own"
        if not all(genuine(s, n.key) and s["body"]["schema"] == SCHEMA and s["body"]["log"] == log for s in said):
            return [], "a statement is not signed by it"
        bodies = [s["body"] for s in said]
        if (now["body"]["length"], now["body"]["mark"]) != ((bodies[-1]["length"], bodies[-1]["mark"]) if bodies else (0, "")):
            return [], "statements were left out"
        return bodies, None
    except Exception as e:
        return [], f"no answer: {type(e).__name__}: {e}"


def seen_outside(log: str, digests: list[bytes], dates_us: list[int], notaries: list[Outside], need: int, late_s: int, now_us: int | None = None,
                 asked: Callable[[Outside, str], Said] = statements, not_yet: dict[str, int] | None = None) -> list[str]:
    """Compare a file with what the notaries saw. ``dates_us`` is each record's own date.
    ``not_yet`` takes the number of records that are only excused because they are young."""
    out: list[str] = []
    marks = [""]
    for d in digests:
        marks.append(mark_after(marks[-1], d))
    times = [0] * len(digests)  # how many notaries saw each record in time
    for n in notaries:
        said, why = asked(n, log)
        if why:
            out.append(f"{log}: notary {n.name} cannot be used: {why}")
            continue
        at = 0
        for s in said:
            if s["length"] > len(digests):
                out.append(f"{log}: notary {n.name} saw {said[-1]['length']} records, {len(digests)} were handed over")
                break
            if s["mark"] != marks[s["length"]]:
                out.append(f"{log}: changed: records up to {s['length']} are not the ones notary {n.name} saw")
                break
            for i in range(at, s["length"]):
                times[i] += dates_us[i] - AHEAD_US <= s["seen_at_us"] <= dates_us[i] + late_s * S
            at = s["length"]
    short = [i for i, k in enumerate(times) if k < need]
    if now_us is not None:  # a record of the last moments may still be on its way
        late = [i for i in short if dates_us[i] < now_us - late_s * S]
        if not_yet is not None:
            not_yet[log] = len(short) - len(late)
        short = late
    if short:
        out.append(f"{log}: {len(short)} records were not seen by {need} notaries within {late_s} s of their own date, the first is record {short[0] + 1}")
    return out


def withdrawals(lines: list[bytes], key: Ed25519PublicKey, held: Iterable[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    records: list[dict[str, Any]] = []
    out: list[str] = []
    for i, line in enumerate(lines, 1):
        rec = json.loads(line)
        if not record_ok(rec, key) or rec["body"]["seq"] != i or records and rec["body"]["issued_at_us"] <= records[-1]["issued_at_us"]:
            return records, [f"withdrawals: record {i} is not one that the authority signed in this place"]
        records.append(rec["body"])
    for h in held:
        if not record_ok(h, key):
            out.append("withdrawals: a record that the person holds is not signed by this authority")
        elif h["body"] not in records[h["body"]["seq"] - 1:h["body"]["seq"]]:
            out.append(f"withdrawals: the person holds the withdrawal of {h['body']['grant'][:16]}, and it is not in the file")
    return records, out


def judged_again(receipts: list[dict[str, Any]], region: str, reg: Registry, revoked: list[dict[str, Any]], policy_doc: Mapping[str, Any]) -> list[str]:
    """Is every yes the one that the rules give at that place in the history?"""
    out: list[str] = []
    policy, doc = Policy.from_frozen(dict(policy_doc)), {**policy_doc, "clock_source": "system-utc"}
    state = RegionState(region=region, policy_versions={policy.version}, revocation_watermark_us=-1)
    issued, heard = {r["issued_at_us"] for r in revoked}, [r for r in revoked if r["kind"] == "revoke"]
    for i, r in enumerate(receipts, 1):
        about = f"decision {i}"
        if verify_leaf(r) or r["region"] != region:
            return [*out, f"{about}: not a sealed receipt of {region}; nothing after it was judged"]
        if r["decision"] == "allow":
            a, at, mark = r["action"], r["decided_at"]["t_us"], r["revocation_watermark_us"]
            chain = r["delegation_chain"]
            root = reg.grants.get(chain[0]) if chain else None
            leaf = reg.grants.get(chain[-1]) if chain else None
            if root is None or leaf is None:
                return [*out, f"{about}: a yes under a permission that is not in the files given; nothing after it was judged"]
            if mark not in issued:
                out.append(f"{about}: it says it had heard the authority up to a moment at which the authority said nothing")
            state.revocation_watermark_us = mark
            state.revocations = {}
            for w in heard:
                if w["issued_at_us"] <= mark:
                    state.revocations.setdefault(w["grant"], w["issued_at_us"])
            call = {**a, "by": leaf.grantee, "grant": chain[-1], "principal_account": root.grantor, "client_ts_us": at, "policy_version": policy.version}
            try:
                now = check(call, at, state, reg, policy)
                if not now.allowed:
                    out.append(f"{about}: a yes to {a['amount_minor']} for {a.get('payee')}, and the rules say {now.reason.value} ({now.detail})")
                else:
                    want = json.loads(json.dumps(_receipt_body(call, now, at, state, doc)))
                    differ = sorted(k for k in want if want[k] != r[k] and k != "check_version")
                    if differ or set(r) - set(want) - set(DERIVED):
                        out.append(f"{about}: its receipt is not the one that the rules give: {', '.join(differ)}")
            except ValueError as e:
                out.append(f"{about}: a yes to a call that is not a payment: {e}")
        try:
            apply_receipt(r, state, reg)
        except LogCorrupt as e:
            return [*out, f"{about}: {e}"]
    return out


def outside_audit(region: str, log: bytes, withdrawal_lines: list[bytes], reg: Registry, policy_doc: Mapping[str, Any], authority_key: Ed25519PublicKey, notaries: list[Outside],
                  need: int = 2, late_s: int = LATE_S, held: Iterable[Mapping[str, Any]] = (), lab: bool = False, now_us: int | None = None,
                  asked: Callable[[Outside, str], Said] = statements) -> dict[str, Any]:
    """``asked`` gives what a notary said of a log. If the log still grows, it must have been asked before the log was read."""
    if need < 1 or len({n.key.public_bytes_raw() for n in notaries}) != len(notaries) or need <= len(notaries) / 2:
        raise ValueError("more than half of the notaries are needed, each with a key of its own")
    out: list[str] = []
    if not lab:
        out += [f"keys: anyone can sign as {p}: it is the lab key" for p, k in sorted(reg.keys.items()) if p[:6] != "agent:" and anyone_has(p, k)]
        out += ["keys: anyone can sign as the revocation authority: it is the lab key"] if anyone_has(AUTHORITY, authority_key) else []
    try:
        docs, good, torn = read_frames(log)
    except LogCorrupt as e:
        return {"failures": [*out, f"{region}: {e}"], "pass": False}
    not_yet = {region: 0, "withdrawals": 0}
    receipts = [d["receipt"] for d in docs]
    if [d["seq"] for d in docs] != list(range(1, len(docs) + 1)):
        out.append(f"{region}: the records are not numbered in order")
    if torn:
        out.append(f"{region}: {len(log) - good} bytes at the end are no whole record")
    out += seen_outside(region, [hashlib.sha256(payload_of(d["seq"], d["receipt"])).digest() for d in docs], [r["decided_at"]["t_us"] for r in receipts],
                        notaries, need, late_s, now_us, asked, not_yet)
    records, wrong = withdrawals(withdrawal_lines, authority_key, held)
    out += wrong
    out += seen_outside("withdrawals", [hashlib.sha256(x).digest() for x in withdrawal_lines[:len(records)]], [r["issued_at_us"] for r in records], notaries, need, late_s, now_us, asked, not_yet)
    out += judged_again(receipts, region, reg, records, policy_doc)
    return {"decisions": len(receipts), "allowed": sum(r["decision"] == "allow" for r in receipts), "withdrawal_records": len(records), "not_seen_yet": not_yet,
            "notaries": [n.name for n in notaries], "failures": out, "pass": not out}


def settled(path: Path) -> bytes:
    """The log as it is. One that ends in half a record is read again: it may just be growing."""
    for _ in range(20):
        data = path.read_bytes()
        try:
            if not read_frames(data)[2]:
                break
        except LogCorrupt:
            break  # for the audit to name
        time.sleep(0.1)
    return data


def main(argv: list[str] | None = None) -> int:
    from anumati.authority import now_us
    ap = argparse.ArgumentParser(description="Was the history changed, and was every yes allowed?")
    ap.add_argument("--region", required=True)
    for name in ("log", "withdrawals", "policy", "grants"):
        ap.add_argument(f"--{name}", type=Path)
    ap.add_argument("--handed-out", type=Path)
    ap.add_argument("--held", type=Path)
    ap.add_argument("--authority-key")
    ap.add_argument("--notary", action="append", required=True, help="name=URL=public key")
    ap.add_argument("--need", type=int, default=2)
    ap.add_argument("--late-s", type=int, default=LATE_S)
    ap.add_argument("--lab", action="store_true", help="accept the lab keys that anyone can derive")
    ap.add_argument("--ask-first", type=Path, metavar="FILE", help="only store what the notaries say; have the files copied after that")
    ap.add_argument("--answers", type=Path, metavar="FILE", help="what --ask-first stored, instead of asking now")
    a = ap.parse_args(argv)
    if not a.ask_first and None in (a.log, a.withdrawals, a.policy, a.grants, a.authority_key):
        ap.error("--log, --withdrawals, --policy, --grants and --authority-key are needed")
    known = []
    for text in a.notary:
        name, _, rest = text.partition("=")
        url, _, key = rest.rpartition("=")
        known.append(Outside(name, public(key), over_http(url)))
    if a.answers:
        said = json.loads(a.answers.read_text())
    else:  # before any file is read: they may go on growing
        said = {n.name: {log: statements(n, log) for log in (a.region, "withdrawals")} for n in known}
    if a.ask_first:
        with open(a.ask_first, "x") as f:
            json.dump(said, f)
        return 0

    def asked(n: Outside, log: str) -> Said:
        bodies, why = said.get(n.name, {}).get(log, ([], "it was not asked"))
        return bodies, why

    held = [json.loads(x) for x in a.held.read_text().splitlines()] if a.held else []
    # the log first: a withdrawal that a decision had heard of is on disk before the decision
    now, log = now_us(), settled(a.log)
    raw = a.withdrawals.read_bytes()
    lines = raw[:raw.rfind(b"\n") + 1].splitlines()
    # and the grants handed out last: one that a decision used is on disk before the decision
    reg = load_grants(a.grants)
    if a.handed_out:
        add_handed_out(reg, a.handed_out.read_text().splitlines())
    got = outside_audit(a.region, log, lines, reg, json.loads(a.policy.read_text()), public(a.authority_key), known, a.need, a.late_s, held, a.lab, now, asked)
    print(json.dumps(got, indent=2))
    return 0 if got["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
