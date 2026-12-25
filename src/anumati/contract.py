"""The gateway contract: what Anumati promises a gateway, as vectors from the real checker.

Run: PYTHONPATH=src python3 -m anumati.contract [--check]

The reference-stack gateway (a separate repository) builds Anumati's action from an
MCP tool call and acts on the verdict. Until now the two sides agreed through a
prose interface and messages between sessions, and nothing failed when one side
changed behaviour the other relied on. This file makes the shared surface
executable from Anumati's side:

* every case is run, in order, through the real ``check()`` and the durable
  decision log, including a restart of the region from its log;
* the result is written to ``contract/gateway-contract.json`` with its SHA-256 in
  ``contract/gateway-contract.sha256``;
* ``--check`` (``make contract``, part of ``make verify``) regenerates it and fails
  on any difference, so an Anumati change that alters what the gateway sees cannot
  land silently. The gateway pins the hash; a new hash means both sides look again.

The cases cover what the gateway is responsible for: the fields it builds, the
null grant, market scope, its clock, the policy version, and above all retries.
The retry rules (gateway interface section 9, "Proposed for money-moving calls", no
version assigned; proposed 2026-12-21, owner approval pending):

* one ``action_id`` per money-moving call for its whole life, derived from the
  authenticated principal and the agent's idempotency key (``derive_action_id``);
* a retry under the same id after its decision reached the log is ``replayed``,
  never a second allow, across a restart too;
* a retry under a new id is a new decision: Anumati cannot tell it from a new
  call, which is why the gateway must derive the id and never mint one;
* every decided id is final, deny included: after any deny, trying again needs a
  new key.

Everything here is synthetic (harness keys, a fixed clock).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from anumati.check import Policy, RegionState
from anumati.decisionlog import DecisionLog
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.harness import _receipt_body, load_frozen
from anumati.ids import ACTION_ID_CONTEXT, derive_action_id

SCHEMA = "anumati.gateway-contract/0"
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "contract" / "gateway-contract.json"
BASE_US = int(datetime(2026, 12, 21, 12, 0, tzinfo=UTC).timestamp()) * 1_000_000
REGION = "r01"
HUMAN, AGENT, OTHER_HUMAN = "human:gw-alice", "agent:gw-bot1", "human:gw-bob"


def _grants() -> tuple[Registry, list[dict[str, Any]]]:
    """Two grants, because dollars and USDC never share one limit (decision 0025): first the dollar one, then the USDC one."""
    reg = Registry()
    hk = harness_private_key(HUMAN)
    reg.add_key(HUMAN, hk.public_key())
    reg.add_key(AGENT, harness_private_key(AGENT).public_key())
    common = {
        "grantor": HUMAN, "grantee": AGENT, "parent": None,
        "limits": {"notional_cap_minor": 200_000, "per_action_cap_minor": 50_000, "velocity": {"max_actions": 50, "per_seconds": 3600}},
        "region_shares_minor": {REGION: 200_000}, "not_before_us": BASE_US - 3_600_000_000, "expires_us": BASE_US + 86_400_000_000,
    }
    dollars = {
        "rails": ["order", "ach"], "nonce": "gw-0",
        "scope": {
            "order": {"instrument_classes": ["us_equity", "event_contract"], "sides": ["buy", "sell"], "venues": ["sim"],
                      "market_caps_minor": {"MKT-A": 30_000}},
            "ach": {"directions": ["credit"], "counterparty_classes": ["own_linked_account"], "venues": ["ach-sim"]},
        },
    }
    usdc = {
        "rails": ["wallet_spend"], "nonce": "gw-1",
        "scope": {"wallet_spend": {"assets": ["USDC"], "payee_allowlist": ["0xpayee01"], "venues": ["x402-sim"]}},
    }
    signed = [sign_grant({**common, **b}, hk) for b in (dollars, usdc)]
    for g in signed:
        reg.add(g)
    return reg, [{"body": g.body, "signature_hex": g.signature.hex(), "grant_hash": g.grant_hash} for g in signed]


def _cases() -> list[dict[str, Any]]:
    """The ordered cases. ``key`` is the agent's idempotency key; ``at_s`` seconds after BASE."""
    equity = {"rail": "order", "venue": "sim", "instrument_class": "us_equity", "side": "buy", "quantity": 1, "currency": "USD", "amount_minor": 12_000}
    event = {"rail": "order", "venue": "sim", "instrument_class": "event_contract", "side": "buy", "quantity": 1, "currency": "USD", "market": "MKT-A", "amount_minor": 5_000}
    wallet = {"rail": "wallet_spend", "venue": "x402-sim", "currency": "USDC", "payee": "0xpayee01", "amount_minor": 2_500}
    ach = {"rail": "ach", "venue": "ach-sim", "currency": "USD", "direction": "credit", "payee_class": "own_linked_account", "amount_minor": 40_000}
    return [
        {"name": "allow_equity_order", "key": "k-001", "fields": equity,
         "rule": "A well-formed call inside the grant is allowed. The action is exactly what the gateway must build."},
        {"name": "allow_event_order_capped_market", "key": "k-002", "fields": event,
         "rule": "An event-contract order names a market every hop caps (decision 0005)."},
        {"name": "allow_wallet_spend", "key": "k-003", "fields": wallet, "rule": "Wallet spend to a listed payee."},
        {"name": "allow_ach_credit", "key": "k-004", "fields": ach, "rule": "ACH to the human's own linked account."},
        {"name": "deny_over_per_action_cap", "key": "k-005", "fields": {**equity, "amount_minor": 50_001},
         "rule": "check() judges amount_minor, never quantity (GW-11 shape)."},
        {"name": "deny_null_grant", "key": "k-006", "fields": equity, "grant": None,
         "rule": "No grant presented: the gateway sends grant null, never omits the field (GW-13 shape)."},
        {"name": "deny_market_not_capped", "key": "k-007", "fields": {**event, "market": "MKT-Z"},
         "rule": "A market no hop caps is scope_not_granted, before the per-action cap (GW-14 shape)."},
        {"name": "deny_event_order_without_market", "key": "k-008", "fields": {k: v for k, v in event.items() if k != "market"},
         "rule": "An event-contract order must name a market."},
        {"name": "deny_wrong_principal_account", "key": "k-009", "fields": equity, "principal_account": OTHER_HUMAN,
         "rule": "principal_account must be the chain's root human; a wrong value is denied, not trusted."},
        {"name": "deny_clock_skew", "key": "k-010", "fields": equity, "client_skew_ms": 600,
         "rule": "client_ts is the gateway's receive time; more than 500 ms from the region clock is denied."},
        {"name": "deny_policy_version", "key": "k-011", "fields": equity, "policy_version": "p2",
         "rule": "policy_version is p1 today."},
        {"name": "retry_same_key_after_allow", "key": "k-001", "fields": equity,
         "rule": "A retry reuses its action_id; one that already reached the log is replayed, never a second allow."},
        {"name": "retry_same_key_after_deny", "key": "k-005", "fields": {**equity, "amount_minor": 10_000},
         "rule": "Every decided id is final, deny included: a corrected call needs a new key."},
        {"name": "new_key_same_intent_is_a_new_decision", "key": "k-001-again", "fields": equity,
         "rule": "Anumati cannot tell a retry under a new id from a new call: this allows again. The gateway must derive ids from the key, never mint them."},
        {"name": "lost_answer_then_restart", "key": "k-012", "fields": wallet,
         "rule": "Decided and flushed; the answer is then lost (simulated: the region restarts from its log before the gateway reads it)."},
        {"name": "new_call_after_restart_before_feed", "key": "k-013", "fields": wallet, "before_feed": True,
         "rule": "A restarted region denies stale_revocation_view until its revocation feed catches up. That deny is final for this id."},
        {"name": "retry_lost_answer_after_restart", "key": "k-012", "fields": wallet,
         "rule": "The retry of the lost answer, after the restart and the feed: replayed. Treat as outcome unknown, do not forward."},
    ]


def build() -> dict[str, Any]:
    policy_doc, _ = load_frozen()
    policy = Policy.from_frozen(policy_doc)
    reg, grants = _grants()
    holds = {rail: g["grant_hash"] for g in grants for rail in g["body"]["rails"]}

    def receipt_of(a: Any, res: Any, t: int, st: RegionState) -> dict[str, Any]:
        return _receipt_body(a, res, t, st, policy_doc)

    def fresh() -> RegionState:
        return RegionState(region=REGION, policy_versions={policy_doc["policy_version"]}, revocation_watermark_us=-1)

    out_cases = []
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / f"{REGION}.log"
        state = fresh()
        log, _ = DecisionLog.open(path, state, reg, level="os")
        for i, c in enumerate(_cases(), start=1):
            now = BASE_US + i * 1_000_000
            if c["name"] == "new_call_after_restart_before_feed":
                log.close()  # the region process dies; a new one recovers from the log
                state = fresh()
                log, rep = DecisionLog.open(path, state, reg, level="os")
                c = {**c, "rule": c["rule"] + f" Recovered {rep.records} records from the log."}
            if not c.get("before_feed"):
                state.revocation_watermark_us = now  # the revocation feed is current
            action = {"action_id": derive_action_id(AGENT, c["key"]), "by": AGENT, "grant": c.get("grant", holds[c["fields"]["rail"]]),
                      "principal_account": c.get("principal_account", HUMAN), "policy_version": c.get("policy_version", "p1"),
                      "client_ts_us": now + c.get("client_skew_ms", 0) * 1000, **c["fields"]}
            receipt = log.decide([(action, now)], state, reg, policy, receipt_of)[0]
            out_cases.append({"step": i, "name": c["name"], "rule": c["rule"], "idempotency_key": c["key"], "region_clock_us": now,
                              "action": action, "expect": {"decision": receipt["decision"], "reason_code": receipt["reason_code"]},
                              "receipt": receipt})
        log.close()
    vectors = [{"principal": p, "key": k, "action_id": derive_action_id(p, k)}
               for p, k in [(AGENT, "k-001"), ("agent:gw-bot2", "k-001"), (AGENT, "klé-一"),
                           (AGENT, "k-\U0001F600")]]  # outside the BMP: the canonical form escapes it as the surrogate pair 😀
    return {
        "schema": SCHEMA,
        "about": "What Anumati promises a gateway, generated from the real check() and durable log. Synthetic keys and clock.",
        "interface": "reference-stack docs/gateway-interface.md: section 2 as built (v0.2.2 on that side); the retry rules are its section 9, proposed for money-moving calls, no version assigned, owner approval pending on both sides",
        "policy_ref": out_cases[0]["receipt"]["policy_ref"],
        "region": REGION,
        "fields": {"region": "selects which region's decider receives the call (one decider per region); it is not a field of the action",
                   "client_ts_us": "integer microseconds, the gateway's receive time on the region clock; the field name is client_ts_us",
                   "grant": "the leaf grant hash, or null when the agent presents none; never omitted. The agent here holds one grant for each currency, so the gateway presents the one that covers the call"},
        "action_id": {"rule": "SHA-256 over the context bytes, then the canonical JSON of {key, principal}; 64 lowercase hex. "
                              "principal is the authenticated agent principal; key is the agent's idempotency key. "
                              "A money-moving call with no key is blocked by the gateway before check().",
                      "context_hex": ACTION_ID_CONTEXT.hex(), "vectors": vectors},
        "grants": grants,
        "cases": out_cases,
        "not_covered_here": [
            "gateway-side blocks before check() (unknown tool, invalid arguments, egress, missing key): the gateway's own vocabulary",
            "timeouts: a check() call that does not answer in time is blocked by the gateway; no Anumati vector can show it",
            "latency: the durable commit budget is published in docs/benchmarks.md, not pinned here",
        ],
    }


def render(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=False) + "\n").encode()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if the committed contract differs from a fresh build")
    args = ap.parse_args(argv)
    data = render(build())
    digest = hashlib.sha256(data).hexdigest()
    sha_file = OUT.with_suffix(".sha256")
    if args.check:
        on_disk = OUT.read_bytes() if OUT.exists() else b""
        pinned = sha_file.read_text().split()[0] if sha_file.exists() else ""
        problems = []
        if on_disk != data:
            problems.append("contract/gateway-contract.json differs from what the checker produces now")
        if pinned != hashlib.sha256(on_disk).hexdigest():
            problems.append("contract/gateway-contract.sha256 does not match the committed contract")
        n = len(json.loads(data)["cases"])
        print(f"gateway contract: {n} cases, sha256 {digest} -> {'PASS' if not problems else 'FAIL: ' + '; '.join(problems)}")
        return 1 if problems else 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(data)
    sha_file.write_text(f"{digest}  gateway-contract.json\n")
    print(f"wrote {OUT.relative_to(ROOT)}, sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
