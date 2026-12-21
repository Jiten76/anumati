"""Grant signatures and chain walking."""

from __future__ import annotations

import copy

from anumati.canonical import leaf_hash
from anumati.grants import Grant, Registry, harness_private_key, sign_grant, signature_ok

BODY = {
    "grantor": "human:alice", "grantee": "agent:bot1", "parent": None, "rails": ["order"],
    "scope": {"order": {"venues": ["sim"]}},
    "limits": {"notional_cap_minor": 1, "per_action_cap_minor": 1, "velocity": {"max_actions": 1, "per_seconds": 1}},
    "region_shares_minor": {"r01": 1}, "not_before_us": 0, "expires_us": 1, "nonce": "n",
}


def test_signature_verifies_only_for_the_exact_body_and_key() -> None:
    key = harness_private_key("human:alice")
    g = sign_grant(BODY, key)
    assert signature_ok(g, key.public_key())
    assert not signature_ok(g, harness_private_key("human:mallory").public_key())
    assert not signature_ok(g, None)
    edited = copy.deepcopy(BODY)
    edited["limits"]["notional_cap_minor"] = 2
    assert not signature_ok(Grant(body=edited, signature=g.signature), key.public_key())


def test_harness_keys_are_deterministic() -> None:
    a = harness_private_key("human:alice").public_key().public_bytes_raw()
    assert a == harness_private_key("human:alice").public_key().public_bytes_raw()
    assert a != harness_private_key("human:bob").public_key().public_bytes_raw()


def test_editing_a_grant_changes_its_id() -> None:
    key = harness_private_key("human:alice")
    edited = {**BODY, "nonce": "n2"}
    assert sign_grant(BODY, key).grant_hash != sign_grant(edited, key).grant_hash


def test_chain_walk_detects_missing_parent_and_loops() -> None:
    reg = Registry()
    key = harness_private_key("human:alice")
    root = reg.add(sign_grant(BODY, key))
    child = reg.add(sign_grant({**BODY, "parent": root, "nonce": "c"}, key))
    chain, ok = reg.chain(child)
    assert ok and [g.grant_hash for g in chain] == [root, child]
    orphan = reg.add(sign_grant({**BODY, "parent": "f" * 64, "nonce": "o"}, key))
    chain, ok = reg.chain(orphan)
    assert not ok and len(chain) == 1
    # A loop: a grant whose parent is itself (by id) cannot be built honestly, so plant one.
    looped = Grant(body={**BODY, "nonce": "l"}, signature=b"")
    reg.grants["e" * 64] = Grant(body={**BODY, "parent": "e" * 64, "nonce": "l"}, signature=b"")
    chain, ok = reg.chain("e" * 64)
    assert not ok
    del looped


def test_grant_owns_its_body() -> None:
    # The identity hash is computed once, so the grant must not share the caller's dict.
    body = dict(BODY, nonce="own")
    g = Grant(body=body, signature=b"")
    h = g.grant_hash
    body["nonce"] = "changed"
    assert g.body["nonce"] == "own" and g.grant_hash == h == leaf_hash(dict(g.body))
