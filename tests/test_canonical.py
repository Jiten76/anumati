"""Canonical encoding and hashes: determinism, refusals, and the published vector."""

from __future__ import annotations

import pytest
from vectors import VECTOR_BODY

from anumati.canonical import EncodingError, canonical_bytes, leaf_hash, node_hash, principal_ref

VECTOR_LEAF = "f505db62180861a54debcd605ffd8066a7f0a219c272a2ff7a38e7fb39e8d3a9"
VECTOR_NODE = "2f65cc0c7abfdb0c535cb7f942d65ae1fb04c9a3ad3ea5a62057aa8ac934a93a"


def test_known_answer_vector_matches_the_published_doc() -> None:
    assert len(canonical_bytes(VECTOR_BODY)) == 1015
    assert leaf_hash(VECTOR_BODY) == VECTOR_LEAF
    assert node_hash("a" * 64, "b" * 64) == VECTOR_NODE


def test_key_order_does_not_change_the_bytes() -> None:
    reordered = dict(reversed(list(VECTOR_BODY.items())))
    assert canonical_bytes(reordered) == canonical_bytes(VECTOR_BODY)


def test_no_whitespace_and_ascii_only() -> None:
    b = canonical_bytes({"b": "café", "a": [1, 2]})
    assert b == b'{"a":[1,2],"b":"caf\\u00e9"}'


@pytest.mark.parametrize("bad", [1.5, 0.0, float("nan"), float("inf")])
def test_floats_are_refused(bad: float) -> None:
    with pytest.raises(EncodingError, match="floats"):
        canonical_bytes({"amount": bad})


def test_unsafe_integers_are_refused() -> None:
    canonical_bytes({"t": 2**53 - 1})
    with pytest.raises(EncodingError, match="2\\^53"):
        canonical_bytes({"t": 2**53})


def test_non_string_keys_are_refused() -> None:
    with pytest.raises(EncodingError, match="not a string"):
        canonical_bytes({1: "x"})


def test_leaf_and_node_are_domain_separated() -> None:
    # A leaf over the 64 raw bytes of two children must never equal the node over them.
    left, right = "a" * 64, "b" * 64
    assert leaf_hash(left + right) != node_hash(left, right)


def test_principal_ref_depends_on_salt_and_id() -> None:
    a = principal_ref(b"s1", "human:alice")
    assert a != principal_ref(b"s2", "human:alice")
    assert a != principal_ref(b"s1", "human:bob")
    assert len(a) == 64
