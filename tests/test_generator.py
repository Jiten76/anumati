"""The legitimate-traffic generator: seeded, byte-identical on replay, every edge tag exact."""

from __future__ import annotations

import json
from functools import lru_cache

from anumati.generator import EDGE_TAGS, build_corpus, decide_region, tightness


@lru_cache(maxsize=None)
def corpus(seed: int) -> bytes:
    return build_corpus(seed)


def test_generator_replay_is_byte_identical() -> None:
    assert build_corpus(7) == corpus(7)


def test_a_different_seed_gives_a_different_corpus() -> None:
    assert corpus(7) != corpus(8)


def test_header_labels_the_corpus_synthetic() -> None:
    header = json.loads(corpus(7).split(b"\n", 1)[0])
    assert header["label"] == "synthetic, generator seed 7"


def test_every_edge_tag_is_generated_and_exact() -> None:
    events = [json.loads(x) for x in corpus(7).splitlines()[1:]]
    tags = {t for e in events if e["type"] == "action" for t in e["tags"]}
    assert set(EDGE_TAGS) <= tags
    assert tightness(events) == []


def test_one_region_decides_with_no_false_deny(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "corpus.jsonl"
    path.write_bytes(corpus(7))
    receipts = [json.loads(r) for r in decide_region(str(path), "r12", None)]
    assert receipts and all(r["decision"] == "allow" for r in receipts)


def test_a_one_microsecond_tighter_skew_rule_denies_an_edge_action(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "corpus.jsonl"
    path.write_bytes(corpus(7))
    receipts = [json.loads(r) for r in decide_region(str(path), "r11", "skew-1us")]
    assert any(r["reason_code"] == "clock_skew" for r in receipts)
