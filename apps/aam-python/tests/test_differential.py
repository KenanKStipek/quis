"""Fuzz this package's scan, session and stream restorer against the conformance reference —
beyond the fixed vectors, same answers on random inputs."""

from __future__ import annotations

import importlib.util
import random
import sys

from archangel_aam import Session, StreamRestorer, restore_text, scan_replace
from conftest import CONFORMANCE

sys.dont_write_bytecode = True  # never leave a __pycache__ in the shared conformance/ directory
spec = importlib.util.spec_from_file_location("aam_reference", CONFORMANCE / "reference.py")
assert spec is not None and spec.loader is not None
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

ALPHABET = ["S", "E", "C", "R", "T", "_", "1", "2", "0", " ", "é", "x", ".", "-", "A", "a"]
WORDS = ["SECRET_1", "SECRET_10", "EMAIL_1", "A_1", "SECRET_2", "ab", "Ann", "(5) 0", "é"]


def random_text(rng, n):
    return "".join(rng.choice(WORDS) if rng.random() < 0.3 else rng.choice(ALPHABET) for _ in range(n))


def test_scan_and_stream_match_reference():
    rng = random.Random(1234)
    for _ in range(1500):
        mapping = {k: f"<{k.lower()}>" for k in rng.sample(WORDS, rng.randint(0, 4))}
        text = random_text(rng, rng.randint(0, 40))
        assert scan_replace(text, mapping) == ref.scan_replace(text, mapping)
        cuts = sorted(rng.sample(range(len(text) + 1), min(len(text) + 1, rng.randint(0, 4))))
        parts = [text[i:j] for i, j in zip([0, *cuts], [*cuts, len(text)])]
        mine, theirs = StreamRestorer(mapping), ref.StreamRestorer(mapping)
        streamed = "".join(mine.push(p) for p in parts) + mine.finish()
        assert streamed == "".join(theirs.push(p) for p in parts) + theirs.finish()
        assert restore_text(text, mapping) == ref.restore_text(text, mapping)
        # §4.5: for every chunking, streaming equals non-streaming restore — for any key, including keys
        # that start with a non-word character ("(5) 0").
        assert streamed == restore_text(text, mapping)


def test_stream_equals_restore_on_placeholder_dense_text_at_every_split():
    rng = random.Random(77)
    mapping = {"SECRET_1": "<one>", "SECRET_10": "<ten>", "SECRET_2": "x", "A_1": "", "EMAIL_12": "j@example.com",
               "(5) 0": "five", "-x": "dash", "é1": "e1"}
    for _ in range(300):
        text = "".join(rng.choice(["SECRET_1", "SECRET_10", "SECRET_", "1", "0", "_", "A_1", "EMAIL_12", "X", " ", "é",
                                   "(5) 0", "(5", "-x", "-", "é1"])
                       for _ in range(rng.randint(0, 12)))
        expected = restore_text(text, mapping)
        assert expected == ref.restore_text(text, mapping)
        for cut in range(len(text) + 1):  # every single split point
            r = StreamRestorer(mapping)
            assert r.push(text[:cut]) + r.push(text[cut:]) + r.finish() == expected
        r = StreamRestorer(mapping)  # and one character at a time
        assert "".join(r.push(c) for c in text) + r.finish() == expected


CATEGORIES = ["SECRET", "EMAIL", "API_KEY", "A"]
ORIGINALS = [f"orig-{i}" for i in range(14)]


def random_request(rng):
    """A per-request map as an engine would produce it — injective, numbered from 1 per category, often past
    _10 — and an output prompt that references some keys (in random order, repeated, glued to each other
    and to word characters) and leaves others unreferenced."""
    originals = rng.sample(ORIGINALS, rng.randint(1, 12))
    counters: dict[str, int] = {}
    request_map = {}
    for original in originals:
        category = rng.choice(CATEGORIES)
        counters[category] = counters.get(category, 0) + rng.choice([1, 1, 1, 9])  # gaps reach _10 and beyond
        request_map[f"{category}_{counters[category]}"] = original
    keys = list(request_map)
    pieces = []
    for _ in range(rng.randint(0, 10)):
        key = rng.choice(keys)
        glue = rng.choice([" ", " ", "", "X", "_", "1", ".", "\n"])  # "" glues SECRET_1SECRET_2; X/_/1 break boundaries
        pieces.append(key + glue)
    referenced_only = rng.random() < 0.2
    if referenced_only:
        pieces = [k + " " for k in keys]
    return "".join(pieces), request_map


def test_session_matches_reference():
    rng = random.Random(99)
    for _ in range(40):  # many sessions, so counters restart and grow differently
        mine, theirs = Session(), ref.Session()
        for _ in range(rng.randint(1, 25)):
            prompt, request_map = random_request(rng)
            assert mine.absorb(prompt, request_map) == theirs.absorb(prompt, request_map)
            assert mine.reverse_map == theirs.reverse_map and mine.forward_map == theirs.forward_map
            assert mine.counters == theirs.counters


def test_session_fuzz_reaches_the_hard_cases():
    """Guard against the fuzz going soft: unreferenced keys, _10+, glued tokens all occur."""
    rng = random.Random(99)
    unreferenced = glued = ten = 0
    for _ in range(400):
        prompt, request_map = random_request(rng)
        matched = set(ref.find_matches(prompt, request_map))
        unreferenced += any(k not in matched for k in request_map)
        glued += any(a + b in prompt for a in request_map for b in request_map)
        ten += any(int(k.rsplit("_", 1)[1]) >= 10 for k in request_map)
    assert unreferenced > 50 and glued > 50 and ten > 50
