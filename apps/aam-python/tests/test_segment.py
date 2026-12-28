"""archangel_aam.segment: which <source> blocks count as retrieved documents, and how Claude Code's
<system-reminder> blocks are split from what the user typed (docs/aam-plugin.md §5)."""

from __future__ import annotations

import random

import pytest

from archangel_aam import split_retrieved_sources, split_system_reminders
from archangel_aam.segment import DOCUMENT_SEGMENT as DOC
from archangel_aam.segment import USER_SEGMENT as USER

B1 = "<system-reminder>a</system-reminder>"
B2 = "<system-reminder>b\nc</system-reminder>"


def test_only_sources_inside_a_context_block_are_documents():
    text = ('### Task\n<context>\n<source id="1">alpha</source>\n<source id="2" name="b">beta</source>\n</context>\n'
            'and <source>typed</source> by the user')
    parts = split_retrieved_sources(text)
    assert [r for r, _ in parts] == ["user", "document", "user", "document", "user"]
    assert parts[1][1] == '<source id="1">alpha</source>' and parts[3][1] == '<source id="2" name="b">beta</source>'
    assert "<source>typed</source>" in parts[4][1]
    assert "".join(t for _, t in parts) == text


def test_no_context_no_documents():
    assert split_retrieved_sources("<source>x</source> hi") == [("user", "<source>x</source> hi")]
    assert split_retrieved_sources("") == []


def test_segments_always_concatenate_back():
    rng = random.Random(5)
    bits = ["<context>", "</context>", "<source>", '<source id="1">', "</source>", "x", " ", "\n"]
    for _ in range(500):
        text = "".join(rng.choice(bits) for _ in range(rng.randint(0, 20)))
        assert "".join(t for _, t in split_retrieved_sources(text)) == text


@pytest.mark.parametrize("text, parts", [
    # The whole leading run of complete blocks, with the whitespace after each, is one document.
    (f"{B1}\nhello", [(DOC, f"{B1}\n"), (USER, "hello")]),
    (f"{B1}\n\n{B2}\n  hello", [(DOC, f"{B1}\n\n{B2}\n  "), (USER, "hello")]),
    (f"{B1}{B2}", [(DOC, f"{B1}{B2}")]),
    (f"{B1} \n", [(DOC, f"{B1} \n")]),
    # Anything else is the user's text, whole.
    (f"\n{B1}hello", [(USER, f"\n{B1}hello")]),
    (f" {B1}", [(USER, f" {B1}")]),
    (f"hello {B1}", [(USER, f"hello {B1}")]),
    ("<system-reminder>never closed", [(USER, "<system-reminder>never closed")]),
    (f"{B1}\nhello {B2}", [(DOC, f"{B1}\n"), (USER, f"hello {B2}")]),
    ("", [(USER, "")]),
    # The run's whitespace is ASCII space, tab, CR and LF only (§5); anything else ends it.
    *((f"{B1}{ch}{B2}x", [(DOC, B1), (USER, f"{ch}{B2}x")]) for ch in ("\ufeff", "\x85", "\x1c", "\x0b", "\x0c")),
    (f"{B1} \t\r\n{B2}x", [(DOC, f"{B1} \t\r\n{B2}"), (USER, "x")]),
])
def test_system_reminders_split_by_the_rule(text, parts):
    assert split_system_reminders(text) == parts


def test_system_reminder_segments_always_concatenate_back():
    rng = random.Random(7)
    pieces = [B1, B2, "\n", " ", "hi", "<system-reminder>", "</system-reminder>", "\t", "\ufeff", "\x85", "\x1c"]
    for _ in range(2000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 6)))
        parts = split_system_reminders(text)
        assert "".join(p for _, p in parts) == text
        assert all(p for _, p in parts) or parts == [(USER, "")]
        assert [kind for kind, _ in parts] in ([USER], [DOC], [DOC, USER])
