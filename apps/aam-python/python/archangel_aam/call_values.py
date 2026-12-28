"""The values in a string of the assistant's own tool call (docs/aam-plugin.md §4.4), from the engine's verdict on it as a
document: only values. What the model wrote is no outside text, and a phrase cut out of a call would change what it did.
aam-core has a policy for that; the engine here takes a built-in one by its name, so where it cut something else too, the
values are read from the places its signals name (as `packages/aam/src/call-values.ts`). Places and categories, never a value."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import NamedTuple

from .engine import Action, EngineError, Verdict
from .members import _BUILT_IN, beyond_own, members, signal_category, term_category

_RANK = {category: i for i, category in enumerate(_BUILT_IN)}


class Found(NamedTuple):
    """A value's place in a text (characters), its category, and its members' beyond that."""

    start: int
    end: int
    category: str
    members: tuple[str, ...] = ()


def found_in(text: str, output: str, mapping: dict[str, str]) -> list[tuple[int, int, str]] | None:
    """Where in `text` the values of `mapping` stand (start, end, placeholder), in order; None when `output` isn't the text
    with only those replaced."""
    if not mapping:
        return [] if text == output else None
    found = []
    at = end = 0
    for m in re.finditer(f"(?:{'|'.join(sorted(mapping, key=len, reverse=True))})(?![0-9])", output):
        original = mapping[m.group()]
        start = at + m.start() - end
        if text[at:start] != output[end:m.start()] or not text.startswith(original, start):
            return None
        at, end = start + len(original), m.end()
        found.append((start, at, m.group()))
    return found if text[at:] == output[end:] else None


def values_in(verdict: Verdict, text: str, terms: Iterable[tuple[str, str]], hides: bool) -> tuple[Found, ...]:
    """The values that `verdict` on `text` (judged as a document with `terms`) hides, and nothing else it cut. `hides`:
    whether the document policy replaces values at all. Raises `EngineError` where there is none to go by."""
    if verdict.action is Action.REJECT or verdict.output_prompt is None:
        raise EngineError("no output for a tool call")
    if not hides:
        return ()
    terms = list(terms)
    mapping = verdict.obfuscation_map or {}
    found = found_in(text, verdict.output_prompt, mapping)
    if found is not None:
        more = beyond_own(verdict.members) if verdict.members is not None else members(text, verdict.signals, mapping, terms)
        return tuple(Found(a, b, p.rpartition("_")[0], more.get(p, ())) for a, b, p in found)
    data = text.encode("utf-8", "surrogatepass")
    spans: list[tuple[int, int, str]] = []
    for s in verdict.signals:
        if not s.name.startswith("sensitive.") or s.span is None:
            continue
        start = len(data[:s.span[0]].decode("utf-8", "replace"))
        value = data[s.span[0]:s.span[1]].decode("utf-8", "replace")
        term = next((category for typed, category in terms if typed in value), "")
        if value:
            spans.append((start, start + len(value), signal_category(s.name) or term_category(term)))
    # What the engine replaced without a signal of its own (a repeat), and an engine without places.
    for placeholder, value in mapping.items():
        for m in re.finditer(re.escape(value), text):
            if not any(a <= m.start() and m.end() <= b for a, b, _ in spans):
                spans.append((m.start(), m.end(), placeholder.rpartition("_")[0]))
    # Those that overlap or touch are one, named by the built-in kind that comes first.
    out: list[Found] = []
    for start, end, category in sorted(spans, key=lambda s: (s[0], -s[1])):
        if not out or start > out[-1].end:
            out.append(Found(start, end, category))
            continue
        last = out[-1]
        both = sorted({last.category, category, *last.members}, key=lambda c: (_RANK.get(c, 99), c))
        out[-1] = Found(last.start, max(last.end, end), both[0], tuple(sorted(both[1:])))
    return tuple(out)
