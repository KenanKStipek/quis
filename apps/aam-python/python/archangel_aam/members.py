"""The member categories of a map entry (docs/aam-plugin.md §4.5): overlapping sensitive matches are replaced as one
union, named by its highest-priority member, but a union is restored into tool-call arguments only if every member's
category allows it, and taint withholds it if any member is a SECRET. A local entry's members are the ones the engine
reports for its placeholder (`beyond_own`). Otherwise (a hosted entry, or an engine that reports none) they come from
the verdict that made the entry (`members`): the sensitive signals on its span, and the plugin's own custom terms whose
value occurs in its original. Category names only, never an original: held in memory beside the session's map, never
stored or sent."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from typing import Protocol

# The categories of gate-core's built-in detectors: every other category is a custom term's.
_BUILT_IN = ("SECRET", "EMAIL", "PHONE", "CARD", "IBAN", "SSN", "ACCOUNT", "ROUTING", "PASSPORT", "LICENSE", "TAXID",
             "DOB", "RECORD", "NATIONALID", "PERSON")
BUILT_IN_CATEGORIES = frozenset(_BUILT_IN)

# The member category of a custom term whose category can't be told here: a hosted one (`sensitive.custom_term` from
# the hosted gate: the account's term is the gate's), or a local one matched in another spelling than its value
# (full-width, split by an invisible: the engine matches the normalized text). It takes the most restrictive of every
# mode configured for a category that is not built-in and `restore.tool_calls`. Not a category name.
UNKNOWN_TERM = "?term"

_SIGNAL_CATEGORIES = {
    "sensitive.email": "EMAIL",
    "sensitive.phone": "PHONE",
    "sensitive.card": "CARD",
    "sensitive.iban": "IBAN",
    "sensitive.ssn": "SSN",
    "sensitive.bank_account": "ACCOUNT",
    "sensitive.routing_number": "ROUTING",
    "sensitive.passport": "PASSPORT",
    "sensitive.driver_license": "LICENSE",
    "sensitive.tax_id": "TAXID",
    "sensitive.date_of_birth": "DOB",
    "sensitive.medical_record": "RECORD",
    "sensitive.national_id": "NATIONALID",
    "sensitive.person": "PERSON",
}


class _Spanned(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def span(self) -> tuple[int, int] | None: ...


def beyond_own(reported: Mapping[str, Iterable[str]]) -> dict[str, tuple[str, ...]]:
    """The members the engine reports for each placeholder (every member's category, its own included) as a judgment
    keeps them: beyond the placeholder's own category, sorted, where it has any."""
    out: dict[str, tuple[str, ...]] = {}
    for placeholder, categories in reported.items():
        own = placeholder.rsplit("_", 1)[0]
        rest = tuple(sorted({c for c in categories if c != own}))
        if rest:
            out[placeholder] = rest
    return out


def signal_category(name: str) -> str | None:
    """A built-in sensitive signal's category (`sensitive.secret.openai_key` -> SECRET), else None."""
    if name == "sensitive.secret" or name.startswith("sensitive.secret."):
        return "SECRET"
    return _SIGNAL_CATEGORIES.get(name)


def term_category(category: str) -> str:
    """gate-core's `placeholder_category`: a custom term's category as its placeholders spell it."""
    out = "".join(c.upper() if re.fullmatch(r"[A-Za-z0-9_]", c) else "_" for c in category).rstrip("_")
    return out if re.match(r"[A-Z]", out) else "TERM"


# gate-core's `normalize::is_invisible` (Unicode 16), the characters the engine removes before it matches terms: every
# Default_Ignorable_Code_Point and every format character (Cf) other than the visible prepended concatenation marks.
_REMOVED_BEFORE_MATCHING = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164"
    "\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    "\U000e0000-\U000e0fff]")


def in_term_form(original: str) -> bool:
    """Whether `original` is already in the form gate-core matches custom terms in: NFKC leaves it unchanged and it holds
    no character the engine removes first. Elsewhere a term may have matched in another spelling than its value, so a
    term signal on it stays `UNKNOWN_TERM` beside the terms found by their values. (Interim: gate-core is to report each
    placeholder's member categories itself.)"""
    return _REMOVED_BEFORE_MATCHING.search(original) is None and unicodedata.is_normalized("NFKC", original)


# The member categories a span can carry, as bits: the built-ins', then `UNKNOWN_TERM`.
_SPAN_CATEGORIES = (*_BUILT_IN, UNKNOWN_TERM)
_BIT = {c: 1 << i for i, c in enumerate(_SPAN_CATEGORIES)}

# The span texts the "lies in the original" search compiles, in bytes, at most this many per byte of the judged text
# plus `_SPAN_TEXT_BASE`. Honest verdicts give disjoint union spans, well within it; past it (a hostile hosted answer's
# nested spans) every entry takes every category of a span no longer than its original, which only restricts more.
_SPAN_TEXT_PER_BYTE = 8
_SPAN_TEXT_BASE = 4096


class _Substrings:
    """An Aho-Corasick automaton over bytes, with no boundary rule: which of its patterns occur in a text, each reported
    once per `begin()`, in time linear in the text plus the patterns reported. `nodes`: the state each pattern ends at
    (the root for an empty one, which is never reported)."""

    __slots__ = ("_fail", "_first", "_next", "_out", "_search", "_seen", "nodes")

    def __init__(self, patterns: Iterable[bytes]) -> None:
        nxt: list[dict[int, int]] = [{}]
        ends = [False]
        nodes: list[int] = []
        for pattern in patterns:
            state = 0
            for byte in pattern:
                edges = nxt[state]
                child = edges.get(byte)
                if child is None:
                    child = edges[byte] = len(nxt)
                    nxt.append({})
                    ends.append(False)
                state = child
            if state:
                ends[state] = True
            nodes.append(state)
        fail = [0] * len(nxt)
        out = [-1] * len(nxt)  # the nearest state on each state's failure chain (itself excluded) where a pattern ends
        queue = list(nxt[0].values())
        for state in queue:  # breadth first; the list grows as it is read
            for byte, child in nxt[state].items():
                f = fail[state]
                while f and byte not in nxt[f]:
                    f = fail[f]
                f = nxt[f].get(byte, 0)
                fail[child] = f
                out[child] = f if ends[f] else out[f]
                queue.append(child)
        self._next, self._fail, self._out = nxt, fail, out
        # Each state's first state to report: itself where a pattern ends, else its output link.
        self._first = [k if ends[k] else out[k] for k in range(len(nxt))]
        self._seen = [0] * len(nxt)
        self._search = 0
        self.nodes = nodes

    def size(self) -> int:
        return len(self._next)

    def begin(self) -> None:
        """Start a search: each pattern's state is reported once until the next."""
        self._search += 1

    def scan(self, text: bytes, found: list[int]) -> None:
        """Append to `found` the end state of each pattern occurring in `text` (and not yet reported in this search). A
        state reported has had every state on its output chain reported too, so the walk stops at the first one seen."""
        nxt, fail, out, first, seen, search = self._next, self._fail, self._out, self._first, self._seen, self._search
        state = 0
        for byte in text:
            t = nxt[state].get(byte)
            while t is None:
                if not state:
                    t = 0
                    break
                state = fail[state]
                t = nxt[state].get(byte)
            state = t
            k = first[state]
            while k >= 0 and seen[k] != search:
                seen[k] = search
                found.append(k)
                k = out[k]


def members(text: str, signals: Sequence[_Spanned], mapping: Mapping[str, str], terms: Iterable[tuple[str, str]],
            hosted: bool = False) -> dict[str, tuple[str, ...]]:
    """The members of each entry of `mapping` (placeholder -> original) beyond its own category, where it has any, that
    `signals` found in `text` (the text the verdict judged; spans are UTF-8 byte offsets into it): every sensitive signal
    whose span holds the entry's original or lies inside it, and every (value, category) of `terms` whose value occurs
    in the original. `hosted`: the verdict is the hosted gate's, whose custom terms are its own.

    In time linear in the text, the originals and the terms (plus the members found), never by comparing every entry
    with every signal: one automaton over the originals and the span texts reads each category's merged spans
    (overlapping spans of one category joined: the span holds the original) and each original (the span lies in it), and
    one over the term values reads each original. Merging can only find more members than the spans one by one, which
    only restricts more."""
    if not mapping:
        return {}
    data = text.encode("utf-8", "surrogatepass")
    spans: list[tuple[int, int, int]] = []  # each category's spans (bit: _BIT)
    for s in signals:
        if not s.name.startswith("sensitive.") or s.span is None:
            continue
        category = UNKNOWN_TERM if s.name == "sensitive.custom_term" else signal_category(s.name)
        a, b = s.span
        if category is not None and 0 <= a < b <= len(data):
            spans.append((a, b, _BIT[category]))
    present = 0
    for _, _, bits in spans:
        present |= bits
    # The distinct originals, each with the span categories found for it.
    index: dict[str, int] = {}
    for typed in mapping.values():
        index.setdefault(typed, len(index))
    originals = [o.encode("utf-8", "surrogatepass") for o in index]
    found = [0] * len(originals)
    if present:
        # The span texts no longer than the longest original (only those can lie in one), within their budget (the
        # distinct spans' bytes); past it, every category of a span no longer than an original is its member.
        longest = max(map(len, originals))
        fits = [s for s in spans if s[1] - s[0] <= longest]
        texts: dict[bytes, int] = {}
        if sum(b - a for a, b in {(a, b) for a, b, _ in fits}) <= _SPAN_TEXT_PER_BYTE * len(data) + _SPAN_TEXT_BASE:
            for a, b, bits in fits:
                under = data[a:b]
                texts[under] = texts.get(under, 0) | bits
        else:
            shortest: dict[int, int] = {}
            for a, b, bits in fits:
                shortest[bits] = min(shortest.get(bits, b - a), b - a)
            for i, raw in enumerate(originals):
                for bits, length in shortest.items():
                    if length <= len(raw):
                        found[i] |= bits
        # One automaton over the originals and those span texts.
        automaton = _Substrings([*originals, *texts])
        text_bits = [0] * automaton.size()
        for node, bits in zip(automaton.nodes[len(originals):], texts.values()):
            text_bits[node] |= bits
        # The span holds the original: each category's merged spans, read by the automaton (an empty original lies in
        # every span).
        node_bits = [0] * automaton.size()
        hits: list[int] = []
        for bit in _BIT.values():
            own = sorted((a, b) for a, b, bits in spans if bits == bit)
            if not own:
                continue
            automaton.begin()
            start, end = own[0]
            for a, b in own[1:]:
                if a < end:
                    end = max(end, b)
                    continue
                automaton.scan(data[start:end], hits)
                start, end = a, b
            automaton.scan(data[start:end], hits)
            for node in hits:
                node_bits[node] |= bit
            hits.clear()
        # The span lies in the original: the span texts the automaton finds in each original.
        for i, (raw, node) in enumerate(zip(originals, automaton.nodes)):
            found[i] |= node_bits[node] if raw else present
            if texts:
                automaton.begin()
                automaton.scan(raw, hits)
                for k in hits:
                    found[i] |= text_bits[k]
                hits.clear()
    # The local terms whose value occurs in each original, by one automaton over the values.
    named: list[set[str]] = [set() for _ in originals]
    values = [(value.encode("utf-8", "surrogatepass"), term_category(category)) for value, category in terms if value]
    if values:
        automaton = _Substrings(v for v, _ in values)
        categories: dict[int, list[str]] = {}
        for node, (_, category) in zip(automaton.nodes, values):
            categories.setdefault(node, []).append(category)
        hits = []
        for i, raw in enumerate(originals):
            automaton.begin()
            automaton.scan(raw, hits)
            for node in hits:
                named[i].update(categories.get(node, ()))
            hits.clear()
    out: dict[str, tuple[str, ...]] = {}
    for placeholder, original in mapping.items():
        i = index[original]
        found_categories = {c for c, bit in _BIT.items() if found[i] & bit}
        # A local term found by its value is its category; a term signal no value explains (or the hosted gate's)
        # stays unknown, and so does one on an original the engine matched in another form: there another term may have
        # matched in another spelling than its value.
        if named[i]:
            found_categories |= named[i]
            if not hosted and in_term_form(original):
                found_categories.discard(UNKNOWN_TERM)
        found_categories.discard(placeholder.rsplit("_", 1)[0])
        if found_categories:
            out[placeholder] = tuple(sorted(found_categories))
    return out


def member_mode(category: str, tool_calls: str, categories: Mapping[str, str]) -> str:
    """The tool-call restore mode (`all` or `prose_only`) of a member category: its own (`categories`, else
    `tool_calls`); an unknown term's (`UNKNOWN_TERM`) is the most restrictive of every mode configured for a category
    that is not built-in and `tool_calls`: its category may be one not configured at all."""
    if category != UNKNOWN_TERM:
        return categories.get(category, tool_calls)
    modes = [tool_calls, *(mode for c, mode in categories.items() if c not in BUILT_IN_CATEGORIES)]
    return "prose_only" if "prose_only" in modes else "all"
