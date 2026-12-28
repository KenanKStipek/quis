"""The AAM scan (docs/aam-plugin.md §4.2): one algorithm for restore, forward mapping
and session renaming. A port of `conformance/aam/reference.py`; the vectors in
`conformance/aam/` keep this and the Rust/TypeScript implementations identical.

Single left-to-right pass over Unicode scalar values; output is never re-scanned. At each
position keys are tried longest first (ties in plain string order). The boundary rule: a key
that starts (ends) with a word character must not be preceded (followed) by one in the raw
input, but for the end of an escape (`\\nEMAIL_1`) and Markdown's emphasis (`_EMAIL_1_`): `begins_word`
and `ends_word` (words.py) are the whole rule, for the scan, the stream's restorer and what a session
reserves alike. A word character is the engine's (gate-core `is_word_char`, conformance/aam/word_chars.json):
`_` and every letter or digit of a script written with spaces, accented ones included; scripts
written without spaces (CJK, kana, Hangul, Thai, ...) have no boundary.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

from .words import begins_word, ends_word, is_word, word_run_re, words_of_run

__all__ = ["is_word", "word_run_re"]  # of words.py, for those who read the rule here

PLACEHOLDER_RE = re.compile(r"^([A-Z][A-Z0-9_]*)_([1-9][0-9]*)$")

def ordered_keys(dictionary: Mapping[str, str]) -> list[str]:
    """Longest key first; ties broken by plain string order (determinism)."""
    return sorted((k for k in dictionary if k), key=lambda k: (-len(k), k))


def match_at(text: str, pos: int, keys: list[str], at_end_is_boundary: bool = True) -> str | None:
    """The key matching at `pos`, or None. What stands before `pos` in `text` is the raw input. With
    `at_end_is_boundary=False` the end of `text` does not confirm a right word boundary (streaming: the next character is
    unknown)."""
    begins: bool | None = None
    for key in keys:
        if not text.startswith(key, pos):
            continue
        if is_word(key[0]):
            if begins is None:
                begins = begins_word(text, pos)
            if not begins:
                continue
        if is_word(key[-1]) and not ends_word(text, pos + len(key), at_end_is_boundary):
            continue
        return key
    return None


def _edges_ok(text: str, start: int, end: int) -> bool:
    """A word may begin and end at the word-character edges of `text[start:end]`."""
    return (not is_word(text[start]) or begins_word(text, start)) and (not is_word(text[end - 1]) or ends_word(text, end))


class _Automaton:
    """An Aho-Corasick automaton over code points: every occurrence of every key in one pass."""

    __slots__ = ("_fail", "_key", "_next", "_out")

    def __init__(self, keys: list[str]) -> None:
        nxt: list[dict[str, int]] = [{}]
        fail = [0]
        key: list[str | None] = [None]  # the key ending at each state
        out = [-1]  # the nearest state on each state's failure chain (itself excluded) where a key ends
        for k in keys:
            state = 0
            for ch in k:
                child = nxt[state].get(ch)
                if child is None:
                    child = len(nxt)
                    nxt.append({})
                    fail.append(0)
                    key.append(None)
                    out.append(-1)
                    nxt[state][ch] = child
                state = child
            key[state] = k
        queue = list(nxt[0].values())
        for state in queue:  # breadth first; the list grows as it is read
            for ch, child in nxt[state].items():
                f = fail[state]
                while f and ch not in nxt[f]:
                    f = fail[f]
                f = nxt[f].get(ch, 0)
                fail[child] = f
                out[child] = f if key[f] is not None else out[f]
                queue.append(child)
        self._next, self._fail, self._key, self._out = nxt, fail, key, out

    def longest_at(self, text: str) -> dict[int, str]:
        """At each start, the longest key occurring there whose edges pass the boundary rule."""
        nxt, fail, key, out = self._next, self._fail, self._key, self._out
        best: dict[int, str] = {}
        root = nxt[0]
        state = 0
        for i, ch in enumerate(text):
            if not state:
                state = root.get(ch, 0)
                if not state:
                    continue
            else:
                while state and ch not in nxt[state]:
                    state = fail[state]
                state = nxt[state].get(ch, 0)
            k = state if key[state] is not None else out[state]
            while k != -1:
                found = key[k]
                assert found is not None
                start = i + 1 - len(found)
                if _edges_ok(text, start, i + 1):
                    had = best.get(start)
                    if had is None or len(had) < len(found):
                        best[start] = found
                k = out[k]
        return best


class Keys:
    """A dictionary's keys compiled for the scan, to reuse for many texts: every key in one automaton (built at the
    first scan), never compared where it could start, which is quadratic for a long periodic key (a 20 KB email of
    `abab...` over its prefix repeated) and costs seconds for many keys sharing a long prefix. May hold originals:
    never shown."""

    __slots__ = ("_automaton", "_keys")

    def __init__(self, keys: Iterable[str]) -> None:
        self._keys = sorted({k for k in keys if k}, key=lambda k: (-len(k), k))
        self._automaton: _Automaton | None = None

    def __repr__(self) -> str:
        return "Keys(...)"

    def matches(self, text: str) -> list[tuple[int, str]]:
        """Every match of the scan in `text`, in order, as `(position, key)`: at each position the longest key whose
        word-character edges have non-word neighbours, then on past it. The same matches as `match_at` at every
        position, in time linear in the text."""
        if not self._keys:
            return []
        if self._automaton is None:
            self._automaton = _Automaton(self._keys)
        longest = self._automaton.longest_at(text)
        found: list[tuple[int, str]] = []
        pos = 0
        for start in sorted(longest):
            if start >= pos:
                key = longest[start]
                found.append((start, key))
                pos = start + len(key)
        return found


def scan_replace(
    text: str, dictionary: Mapping[str, str], emitted: set[str] | None = None, keys: Keys | None = None
) -> str:
    """Replace dictionary keys in `text` with their values (simultaneous replacement). Every value
    substituted is added to `emitted` when given: for forward mapping and session renaming those are the
    placeholders the plugin emitted by substitution (§4.5) — a placeholder already in the text is not a
    key, so it is never counted. `keys`, when given, are `dictionary`'s keys, compiled once for many texts."""
    if not dictionary or not text:
        return text
    out: list[str] = []
    cursor = 0
    for pos, key in (keys or Keys(dictionary)).matches(text):
        value = dictionary[key]
        out.append(text[cursor:pos])
        out.append(value)
        if emitted is not None:
            emitted.add(value)
        cursor = pos + len(key)
    out.append(text[cursor:])
    return "".join(out)


def scan_replace_tracked(text: str, dictionary: Mapping[str, str]) -> tuple[str, set[str]]:
    """`scan_replace`, also returning the set of values it substituted."""
    emitted: set[str] = set()
    return scan_replace(text, dictionary, emitted), emitted


def find_matches(text: str, dictionary: Mapping[str, str]) -> list[str]:
    """Keys in order of matched occurrence (the same scan as `scan_replace`)."""
    if not dictionary or not text:
        return []
    return [key for _, key in Keys(dictionary).matches(text)]


def restore_text(text: str, reverse_map: Mapping[str, str]) -> str:
    return scan_replace(text, reverse_map)


def map_json_strings(
    value: Any, mapping: Mapping[str, str], emitted: set[str] | None = None, keys: Keys | None = None
) -> Any:
    """Apply the scan inside every string of a JSON value — object keys included."""
    if keys is None and mapping:
        keys = Keys(mapping)
    if isinstance(value, str):
        return scan_replace(value, mapping, emitted, keys)
    if isinstance(value, list):
        return [map_json_strings(v, mapping, emitted, keys) for v in value]
    if isinstance(value, dict):
        return {
            scan_replace(k, mapping, emitted, keys): map_json_strings(v, mapping, emitted, keys)
            for k, v in value.items()
        }
    return value


# A JSON string token. In a document that parses, every match of this, scanning left to right, is exactly
# one string token: outside strings JSON has no quotes, and inside them a quote is always escaped.
_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)


def _json_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate from a \ud800 escape: keep it escaped
        return json.dumps(value, ensure_ascii=True)
    return json.dumps(value, ensure_ascii=False)


def map_json_text(
    raw: str, mapping: Mapping[str, str], emitted: set[str] | None = None, keys: Keys | None = None
) -> str | None:
    """Apply the scan inside every string token (values and object keys) of a JSON document held as text,
    re-encoding only the tokens that change, so the rest keeps its exact bytes. None if `raw` does not
    parse as JSON — callers must not fall back to a textual replace (a value put back there would need
    escapes of its own, §4.5)."""
    try:
        json.loads(raw)
    except ValueError:
        return None
    if not mapping:
        return raw
    compiled = keys or Keys(mapping)

    def token(m: re.Match[str]) -> str:
        decoded = json.loads(m.group(0))
        mapped = scan_replace(decoded, mapping, emitted, compiled)
        return m.group(0) if mapped == decoded else _json_string(mapped)

    return _JSON_STRING.sub(token, raw)


def restore_json(value: Any, reverse_map: Mapping[str, str]) -> Any:
    """Restore inside every string value and object key; other JSON types pass through."""
    return map_json_strings(value, reverse_map)


def forward(
    text: str, forward_map: Mapping[str, str], emitted: set[str] | None = None, keys: Keys | None = None
) -> str:
    """Re-obfuscate outgoing text: known originals → their session placeholders (added to `emitted`). `keys`, when
    given, are `forward_map`'s keys, compiled once for many texts."""
    return scan_replace(text, forward_map, emitted, keys)


forward_text = forward


def forward_tracked(text: str, forward_map: Mapping[str, str]) -> tuple[str, set[str]]:
    """`forward`, also returning the placeholders it emitted by substitution."""
    return scan_replace_tracked(text, forward_map)


# A maximal run of ASCII word characters that holds what every placeholder does (the cheap check), a `_` and a digit
# behind it, then the placeholder shape on each word of it. Linear: a match is tried only at a run's start (the look-behind
# refuses every other position at once), and the run is read once forward and once back.
_PLACEHOLDER_RUN_RE = re.compile(r"(?<![0-9A-Za-z_])[0-9A-Za-z_]*[A-Z0-9_]_[1-9][0-9]*_*(?![0-9A-Za-z_])")
_PLACEHOLDER_SHAPE_RE = re.compile(r"[A-Z][A-Z0-9_]*_[1-9][0-9]*")


# gate-core's removable invisibles (`normalize::is_invisible`, Unicode 16): every Default_Ignorable_Code_Point and every
# format character (Cf) but the visible prepended concatenation marks (session.json `invisible_ranges`).
INVISIBLE_RE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164"
    "\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    "\U000e0000-\U000e0fff]"
)


def placeholder_words(text: str, into: set[str]) -> None:
    """Add every placeholder-shaped word of `text` to `into`: each maximal run of ASCII word characters `[A-Za-z0-9_]`
    that is a placeholder (`^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`), or holds one behind the end of an escape (`\\nSECRET_1`) or
    between `_` (`_SECRET_1_`), as gate-core's `placeholder_words` reads them, in the text
    as typed and as sent: gate-core's output drops removable invisibles (`SECRET_<U+200B>1` goes out as `SECRET_1`), so
    the words with every one deleted count too, and, where the text holds "0" + U+FE00 (the one selector the engine
    keeps between ASCII characters), those with that selector read as a boundary. Restore's scan can only
    match a placeholder that is such a word (`words_of_run`: the same edge rule, and here every way to read the run), so
    this is a superset of every literal a reply's restore could mistake for an emitted placeholder. Linear in the text, with
    nothing kept but the words found."""
    _ascii_placeholder_words(text, into)
    if text.isascii() or not INVISIBLE_RE.search(text):
        return
    _ascii_placeholder_words(INVISIBLE_RE.sub("", text), into)
    if "0\ufe00" in text:
        _ascii_placeholder_words(INVISIBLE_RE.sub("", text.replace("0\ufe00", "0 ")), into)


def _ascii_placeholder_words(text: str, into: set[str]) -> None:
    if "_" not in text:  # every placeholder holds one; the search is C-speed
        return
    for m in _PLACEHOLDER_RUN_RE.finditer(text):
        into.update(word for _, word in words_of_run(text, *m.span()) if _PLACEHOLDER_SHAPE_RE.fullmatch(word))


def placeholder_parts(placeholder: str) -> tuple[str, int]:
    m = PLACEHOLDER_RE.match(placeholder)
    if not m:
        raise ValueError(f"not a placeholder: {placeholder!r}")
    return m.group(1), int(m.group(2))
