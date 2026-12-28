"""Streaming restore (docs/aam-plugin.md §4.5).

`StreamRestorer` is chunk-boundary-safe text restore: for every chunking of an input,
`"".join(push(c) for c in chunks) + finish() == restore_text(input)`. Text is held back
only while a placeholder could still be forming at the end of the buffer, or a complete
one still needs the next character to confirm its right boundary.

`JsonStreamRestorer` buffers one tool call's whole argument stream, parses it, restores
inside every string value and key, re-serializes, and emits once at `finish()` — never a
textual replace inside JSON text (a value put back there would need escapes of its own).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from .scan import map_json_text, match_at, ordered_keys
from .words import EDGE_REACH, EMPHASIS_MARKS, begins_word, is_word


class StreamRestorer:
    def __init__(self, reverse_map: Mapping[str, str]) -> None:
        self._map = dict(reverse_map)
        self._keys = ordered_keys(self._map)
        self._text = ""  # the raw text: the end of what has gone on, then what is held back
        self._from = 0  # where what is held back starts in it

    def _cut(self) -> int:
        text = self._text
        for j in range(self._from, len(text)):
            tail = text[j:]
            begins: bool | None = None
            for key in self._keys:
                if len(tail) < len(key):
                    if not key.startswith(tail):  # else a placeholder may still be forming
                        continue
                elif tail.startswith(key):
                    # Complete, but whether a word ends there is unknown until the next char, or the one behind the one
                    # to three `_` that may stand there.
                    behind = tail[len(key) :]
                    if behind and not (is_word(key[-1]) and len(behind) <= EMPHASIS_MARKS and not behind.strip("_")):
                        continue
                else:
                    continue
                # The left boundary applies only to keys that start with a word character (§4.2).
                if is_word(key[0]):
                    if begins is None:
                        begins = begins_word(text, j)
                    if not begins:
                        continue
                return j
        return len(text)

    def _drain(self, limit: int, final: bool) -> str:
        out: list[str] = []
        text, pos = self._text, self._from
        while pos < limit:
            key = match_at(text, pos, self._keys, at_end_is_boundary=final)
            if key is None:
                out.append(text[pos])
                pos += 1
            else:
                out.append(self._map[key])
                pos += len(key)
        # Of what went on, only what decides whether a word begins behind it is kept.
        kept = max(0, pos - EDGE_REACH)
        self._text, self._from = text[kept:], pos - kept
        return "".join(out)

    def push(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._text += chunk
        return self._drain(self._cut(), final=False)

    def finish(self) -> str:
        return self._drain(len(self._text), final=True)


class JsonStreamRestorer:
    """Whole-call buffering for tool-call arguments (JSON text)."""

    def __init__(self, reverse_map: Mapping[str, str], restore: Callable[[str], str] | None = None) -> None:
        """`restore`: how the whole text is restored, where that is more than a scan with the map."""
        self._map = dict(reverse_map)
        self._parts: list[str] = []
        self._restore = restore

    def push(self, fragment: str) -> None:
        if fragment:
            self._parts.append(fragment)

    @property
    def started(self) -> bool:
        return bool(self._parts)

    def finish(self) -> str:
        raw = "".join(self._parts)
        self._parts = []
        return self._restore(raw) if self._restore is not None else restore_json_text(raw, self._map)


def restore_json_text(raw: str, reverse_map: Mapping[str, str]) -> str:
    """Restore placeholders inside a JSON document held as text; returns text.

    Only the string tokens (values and keys) that change are re-encoded; whitespace, key order and every
    other byte keep the model's formatting. Unparseable input is returned unchanged (placeholders stay
    visible — nothing leaks and nothing is guessed at).
    """
    if not raw.strip() or not reverse_map:
        return raw
    out = map_json_text(raw, reverse_map)
    return raw if out is None else out
