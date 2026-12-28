"""Which characters make a word, and where a word begins and ends (docs/aam-plugin.md §4.2): the one edge rule for all that
reads whole words, as gate-core has it (apps/gate/gate-core/src/escapes.rs): the scan (restore, forward mapping, session
renaming), the stream's restorer, what a session reserves, and the hybrid checks. conformance/aam/escapes.json holds the
ports to one another.

A word character before a word is part of a longer word, and the last letter or digit of an escape isn't: `"\\nEMAIL_1"` in
JSON, code and logs, `%0AEMAIL_1` in an address, a terminal's color. Nor are the one to three `_` of Markdown's emphasis
(`_EMAIL_1_`).
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Container, Iterator

from . import _engine

# From the engine itself, so the rule does not depend on this Python's Unicode tables.
_WORD_RANGES = _engine.word_char_ranges()
_WORD_STARTS = [start for start, _ in _WORD_RANGES]
# A maximal run of word characters (`is_word`), the same table as one regular expression.
WORD_RUN_RE = re.compile("[" + "".join(f"{re.escape(chr(a))}-{re.escape(chr(b))}" for a, b in _WORD_RANGES) + "]+")
_ASCII_WORD_RUN_RE = re.compile(r"[0-9A-Za-z_]+")

ESCAPE_REACH = 64  # how far before a place an escape that ends there may start: more than the longest one
EMPHASIS_MARKS = 3  # the most `_` of Markdown's emphasis
EDGE_REACH = ESCAPE_REACH + EMPHASIS_MARKS + 1  # how much of what stands before a place decides if a word begins there

# A terminal's control sequence, behind ESC.
_COLOR_RE = re.compile(r"\[[0-9;:<=>?]{0,40}[A-Za-z]")
_ESCAPE_START_RE = re.compile(r"[\\%\x1b]")
_SLASHES_RE = re.compile(r"\\+")
_PERCENT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_X_RE = re.compile(r"\\+x([0-9A-Fa-f]{2})")
_OCTAL_RE = re.compile(r"\\+([0-3][0-7]{2})")
_BRACED_RE = re.compile(r"\\+u\{([0-9A-Fa-f]{1,6})\}")
_U_RE = re.compile(r"\\+u([0-9A-Fa-f]{4})")
_LOW_RE = re.compile(r"\\+u([Dd][C-Fc-f][0-9A-Fa-f]{2})")
_LETTERS = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", '"': '"', "'": "'", "/": "/"}


def word_run_re(text: str) -> re.Pattern[str]:
    """`WORD_RUN_RE`, or for ASCII text its ASCII part (the same runs there, many times faster)."""
    return _ASCII_WORD_RUN_RE if text.isascii() else WORD_RUN_RE


def is_word(ch: str) -> bool:
    """A word character for the boundary rule (one scalar value)."""
    if ch.isascii():
        return ch.isalnum() or ch == "_"
    cp = ord(ch)
    i = bisect.bisect_right(_WORD_STARTS, cp) - 1
    return i >= 0 and cp <= _WORD_RANGES[i][1]


def _color(text: str, at: int) -> int | None:
    """Where the terminal's control sequence ends whose `[` stands at `at`, behind ESC."""
    m = _COLOR_RE.match(text, at)
    return m.end() if m else None


def _bytes(text: str, at: int, unit: re.Pattern[str], base: int) -> tuple[int, str] | None:
    """The character whose bytes are written one by one from `at`, each as `unit` has it: ASCII, or as UTF-8 has it."""
    m = unit.match(text, at)
    if m is None:
        return None
    value = int(m.group(1), base)
    if value < 0x80:
        return m.end(), chr(value)
    data = [value]
    for _ in range(1 if 0xC2 <= value <= 0xDF else 2 if 0xE0 <= value <= 0xEF else 3 if 0xF0 <= value <= 0xF4 else 0):
        m = unit.match(text, m.end())
        if m is None:
            return None
        data.append(int(m.group(1), base))
    try:
        return m.end(), bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        return None


def _scalar(value: int) -> str:
    return "\ufffd" if 0xD800 <= value < 0xE000 else chr(value)


def _read(text: str, at: int) -> tuple[int, str] | None:
    if text.startswith("%", at):
        return _bytes(text, at, _PERCENT_RE, 16)
    slashes = _SLASHES_RE.match(text, at)
    if slashes is None:
        return None
    kind = slashes.end()  # `\\n` is JSON in JSON
    c = text[kind : kind + 1]
    if c in _LETTERS:
        return kind + 1, _LETTERS[c]
    if c == "x":
        m = _X_RE.match(text, at)  # Latin-1, as JavaScript has it, where it is no character's first byte
        return m and (_bytes(text, at, _X_RE, 16) or (m.end(), chr(int(m.group(1), 16))))
    if c in ("0", "1", "2", "3"):
        return _bytes(text, at, _OCTAL_RE, 8)
    m = _BRACED_RE.match(text, at)
    if m is not None:
        value = int(m.group(1), 16)
        return None if value > 0x10FFFF or 0xD800 <= value < 0xE000 else (m.end(), chr(value))
    m = _U_RE.match(text, at)
    if m is None:
        return None
    value = int(m.group(1), 16)
    low = _LOW_RE.match(text, m.end()) if 0xD800 <= value < 0xDC00 else None
    if low is not None:
        return low.end(), chr(0x10000 + ((value - 0xD800) << 10) + (int(low.group(1), 16) - 0xDC00))
    return m.end(), _scalar(value)


def read_escape(text: str, at: int) -> tuple[int, str] | None:
    """The escape that starts at `at` of `text`: where it ends, and the character it stands for (a color of a terminal: a
    space). None for none, and for an ASCII letter, digit or `_` written as one (`\\u0069gnore`): that is a text in
    disguise, which the engine looks for by another check. `conformance/aam/reference.py`'s `read_escape` says which
    there are."""
    if text.startswith("\x1b", at):
        found: tuple[int, str] | None = (at + 1, "\x1b")
    else:
        found = _read(text, at)
        slashes = _SLASHES_RE.match(text, at)
        if found is None and slashes is not None and text[slashes.end() : slashes.end() + 1] in ("e", "E"):
            found = slashes.end() + 1, "\x1b"
    if found is None:
        return None
    end, c = found
    if c == "\x1b":
        colored = _color(text, end)
        if colored is not None:
            return colored, " "
        # ESC itself, and `\e`, are one only with a color behind them.
        if end == at + 1 or text[end - 1] in "eE" and text[end - 2] == "\\":
            return None
    return None if c.isascii() and (c.isalnum() or c == "_") else (end, c)


def _escapes_before(text: str, at: int) -> Iterator[tuple[int, str]]:
    """The escapes that start less than `ESCAPE_REACH` characters before `at`, and stand for no word character."""
    for m in _ESCAPE_START_RE.finditer(text, max(0, at - ESCAPE_REACH), at):
        found = read_escape(text, m.start())
        if found is not None and not is_word(found[1]):
            yield found


def begins_word(text: str, at: int) -> bool:
    """Whether a word may begin at `at`: no word character stands before it, but for the end of an escape that stands for
    none (`\\nEMAIL_1`), and for one to three `_`, Markdown's emphasis, that no word stands before (`_EMAIL_1_`)."""

    def free(i: int) -> bool:
        return i == 0 or not is_word(text[i - 1]) or any(end == i for end, _ in _escapes_before(text, i))

    if free(at):
        return True
    before = text[max(0, at - EMPHASIS_MARKS - 1) : at]
    marks = len(before) - len(before.rstrip("_"))
    return 1 <= marks <= EMPHASIS_MARKS and free(at - marks)


def ends_word(text: str, at: int, at_end: bool = True) -> bool:
    """Whether a word may end at `at`: no word character stands behind it, but for one to three `_` that no word stands
    behind. `at_end` says so where the end of `text` decides it (in a stream the next character is unknown)."""
    behind = text[at : at + EMPHASIS_MARKS + 1]
    marks = len(behind) - len(behind.lstrip("_"))
    if marks > EMPHASIS_MARKS:
        return False
    return at_end if marks == len(behind) else not is_word(behind[marks])


def words_of_run(text: str, start: int, end: int) -> list[tuple[int, str]]:
    """The run of word characters `text[start:end]`, and each way to read a word of it that an edge allows, with its start:
    as it stands, and from where an escape ends in it, both without the one to three `_` around it, in the order in which
    the scan would find them. A word that starts and ends with a letter or a digit, a placeholder, is in `text` for the
    scan exactly where it is one of these."""
    words = []
    # An escape starts outside of the run it ends in, so those that end in one run end at one place.
    inside = next((found for found, _ in _escapes_before(text, start) if start < found < end), None)
    for begin in (start, inside):
        if begin is None:
            continue
        run = text[begin:end]
        left, right = len(run) - len(run.lstrip("_")), len(run) - len(run.rstrip("_"))
        if left < len(run):
            left = left if left <= EMPHASIS_MARKS else 0
            words.append((begin + left, run[left : len(run) - (right if right <= EMPHASIS_MARKS else 0)]))
    return words


def words_among(text: str, keys: Container[str]) -> Iterator[tuple[int, str]]:
    """The words of `text` in `keys`, each with its start, in order and none over another: what the scan finds for a set of
    placeholders, with one pass and a lookup for each run of word characters, linear in the text."""
    for m in word_run_re(text).finditer(text):
        run = m.group()
        if run in keys:
            yield m.start(), run
        elif "_" in run:  # every placeholder holds one
            for start, word in words_of_run(text, *m.span()):
                if word in keys:
                    yield start, word
                    break


def words(text: str, keep: Callable[[str], object] | None = None) -> set[str]:
    """The words of `text`, every way to read them (`words_of_run`), those that `keep` accepts: a placeholder is a token of
    the text (the scan finds it) only where it is one of them. One pass, with one copy of each kept."""
    out = {m.group() for m in word_run_re(text).finditer(text)}
    if "_" in text:
        for m in word_run_re(text).finditer(text):
            if "_" in m.group():
                out.update(word for _, word in words_of_run(text, *m.span()))
    return out if keep is None else {word for word in out if keep(word)}
