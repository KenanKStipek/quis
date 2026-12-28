"""What the model wrote in the tool calls of its replies, where the client got something else (docs/aam-plugin.md §4.4):
the client keeps a call with the values restore put in and sends it with every later request, and the model gets back what
it wrote.

By a digest of each string as the client got it: where which placeholder had stood in it, nothing for a string that went on
as it was, or, for arguments held as JSON text, the model's own text. Never a value. In memory only, for the session; past
the budget the oldest strings go first, and a call nobody remembers follows the rule of `Pipeline._call_string`. Rust
(`aam-core`'s `ArgumentMemory`) and TypeScript (`written.ts`) do the same."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from collections.abc import Callable, Mapping
from typing import Any

from .scan import _JSON_STRING, Keys, _json_string

# Where restore put a value, in characters of its result, and the placeholder that stood there.
Placed = tuple[int, int, str]

WRITTEN_BYTES = 16 * 1024 * 1024  # the most a session's written calls take, roughly, as Rust's default
_STRING, _WAY, _PLACE = 320, 200, 180  # what a string, one way it was written and one place in it cost (measured, rounded up)
_MAX_WAYS = 64  # the ways of writing one string told apart by their calls; past them the first stands for the rest
_SPACE = " \t\r\n"  # what clients cut from the ends of a call's strings, or add


class Written:
    """One way the model wrote a string: with `placed` names in it, or as `text`, with the names of the values put into it."""

    __slots__ = ("names", "placed", "text")

    def __init__(self, placed: tuple[Placed, ...] = (), text: str | None = None, names: tuple[str, ...] = ()) -> None:
        self.placed = placed
        self.text = text
        self.names = names or tuple(name for _, _, name in placed)

    def __repr__(self) -> str:
        return f"Written({len(self.names)} names)"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Written) and (self.placed, self.text) == (other.placed, other.text)

    __hash__ = None  # type: ignore[assignment]

    @property
    def nbytes(self) -> int:
        return _WAY + _PLACE * len(self.placed) + 4 * len(self.text or "")


def core(text: str) -> tuple[int, int]:
    """Where `text` starts and ends without the white space around it."""
    return len(text) - len(text.lstrip(_SPACE)), len(text.rstrip(_SPACE))


def map_json_with(value: Any, fn: Callable[[str], str]) -> Any:
    """`fn` applied to every string of a JSON value, object keys included."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [map_json_with(v, fn) for v in value]
    if isinstance(value, dict):
        return {fn(k): map_json_with(v, fn) for k, v in value.items()}
    return value


def map_json_text_with(raw: str, fn: Callable[[str], str]) -> str | None:
    """`fn` applied to every string token of a JSON document held as text, as `scan.map_json_text` does: only the tokens that
    change are encoded anew. None if `raw` does not parse."""
    try:
        json.loads(raw)
    except ValueError:
        return None

    def token(m: Any) -> str:
        decoded = json.loads(m.group(0))
        mapped = fn(decoded)
        return m.group(0) if mapped == decoded else _json_string(mapped)

    return _JSON_STRING.sub(token, raw)


def restore_noting(text: str, mapping: Mapping[str, str], keys: Keys) -> tuple[str, tuple[Placed, ...]]:
    """`scan_replace`, with where in the result each value stands and the key it took the place of."""
    out: list[str] = []
    placed: list[Placed] = []
    at = length = 0
    for start, key in keys.matches(text):
        value = mapping[key]
        length += start - at
        placed.append((length, len(value), key))
        out += (text[at:start], value)
        length += len(value)
        at = start + len(key)
    return "".join((*out, text[at:])), tuple(placed)


def _way(ways: list[tuple[str, Written]], call: str) -> Written:
    """How `call` wrote a string: as remembered for it, else as the first call did that got a value, else as it is."""
    own = next((w for known, w in ways if known == call), None)
    return own or next((w for _, w in ways if w.names), ways[0][1])


class WrittenCalls:
    def __init__(self, budget: int = WRITTEN_BYTES) -> None:
        self.budget = budget
        self.nbytes = 0
        self._strings: OrderedDict[bytes, list[tuple[str, Written]]] = OrderedDict()

    def __repr__(self) -> str:
        return f"WrittenCalls({len(self)} strings, {self.nbytes} bytes)"

    def __len__(self) -> int:
        return len(self._strings)

    @staticmethod
    def _digest(text: str) -> bytes:
        return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()

    def remember(self, call: str, text: str, written: Written) -> None:
        """The client gets `text` in the call `call`, where the model wrote what `written` says."""
        start, end = core(text)
        # A value that reaches into the white space around the text: nothing to find it by.
        if start >= end or any(at < start or at + n > end for at, n, _ in written.placed):
            return
        if start and written.placed:
            written = Written(tuple((at - start, n, name) for at, n, name in written.placed))
        key = self._digest(text[start:end])
        ways = self._strings.get(key)
        if ways is None:
            ways = self._strings[key] = []
            self.nbytes += _STRING
        own = next((i for i, (known, _) in enumerate(ways) if known == call), None)
        if own is not None:
            # An id used again (some servers count from 0 in each reply): what holds a name stands, or its value would go
            # out.
            if written.names:
                self.nbytes += written.nbytes - ways[own][1].nbytes
                ways[own] = (call, written)
        elif not ways or (len(ways) < _MAX_WAYS and _way(ways, call) != written):
            ways.append((call, written))
            self.nbytes += written.nbytes
        while self.nbytes > self.budget and self._strings:
            _, gone = self._strings.popitem(last=False)
            self.nbytes -= _STRING + sum(w.nbytes for _, w in gone)

    def recall(self, call: str, text: str, knows: Callable[[str], bool]) -> tuple[str, tuple[str, ...]] | None:
        """What the model wrote where the client now sends `text` in the call `call`, and the names in it whose values the
        client got. None: no reply of this session held the string, or one of the names isn't known any more."""
        if not self._strings:
            return None
        start, end = core(text)
        ways = self._strings.get(self._digest(text[start:end]))
        if ways is None:
            return None
        written = _way(ways, call)
        if not all(knows(name) for name in written.names):
            return None
        if written.text is not None:
            return written.text, written.names
        out: list[str] = []
        at = 0
        for place, length, name in written.placed:
            out += (text[at:start + place], name)
            at = start + place + length
        return "".join((*out, text[at:])), written.names
