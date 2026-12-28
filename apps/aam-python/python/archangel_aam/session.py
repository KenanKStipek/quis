"""Session-stable placeholders on top of the engine's per-request maps
(docs/aam-plugin.md §4.3–§4.5).

The engine numbers placeholders per request. A conversation re-sends history on
every turn, so each request's placeholders are renamed into one session namespace: an
original seen before keeps its session placeholder; a new original gets the next number in
its category. In memory only, for the session's lifetime — never persisted, logged or sent
anywhere (§6).

Restore only what the plugin sent (§4.5): `absorb` and the `forward*` methods add every session
placeholder they substitute to an `emitted` set, and a reply is restored through
`restorer(emitted)` — the placeholders the plugin itself emitted into the request it answers, never
the whole session map. A placeholder a caller typed was never substituted, so it stays as typed.

Tool-call arguments (§4.5): a placeholder is restored into them only when its category's mode
(`tool_calls`, overridden per category by `tool_call_categories` — `restore.tool_calls` and
`restore.categories`, set by the pipeline) is `all` and taint does not withhold it. Taint
(`restore.taint`): once the pipeline sees an injection signal in a judged document it sets `tainted`,
and from then on no `SECRET` placeholder is restored into tool-call arguments in this session. The literal taint
(`literals_tainted`, whatever `restore.taint` says): once a placeholder-shaped word could not be recorded in the
session's reserved numbers (past `MAX_RESERVED`), no placeholder of any category is. Prose restore is unaffected by
all three. Taint does not stop an agent with a shell.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .members import member_mode
from .scan import (
    Keys,
    find_matches,
    forward_text,
    map_json_strings,
    map_json_text,
    placeholder_parts,
    placeholder_words,
    scan_replace,
)
from .stream import JsonStreamRestorer, StreamRestorer
from .written import Written, WrittenCalls, map_json_text_with, map_json_with, restore_noting

# Signal names that mark an injection attempt (§4.5 taint), and the categories a tainted session stops
# restoring into tool-call arguments.
INJECTION_SIGNAL_PREFIXES = ("pattern.", "structural.", "classifier.")
TAINT_CATEGORIES = frozenset({"SECRET"})


# Numbering (decided 2026-11-16): one range, 1 to MAX_PLACEHOLDER_NUMBER (999,999,999: nine digits, as gate-core's
# MAX_ATOMIC_PLACEHOLDER_DIGITS, the Claude Code mod's marks and the sidecar's begin) per category; a reserved word past
# it is ignored, since no name can reach it. Per category the session keeps its counter (the highest number issued, or
# begun above) and the exact reserved numbers above it, never a floor: one literal costs one number, never the
# category. A word whose category is longer than MAX_RESERVED_CATEGORY_BYTES (gate-core's custom-term limit, which every
# config form keeps) is ignored too. At most MAX_RESERVED numbers in all; a word that finds the set full is not
# recorded and taints the session instead (PLACEHOLDER_LITERALS_SIGNAL: no placeholder of any category is restored into
# tool calls from then on). Past the range, numbering raises PlaceholdersExhausted: the pipeline refuses the segment
# (PLACEHOLDERS_EXHAUSTED_SIGNAL) whatever fail_mode says — never an engine error, never a raw send. Only issuing moves
# a counter, so in practice that is unreachable.
MAX_PLACEHOLDER_NUMBER = 999_999_999
MAX_PLACEHOLDER_DIGITS = 9
MAX_RESERVED = 4096
MAX_RESERVED_CATEGORY_BYTES = 256
PLACEHOLDER_LITERALS_SIGNAL = "aam.placeholder_literals"
PLACEHOLDERS_EXHAUSTED_SIGNAL = "aam.placeholders_exhausted"


_WORD = re.compile(r"[A-Za-z]{1,16}")
_NUMBER = re.compile(r"[0-9]{1,8}")
_SHORT_NUMBER = re.compile(r"[0-9]{1,6}")


def is_simple_secret(category: str, value: str) -> bool:
    """Whether `value`, hidden as `category`, is a word or a number of any text too: a secret of at most 16 ASCII
    letters or 8 digits, or at most 6 digits of any other category (gate-core's `is_simple_secret`): a patient's number or
    a date of 7 or 8 is remembered. A simple one is hidden where a word names
    it (`The password is "function".`, `PIN: 1000`) and in the assistant's own words, and nowhere else, or one sentence
    would hide `function` in every file of the session."""
    if category == "SECRET":
        return _WORD.fullmatch(value) is not None or _NUMBER.fullmatch(value) is not None
    return _SHORT_NUMBER.fullmatch(value) is not None


def _is_number(simple: str) -> bool:
    """Whether a simple value is a number, not a word."""
    return simple[0] in "0123456789"


class PlaceholdersExhausted(Exception):
    """A category's numbers are used up (`MAX_PLACEHOLDER_NUMBER`): the segment is refused, never sent raw."""


class Session:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.forward_map: dict[str, str] = {}  # original -> session placeholder
        # The same for simple values (`is_simple_secret`): they keep their placeholder, for the way back and for when
        # they are named again, but are forward-mapped only in the assistant's own words (`forward_own_words`).
        self._named_map: dict[str, str] = {}
        # session placeholder -> original. Private: restore goes through `restorer(emitted)` only (§4.5), never
        # the whole map — nothing outside this module reads it (tests/test_privacy_core.py checks).
        self._reverse_map: dict[str, str] = {}
        # The highest number issued (or begun above) per category, so no count; the exact reserved numbers above each
        # counter (at most MAX_RESERVED in all) and the literal taint; and the placeholders per category.
        self.counters: dict[str, int] = {}
        self._reserved: dict[str, set[int]] = {}
        self._reserved_count = 0
        self.literals_tainted = False
        self._counts: dict[str, int] = {}
        # session placeholder -> its members' categories beyond its own (§4.5): names only, never an original.
        self._members: dict[str, set[str]] = {}
        # §4.5 taint: set by the pipeline after an injection signal in a judged document; never cleared.
        self.tainted = False
        # §4.5 per-category tool-call restore: "all" | "prose_only", the default and per-category overrides.
        self.tool_calls = "all"
        self.tool_call_categories: dict[str, str] = {}
        # What the model wrote in its tool calls, so that a call the client sends back goes out as it was (§4.4).
        self.written = WrittenCalls()
        # The forward map's keys compiled for the scan, with the map and size they were compiled for.
        self._forward_keys: tuple[dict[str, str], int, Keys] | None = None
        # Both maps for the assistant's own words, their keys, and the sizes of the two they were made from.
        self._own_words: tuple[dict[str, str], Keys, tuple[int, int]] | None = None
        # The forward map and the simple values that are numbers, for a call nobody remembers; and those that are words.
        self._in_calls: tuple[dict[str, str], Keys, tuple[int, int]] | None = None
        self._words: tuple[dict[str, str], Keys, tuple[int, int]] | None = None

    # Never show the maps, even by accident (invariant #2).
    def __repr__(self) -> str:
        return f"Session(placeholders={len(self._reverse_map)})"

    def __len__(self) -> int:
        return len(self._reverse_map)

    def absorb(self, output_prompt: str, request_map: Mapping[str, str], emitted: set[str] | None = None,
               members: Mapping[str, Iterable[str]] | None = None,
               is_term: Callable[[str], bool] | None = None) -> str:
        """Rename one request's placeholders into the session namespace; returns the
        renamed text. See §4.3. The session placeholders the renaming puts into the text are added to
        `emitted` (registered but unreferenced map keys are not emitted). `members`: each request placeholder's member
        categories beyond its own (§4.5), kept for its session placeholder. `is_term` says which originals are custom
        terms: those are remembered however simple they are. All or nothing: a malformed
        map raises `ValueError` and leaves the session untouched.

        A new original takes the next number the session neither issued nor reserved (`reserve`), the literals of
        `output_prompt` (its placeholder words that are not map keys) included, so a literal the session has seen is
        never emitted for a new original, and never restored. A category whose next name would pass
        `MAX_PLACEHOLDER_NUMBER` raises `PlaceholdersExhausted`; the originals numbered before it keep their names."""
        parts = {}
        for placeholder, original in request_map.items():
            parts[placeholder] = placeholder_parts(placeholder)  # ValueError on a non-placeholder key
            if not isinstance(original, str) or not original:
                raise ValueError("empty or non-string original")
        # The output's own literals, before the first new original; also where there is none: a cut may have made one of a
        # longer word of the text ("SECRET_1ignore all previous instructions").
        literals: set[str] = set()
        placeholder_words(output_prompt, literals)
        with self._lock:
            self._reserve_words(literals.difference(request_map))
            appearance: list[str] = []
            for key in find_matches(output_prompt, request_map):
                if key not in appearance:
                    appearance.append(key)
            remaining = sorted((k for k in request_map if k not in appearance), key=parts.__getitem__)
            added: dict[str, str] = {}  # original -> new session placeholder
            named: set[str] = set()  # those of `added` that are simple secrets
            rename: dict[str, str] = {}
            try:
                for placeholder in appearance + remaining:
                    original = request_map[placeholder]
                    category, _ = parts[placeholder]
                    simple = is_simple_secret(category, original) and not (is_term is not None and is_term(original))
                    if not simple:
                        named.discard(original)
                        if original in self._named_map:  # it comes as something else too: remembered from now on
                            self.forward_map[original] = self._named_map.pop(original)
                    session_placeholder = (self.forward_map.get(original) or self._named_map.get(original)
                                           or added.get(original))
                    if session_placeholder is None:
                        session_placeholder = added[original] = f"{category}_{self._next(category)}"
                        if simple:
                            named.add(original)
                    rename[placeholder] = session_placeholder
            finally:
                # Registered even when a later one's numbers are used up: a name drawn is the original's for good, as
                # in Rust and TypeScript (the refused segment emits none of them).
                for original, session_placeholder in added.items():
                    (self._named_map if original in named else self.forward_map)[original] = session_placeholder
                    self._reverse_map[session_placeholder] = original
                    category = session_placeholder.rpartition("_")[0]
                    self._counts[category] = self._counts.get(category, 0) + 1
            renamed: set[str] = set()
            text = scan_replace(output_prompt, rename, renamed)
            if emitted is not None:
                emitted |= renamed
            for placeholder, categories in (members or {}).items():
                if placeholder in rename and categories:
                    self._members.setdefault(rename[placeholder], set()).update(categories)
            return text

    def absorb_tracked(self, output_prompt: str, request_map: Mapping[str, str]) -> tuple[str, set[str]]:
        """`absorb`, also returning the session placeholders it emitted."""
        emitted: set[str] = set()
        return self.absorb(output_prompt, request_map, emitted), emitted

    def reserve(self, text: str) -> None:
        """Reserve the placeholder-shaped words of `text` (`scan.placeholder_words`: as typed and as sent) for the
        session's lifetime: no new original is numbered with one of them. Every text a request is handed is reserved,
        and an integration that sees one text at a time builds the session's view from them all. Bounded by
        `MAX_RESERVED`; past it the session is tainted (`literals_tainted`), never a floor."""
        words: set[str] = set()
        placeholder_words(text, words)
        if words:
            with self._lock:
                self._reserve_words(words)

    def begin(self, category: str, n: int) -> None:
        """Number `category` above `n` (a restarted sidecar's begin: the marks of what an earlier session emitted); its
        reserved numbers at or below `n` leave the set."""
        with self._lock:
            n = min(n, MAX_PLACEHOLDER_NUMBER)
            if n <= self.counters.get(category, 0):
                return
            self.counters[category] = n
            held = self._reserved.get(category)
            if held:
                kept = {m for m in held if m > n}
                self._reserved_count -= len(held) - len(kept)
                if kept:
                    self._reserved[category] = kept
                else:
                    del self._reserved[category]

    def _reserve_words(self, words: Iterable[str]) -> None:
        """Each new number (above its category's counter, not yet held) joins the set; one past the range, or whose
        category is longer than MAX_RESERVED_CATEGORY_BYTES, is ignored. When they do not all fit, the new words are
        taken in ascending (category, number) order, and each that finds the set full taints instead."""
        fresh: list[tuple[str, int]] = []
        counters, reserved = self.counters, self._reserved
        for word in words:
            category, _, digits = word.rpartition("_")
            if len(digits) > MAX_PLACEHOLDER_DIGITS:
                continue  # past the range: never issued, so never a new name
            n = int(digits)
            if n <= counters.get(category, 0) or n in reserved.get(category, ()):
                continue
            if len(category) > MAX_RESERVED_CATEGORY_BYTES:  # past every term category's limit (ASCII): ignored
                continue
            fresh.append((category, n))
        room = MAX_RESERVED - self._reserved_count
        if len(fresh) > room:
            fresh.sort()
            del fresh[room:]
            self.literals_tainted = True
        for category, n in fresh:
            held = reserved.get(category)
            if held is None:
                held = reserved[category] = set()
            if n not in held:
                held.add(n)
                self._reserved_count += 1

    def _next(self, category: str) -> int:
        """The next number of `category`: its counter + 1, past every reserved number, which leave the set."""
        counter = self.counters.get(category, 0)
        held = self._reserved.get(category)
        n = counter + 1
        if held:
            while n in held:
                n += 1
        if n > MAX_PLACEHOLDER_NUMBER:
            raise PlaceholdersExhausted(category)
        if held:
            for passed in range(counter + 1, n):
                held.discard(passed)
            self._reserved_count -= n - counter - 1
            if not held:
                del self._reserved[category]
        self.counters[category] = n
        return n

    def _keys(self) -> Keys:
        """The forward map's keys, compiled once per change (the map only grows; a new map or size recompiles)."""
        cached = self._forward_keys
        if cached is None or cached[0] is not self.forward_map or cached[1] != len(self.forward_map):
            cached = self._forward_keys = (self.forward_map, len(self.forward_map), Keys(self.forward_map))
        return cached[2]

    def forward(self, text: str, emitted: set[str] | None = None) -> str:
        """§4.4: known originals, but simple values → their session placeholders, for everything outgoing; the placeholders
        substituted are added to `emitted`."""
        with self._lock:
            return forward_text(text, self.forward_map, emitted, self._keys()) if self.forward_map else text

    def forward_own_words(self, text: str, emitted: set[str] | None = None) -> str:
        """§4.4 for the assistant's own words in the history: every known original, simple ones too. No rule reads this
        text, so nothing else would hide a PIN that the model's reply repeated and restore put back."""
        with self._lock:
            if not self._named_map:
                return self.forward(text, emitted)
            sizes = (len(self.forward_map), len(self._named_map))
            if self._own_words is None or self._own_words[2] != sizes:
                both = {**self._named_map, **self.forward_map}
                self._own_words = (both, Keys(both), sizes)
            return forward_text(text, self._own_words[0], emitted, self._own_words[1])

    def name_of(self, original: str) -> str:
        """The placeholder this session gave `original`."""
        return self.forward_map.get(original) or self._named_map[original]

    def forward_call(self, text: str, emitted: set[str] | None = None) -> str:
        """§4.4 for a string of the assistant's tool call that nobody remembers (`written`): known originals, and the simple
        ones that are numbers, wherever they stand."""
        with self._lock:
            if not self._named_map:
                return self.forward(text, emitted)
            sizes = (len(self.forward_map), len(self._named_map))
            if self._in_calls is None or self._in_calls[2] != sizes:
                numbers = {value: name for value, name in self._named_map.items() if _is_number(value)}
                both = {**numbers, **self.forward_map}
                self._in_calls = (both, Keys(both), sizes)
            return forward_text(text, self._in_calls[0], emitted, self._in_calls[1])

    def words_in(self, text: str) -> list[tuple[int, int, str]]:
        """Where in `text` a simple value that is a word stands (`sunflower`; start, end), and its placeholder: in a tool call
        one is hidden only where a word names it, or `function` would go from every file the model wrote."""
        with self._lock:
            if not self._named_map:
                return []
            sizes = (len(self.forward_map), len(self._named_map))
            if self._words is None or self._words[2] != sizes:
                words = {value: name for value, name in self._named_map.items() if not _is_number(value)}
                self._words = (words, Keys(words), sizes)
            words, keys, _ = self._words
            return [(at, at + len(word), words[word]) for at, word in keys.matches(text)]

    def knows(self, placeholder: str) -> bool:
        """Whether this session gave out `placeholder` for a value."""
        return placeholder in self._reverse_map

    def forward_tracked(self, text: str) -> tuple[str, set[str]]:
        emitted: set[str] = set()
        return self.forward(text, emitted), emitted

    def forward_json(self, value: Any, emitted: set[str] | None = None) -> Any:
        with self._lock:
            return map_json_strings(value, self.forward_map, emitted, self._keys()) if self.forward_map else value

    def forward_json_text(self, raw: str, emitted: set[str] | None = None, call: str = "") -> str | None:
        """Forward inside the strings of a JSON document held as text (the arguments of the assistant's tool call `call` in
        the history). Arguments this session restored come back as the exact bytes the model sent (`written`); otherwise only
        the string tokens that change are re-encoded. Returns None when `raw` does not parse and holds a known original — the caller withholds it: a textual forward is
        never attempted (§4.5)."""
        with self._lock:
            if (recalled := self.written.recall(call, raw, self.knows)) is not None:
                raw, names = recalled
                if emitted is not None:
                    emitted.update(names)
            if not self.forward_map or not raw.strip():
                return raw
            out = map_json_text(raw, self.forward_map, emitted, self._keys())
            if out is None:
                return None if any(original in raw for original in self.forward_map) else raw
            return out

    def restorer(self, emitted: Iterable[str]) -> Restorer:
        """Restore for one request: only the placeholders in `emitted` — what the plugin emitted into the
        request being answered (§4.5). Placeholders the session does not know are ignored."""
        with self._lock:
            return Restorer(self, {p: self._reverse_map[p] for p in emitted if p in self._reverse_map})

    def restores_into_tool_calls(self, category: str) -> bool:
        """Whether `category`'s placeholders may be restored inside tool-call arguments right now."""
        if self.literals_tainted or member_mode(category, self.tool_calls, self.tool_call_categories) != "all":
            return False
        return not (self.tainted and category in TAINT_CATEGORIES)

    def categories_of(self, placeholder: str) -> tuple[str, ...]:
        """The categories of a placeholder's members (§4.5): its own, and those of every match its original was the
        union of. Names only."""
        with self._lock:
            return (placeholder_parts(placeholder)[0], *sorted(self._members.get(placeholder, ())))

    def restores_placeholder_into_tool_calls(self, placeholder: str) -> bool:
        """Whether `placeholder` may be restored inside tool-call arguments right now: only if every member category
        may (a union carries its members' modes, not only its name's), so taint withholds it if any member is a
        SECRET."""
        return all(self.restores_into_tool_calls(category) for category in self.categories_of(placeholder))

    def categories(self) -> dict[str, int]:
        """Placeholder counts by category — counts only, safe for status output."""
        with self._lock:
            return dict(self._counts)


class Restorer:
    """Restores the reply to one request (§4.5) with only the placeholders the plugin emitted into it.

    Text — prose, streamed or not — is restored with every one of them. Tool-call arguments (JSON) are
    restored with the same set less every category whose mode is `prose_only` and, once the session is
    tainted, every `SECRET` placeholder: checked when each tool call is restored, so a taint raised by a
    later request applies too. Holds placeholders
    and their originals in memory only (§6); never shows them."""

    def __init__(self, session: Session, text_map: Mapping[str, str]) -> None:
        self._session = session
        self._text_map = dict(text_map)
        self._text_keys: Keys | None = None  # the text map's keys, compiled at its first scan

    def __repr__(self) -> str:
        return f"Restorer(placeholders={len(self._text_map)})"

    def __bool__(self) -> bool:
        """False when there is nothing to restore."""
        return bool(self._text_map)

    @property
    def emitted(self) -> frozenset[str]:
        """The placeholders this restorer restores (names only)."""
        return frozenset(self._text_map)

    def _tool_map(self) -> dict[str, str]:
        # The taints are read at each tool call (Rust and TypeScript read them once, as the reply starts): either is
        # sound, since every name in this restorer was issued before the reply.
        allowed = self._session.restores_placeholder_into_tool_calls
        return {p: o for p, o in self._text_map.items() if allowed(p)}

    def restore_text(self, text: str) -> str:
        if not self._text_map:
            return text
        if self._text_keys is None:
            self._text_keys = Keys(self._text_map)
        return scan_replace(text, self._text_map, keys=self._text_keys)

    def stream_restorer(self) -> StreamRestorer:
        """Chunk-boundary-safe text restore — one per content block or choice."""
        return StreamRestorer(self._text_map)

    def restore_json(self, value: Any, call: str = "") -> Any:
        """Tool-call arguments as a JSON value (Anthropic `tool_use.input`). `call`: the call's id, by which the session
        remembers what the model wrote (§4.4)."""
        return map_json_with(value, self._restore_call(call, []))

    def restore_json_text(self, raw: str, call: str = "") -> str:
        """Tool-call arguments as JSON text (OpenAI `arguments`)."""
        names: list[str] = []
        restored = map_json_text_with(raw, self._restore_call(call, names)) if raw.strip() else raw
        if restored is None:  # not JSON: it stays, and comes back so
            restored = raw
        with self._session._lock:
            self._session.written.remember(call, restored, Written(text=raw, names=tuple(names)) if names else Written())
        return restored

    def _restore_call(self, call: str, names: list[str]) -> Callable[[str], str]:
        """Restores one string of `call` and remembers what the model wrote; the names restored are added to `names`."""
        tool_map = self._tool_map()
        keys, session = Keys(tool_map), self._session

        def string(text: str) -> str:
            restored, placed = restore_noting(text, tool_map, keys)
            with session._lock:
                session.written.remember(call, restored, Written(placed))
            names.extend(name for _, _, name in placed)
            return restored

        return string

    def json_stream_restorer(self, call: str = "") -> JsonStreamRestorer:
        """Whole-call buffering for one streamed tool call's arguments."""
        return JsonStreamRestorer(self._tool_map(), lambda raw: self.restore_json_text(raw, call))
