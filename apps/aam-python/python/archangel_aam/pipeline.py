"""The request pipeline (docs/aam-plugin.md §5): per outgoing model request, per content
segment, in message order.

| Segment                                            | Treatment                              |
|----------------------------------------------------|----------------------------------------|
| User text                                          | judge `policies.user` → absorb → forward |
| Tool results, files, fetched pages, documents      | judge `policies.document` → absorb → forward |
| What a tool is known to have fetched (`PAGE`)      | the same, every HTML comment censored  |
| Assistant text (history)                           | forward only                           |
| Assistant tool calls (history)                     | as the model wrote them (`_call_string`) |
| System prompt                                      | forward only (judge when `judge_system`) |
| Thinking / reasoning / signed or encrypted blocks  | untouched                              |
| Images, audio, binary                              | untouched                              |

A `Pipeline` is one conversation: it owns the session (placeholders), the judgment cache and
the count-only stats. Hold one per chat id / tab / process, in memory only (§6).

A new placeholder never takes a name already in the request (decided 2026-11-16): every request is walked once more
first (`prepare_request`'s gather pass), which reserves the placeholder-shaped words (`scan.placeholder_words`) of every
text it is handed — judged segments, the system prompt, assistant history and tool-call arguments, decoded — and the
session numbers a new original past them (`Session.absorb`). So a literal `SECRET_1` (an old summary's, a file's, a
paste) is never emitted, and never restored.

Restore only what the plugin sent (§4.5): every `prepare_*` call records the session placeholders it
substitutes into its output — renaming the engine's placeholders (absorb) and forward-mapping
originals, history and tool-call arguments included — and `Prepared.restore` restores the reply with
those alone. For a request built from several calls, pass one `emitted=` set to each and restore with
`session.restorer(emitted)`. Clients that re-send history get its placeholders emitted again, so the
set is per request; a placeholder the caller typed was never substituted, so it stays as typed.

Hybrid mode (§1, `Pipeline(hybrid=...)`, built by `hybrid.attach`): every judged segment whose local verdict is not a
reject goes on to the hosted gate as its local output — the locally cleaned text, placeholders in place — with its
role's built-in policy and the request's `target_model`, and the stricter verdict wins (`hosted.merge`). A request is
walked twice: a gather pass judges each segment locally and queues the new cleaned texts, which go to the hosted gate
in one call, then the pass that sends. One `prepare_*` call is one request; `prepare_request(build)` makes several
(the fields of one API request) one. Merged judgments are cached per session, keyed by `target_model` too, so re-sent
history is never judged again; a hosted failure is never cached.

The judgment cache: text already judged under the same rules is never judged again. One least-recently-used cache per
pipeline, within `cache_bytes` (default 32 MiB, sized for a 20 MB conversation), keyed by a SHA-256 digest of
everything that decides the judgment — the policy id and version, the synced terms' revision, for a merged judgment the
target model, and the text's own digest. It keeps no text: nothing for a judgment that left its text unchanged, the
changed middle otherwise (`_delta`). The TypeScript and Rust pipelines cache the same way.

Failures: a text the engine fails on is refused, whatever `fail_mode` says: the newest user turn is rejected with
`engine.error`, any other segment withheld. The engine is built in, so without a hosted gate `fail_mode` changes
nothing here. A hosted failure refuses the same way with its `hosted.*` signal; `fail_mode: open` keeps the local
verdict — never the raw text — after one no text can cause (`HostedError.open_passes`).
"""


from __future__ import annotations

import functools
import hashlib
import json
import logging
import re
import sys
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, TypeGuard, TypeVar

from .call_values import Found, values_in
from .config import HYBRID_POLICIES, TERM_EXPANDS_PROBLEM, AamConfig, ConfigError, term_expands_too_far
from .engine import ENGINE_ERROR, Action, Engine, EngineError, check_verdict
from .hosted import (
    ADVICE,
    MIXED,
    HostedError,
    Judgment,
    PartlyJudged,
    RemoteWork,
    merge_parts,
    remote_judge_counted,
    shared_judging_version,
)
from .hybrid import UNKNOWN_JUDGING_VERSION, Hybrid, Terms
from .restore import call_id
from .segment import DOCUMENT_SEGMENT, USER_SEGMENT, split_system_reminders
from .session import (
    INJECTION_SIGNAL_PREFIXES,
    MAX_RESERVED,
    PLACEHOLDER_LITERALS_SIGNAL,
    PLACEHOLDERS_EXHAUSTED_SIGNAL,
    TAINT_CATEGORIES,
    PlaceholdersExhausted,
    Restorer,
    Session,
)
from .written import core, map_json_text_with

log = logging.getLogger("archangel_aam")

WITHHELD = "[withheld by Archangel Michael]"
# The last line of the rejection reply when the session's placeholder numbers are used up (the prompt is not at fault).
PLACEHOLDERS_EXHAUSTED_ADVICE = "This session has used up its placeholder numbers: start a new session and try again."

USER = "user"
DOCUMENT = "document"
# What a tool known to fetch or search the web brought back (`prepare_text`): a document whose HTML comments are all
# censored, since a person reading the page sees none. No payload walker tells a page apart yet: they judge it as a
# document.
PAGE = "page"
SYSTEM = "system"
ASSISTANT = "assistant"
# A mid-conversation `role: "system"` message (Anthropic Messages): judged with the document policy whatever
# judge_system says, never a rejection, and it never taints (decided 2026-10-07) — Claude Code relays harness notes and
# user input typed mid-loop this way, so it is not vendor-only text.
SYSTEM_MESSAGE = "system_message"

_ROLE_OF = {
    "user": USER,
    "system": SYSTEM,
    "developer": SYSTEM,
    "assistant": ASSISTANT,
    "model": ASSISTANT,
    "tool": DOCUMENT,
    "function": DOCUMENT,
}
_TEXT_PART_TYPES = frozenset({"text", "input_text", "output_text"})
# Parts that must survive byte for byte (signatures, encrypted content) or are not text. Anthropic's
# web_search_tool_result carries signed `encrypted_content`, so it is untouched too.
_UNTOUCHED_PART_TYPES = frozenset({
    "thinking", "redacted_thinking", "reasoning", "image", "image_url", "input_image", "input_audio", "audio",
    "file", "input_file", "container_upload", "web_search_tool_result",
})
# Signed or API-written blocks (thinking is in _UNTOUCHED_PART_TYPES): forwarded byte for byte, never judged or
# forward-mapped — the API rejects a changed compaction `content` or `signature`. On-demand compaction puts the block
# first in an assistant message of its own or as the first block of the first message, user or assistant.
_SIGNED_TYPES = frozenset({"compaction"})
# Structural parts with no text: tool search's tool_reference (names a deferred tool) and the server search result
# that lists them.
_REFERENCE_PART_TYPES = frozenset({"tool_reference", "tool_search_tool_search_result"})
# The `tool` of an Anthropic tool_addition / tool_removal block that names a declared tool rather than defining one.
_TOOL_REFERENCE_TYPES = frozenset({"tool_reference", "mcp_tool_reference", "mcp_toolset_reference"})
_UNKNOWN_SHAPES_MAX = 32
# Most distinct signal names `Stats.signals` counts.
_SIGNAL_NAMES_MAX = 256
_SHAPE_NAME = re.compile(r"[a-z]+(?:_[a-z0-9]+)*")
_TOKEN_RUN = re.compile(r"[0-9a-f]{8,}")
# Known binary parts: the only parts exempt inside an unknown role.
_BINARY_PART_TYPES = frozenset({
    "image", "image_url", "input_image", "input_audio", "audio", "file", "input_file", "container_upload",
})
# Assistant tool calls (history): forward only.
_TOOL_CALL_PART_TYPES = frozenset({"tool_use", "server_tool_use", "mcp_tool_use", "function_call"})
# Results whose `content` is text or text parts: a document, whatever role carries it.
_RESULT_PART_TYPES = frozenset({"tool_result", "mcp_tool_result"})
# Result payloads whose text fields are documents (Anthropic server tools, search results).
_DOC_CONTAINER_TYPES = frozenset({
    "logs", "web_fetch_result", "search_result", "code_execution_result", "bash_code_execution_result",
    "text_editor_code_execution_result", "text_editor_code_execution_view_result",
    "text_editor_code_execution_create_result", "text_editor_code_execution_str_replace_result",
    "tool_search_tool_result_error",
})
# Keys that hold text in tool and fetch results; used to judge result payloads and to tell whether an
# unknown part carries text (withheld) or not (untouched).
_TEXT_KEYS = frozenset({
    "text", "content", "data", "output", "stdout", "stderr", "title", "snippet", "result", "results", "logs",
    "outputs", "message", "value", "body", "summary", "description", "error", "lines",
})
# Quoted outside text carried on content parts in any role (§5): Anthropic citations (`cited_text`,
# `document_title`, search-result `title`), OpenAI url-citation annotations (`title`). Judged as documents.
_QUOTED_KEYS = frozenset({"cited_text", "document_title", "title"})
# Tool definitions identifiable as MCP (§5, judge_tools: mcp): Claude Code names MCP tools mcp__<server>__<tool>;
# Responses declares MCP servers natively (`type: "mcp"`, with `server_description`); Anthropic's MCP connector
# uses `mcp_toolset`.
_MCP_PREFIX = "mcp__"
_MCP_TOOL_TYPES = frozenset({"mcp", "mcp_toolset"})
# Text fields of a tool definition (top level or under OpenAI chat's `function`), and the JSON schemas whose
# every `description` is judged too.
_TOOL_TEXT_KEYS = ("description", "server_description")
_TOOL_SCHEMA_KEYS = ("parameters", "input_schema")
# OpenAI Responses input items that need no judging (no third-party text; signed or binary).
_UNTOUCHED_ITEM_TYPES = frozenset({
    "reasoning", "item_reference", "compaction", "image_generation_call", "computer_call_output",
    "mcp_approval_response",
})
# Default judgment-cache budget per pipeline: 32 MiB, as in TypeScript and Rust, sized for a 20 MB conversation. It
# holds about 87,000 judgments that changed nothing (ENTRY_BYTES each; one per text, the merged one in hybrid mode), a
# 20 MB conversation whose texts average 240 bytes or more — fewer as judgments change more; the least recently used
# go first past it. The budget is the bound on what the cache holds.
CACHE_BYTES = 32 << 20
# What one cached judgment costs the budget beyond the strings it keeps: its key, its record and the cache's slot
# (about 330 bytes measured), rounded up (tests/test_judgment_cache.py checks it covers what an entry retains).
ENTRY_BYTES = 384
MAX_SEGMENT_BYTES = 1 << 20  # default: a larger segment is not judged (~1 s of engine time) and fails closed
SEGMENT_TOO_LARGE = "aam.segment_too_large"
_PRODUCED_MAX = 4096  # digests of segments this pipeline produced (32 bytes each)
_RESERVED_MAX = 4096  # digests of texts the session reserved (a re-sent one is not scanned again), as _PRODUCED_MAX


CONFIG_INVALID = "config.invalid"


@dataclass(frozen=True)
class Rejection:
    """The newest user turn was rejected. `text` is the synthesized assistant reply (§5). `problems` lists
    what is wrong with an invalid config (§6) — field names and rules, never values."""

    signals: tuple[str, ...]
    problems: tuple[str, ...] = ()

    @property
    def text(self) -> str:
        if self.problems:
            return (
                "Archangel Michael blocked this prompt. It never reached the model.\n"
                f"Signals: {', '.join(self.signals)}\n"
                f"Problems: {'; '.join(self.problems)}\n"
                "Fix these settings and try again."
            )
        return (
            "Archangel Michael blocked this prompt. It never reached the model.\n"
            f"Signals: {', '.join(self.signals) or ENGINE_ERROR}\n"  # one that names nothing: an engine that failed
            # When hosted judging failed (hybrid mode) the last line says why and what to do: the prompt is not at
            # fault. Nor is it when the session's placeholder numbers are used up.
            f"{next((ADVICE[s] for s in self.signals if s in ADVICE), self._advice())}"
        )

    def _advice(self) -> str:
        if PLACEHOLDERS_EXHAUSTED_SIGNAL in self.signals:
            return PLACEHOLDERS_EXHAUSTED_ADVICE
        return "Edit the prompt and try again."


def config_rejection(error: Exception) -> Rejection:
    """§6: an invalid config fails closed whatever `fail_mode` says — judge nothing, reject every send with
    `config.invalid`. ConfigError messages name fields and rules, never values."""
    if isinstance(error, ConfigError):
        problems = error.problems
    else:
        problems = (str(error) if isinstance(error, ValueError) else "invalid configuration",)
    return Rejection((CONFIG_INVALID,), problems)


@dataclass(frozen=True)
class Prepared:
    """The result of preparing one outgoing request. `payload` is what to send upstream
    (None when rejected); `session` is the session it was prepared against; `restore` restores the
    reply with only the placeholders this call emitted (§4.5), against that session — so a `reset()`
    in between cannot strand the call's placeholders."""

    payload: Any
    rejection: Rejection | None = None
    session: Session | None = field(default=None, repr=False, compare=False)
    restore: Restorer | None = field(default=None, repr=False, compare=False)


@dataclass
class Stats:
    """Counts only — never values (§6)."""

    judged: int = 0
    cache_hits: int = 0
    rejected: int = 0
    withheld: int = 0
    engine_errors: int = 0
    by_action: Counter = field(default_factory=Counter)  # (role, action) -> n
    obfuscated: Counter = field(default_factory=Counter)  # placeholder category -> n
    signals: Counter = field(default_factory=Counter)  # signal name -> n
    tainted: bool = False  # §4.5: an injection signal in a document stopped SECRET restores into tool calls
    # More placeholder-shaped literals than the session reserves (aam.placeholder_literals): tool calls stopped
    # receiving values of any category.
    placeholder_literals: bool = False
    # Hybrid mode: segments judged on the hosted gate (re-sent ones come from the cache), the calls (one per request
    # that had new segments), segments it gave no usable verdict on, and the time spent waiting for it.
    hosted_judged: int = 0
    hosted_calls: int = 0
    hosted_errors: int = 0
    # Hybrid mode: hosted calls (one per request with new segments) that needed a retry after a transient refusal (a
    # rate limit, 503, a reset connection), and the retries they made (each re-sent attempt once).
    hosted_calls_retried: int = 0
    hosted_retries: int = 0
    hosted_ms: float = 0.0
    # Hybrid mode, fail_mode open: requests judged while the account's terms were not synced (the terms in force).
    hosted_unsynced: int = 0
    # Roles and part types AAM does not know ("role narrator", "block future_block"), sanitised names only: withheld
    # when they carried text; named so the next new shape a client sends is visible rather than silent (§5).
    unknown_shapes: set[str] = field(default_factory=set)

    def count_signals(self, names: Iterable[str]) -> None:
        """Count signal names, at most `_SIGNAL_NAMES_MAX` distinct ones (a hosted gate's names are checked but
        unbounded across requests); the rest count under "(other)"."""
        for name in names:
            if name in self.signals or len(self.signals) < _SIGNAL_NAMES_MAX:
                self.signals[name] += 1
            else:
                self.signals["(other)"] += 1

    def unknown_shape(self, kind: str, name: Any) -> None:
        if len(self.unknown_shapes) < _UNKNOWN_SHAPES_MAX:
            self.unknown_shapes.add(f"{kind} {shape_name(name)}")

    def summary(self) -> str:
        parts = [f"judged {self.judged} prompt{'s' if self.judged != 1 else ''}"]
        if self.obfuscated:
            cats = ", ".join(f"{c} ×{n}" for c, n in sorted(self.obfuscated.items()))
            total = sum(self.obfuscated.values())
            parts.append(f"{total} value{'s' if total != 1 else ''} obfuscated ({cats})")
        for (role, action), n in sorted(self.by_action.items()):
            if action in (Action.CENSOR.value, Action.REDACT.value):
                where = " in a tool result" if role == DOCUMENT else ""
                parts.append(f"{n} {action}ed{where}")
        if self.rejected:
            parts.append(f"{self.rejected} rejected")
        if self.withheld:
            parts.append(f"{self.withheld} withheld from history")
        if self.engine_errors:
            parts.append(f"{self.engine_errors} engine error{'s' if self.engine_errors != 1 else ''}")
        if self.hosted_errors:
            parts.append(f"{self.hosted_errors} hosted errors")
        if self.hosted_calls_retried:
            parts.append(f"{self.hosted_calls_retried} hosted call{'s' if self.hosted_calls_retried != 1 else ''} "
                         f"retried ({self.hosted_retries} retr{'y' if self.hosted_retries == 1 else 'ies'})")
        if self.hosted_unsynced:
            parts.append(f"{self.hosted_unsynced} request{'s' if self.hosted_unsynced != 1 else ''} judged without the "
                         "account's synced terms")
        if self.hosted_calls:
            parts.append(f"{self.hosted_judged} judged on the hosted gate in {self.hosted_calls} "
                         f"call{'s' if self.hosted_calls != 1 else ''} ({int(self.hosted_ms)} ms waiting)")
        if self.unknown_shapes:
            parts.append("unknown shapes: " + ", ".join(sorted(self.unknown_shapes)))
        if self.tainted:
            parts.append(f"after an injection signal in a document, tool calls got {'/'.join(sorted(TAINT_CATEGORIES))} "
                         "placeholders, not values (taint does not stop an agent with a shell)")
        if self.placeholder_literals:
            parts.append(f"past {MAX_RESERVED} placeholder-shaped literals, tool calls got placeholders, not values "
                         f"({PLACEHOLDER_LITERALS_SIGNAL})")
        parts.append("nothing written to disk")
        return " · ".join(parts)


def shape_name(name: Any) -> str:
    """A role or type name as the summary may show it, else "(unnamed)": lowercase words joined by single underscores
    ([a-z]+(_[a-z0-9]+)*, at most 48), so digits only after an underscore, and no run of 8+ hex characters holding a
    letter (a hash or token; an all-digit run such as a dated type's _20260101 is fine). It comes from the request, so
    anything that could be text or a token is never echoed (as Rust's `shape_name`)."""
    if not isinstance(name, str) or len(name) > 48 or not _SHAPE_NAME.fullmatch(name):
        return "(unnamed)"
    if any(not run.isdigit() for run in _TOKEN_RUN.findall(name)):
        return "(unnamed)"
    return name


# How a judgment's output differs from the text judged (`_delta`): None when not at all, else the number of characters
# it shares with the text's start and end, and what is between them.
_Delta = tuple[int, int, str] | None


def _delta(text: str, output: str) -> _Delta:
    """The `_Delta` that rebuilds `output` from `text` (`_rebuild`)."""
    if output == text:
        return None
    limit = min(len(text), len(output))
    head = 0
    while head < limit and text[head] == output[head]:
        head += 1
    tail = 0
    while tail < limit - head and text[-1 - tail] == output[-1 - tail]:
        tail += 1
    return head, tail, output[head:len(output) - tail]


def _rebuild(text: str, delta: _Delta) -> str:
    """The output `delta` (from `_delta(text, output)`) describes, rebuilt from the same `text`."""
    if delta is None:
        return text
    head, tail, middle = delta
    return text[:head] + middle + text[len(text) - tail:]


def _delta_bytes(delta: _Delta) -> int:
    return 0 if delta is None else 64 + sys.getsizeof(delta[2])


_NO_SIGNALS: tuple[str, ...] = ()
_NONE_EMITTED: frozenset[str] = frozenset()


@dataclass
class _Judged:
    """A judgment folded into the session, as a request uses it: placeholders only, never the request map or the
    original."""

    action: Action
    session_text: str | None = field(repr=False)  # output_prompt after absorb (session placeholders); None on reject
    signals: tuple[str, ...]
    # Session placeholders absorb's renaming put into session_text: emitted again each time it is sent.
    emitted: frozenset[str] = frozenset()
    # forward(session_text) at a forward-map size, with the placeholders it emitted: the session's forward
    # map only grows, so its size identifies the version and a re-sent segment skips the scan.
    forwarded: tuple[int, str, frozenset[str]] | None = field(default=None, repr=False)
    key: bytes | None = None  # its cache key while it is cached
    text: str = field(default="", repr=False)  # the text judged (what the cache's deltas are from)
    gen: int = 0  # the request it was judged or found in


@dataclass(slots=True, repr=False)
class _Stored:
    """A `_Judged` as the cache keeps it: its texts as deltas from the text judged, which a lookup has in hand.
    Radioactive (the deltas hold output text): its `repr` shows no text."""

    action: Action
    session: _Delta  # session_text from the text judged (unused on reject)
    signals: tuple[str, ...]
    emitted: frozenset[str]
    # forward(session_text) as a delta from session_text, at forward-map version `fwd_version` (-1: none yet).
    fwd_version: int
    fwd_delta: _Delta
    fwd_emitted: frozenset[str]
    gen: int = 0  # the request that last used it (`Pipeline._generation`)

    def __repr__(self) -> str:
        return f"_Stored({self.action.value}, {self.nbytes} bytes)"

    @staticmethod
    def of(judged: _Judged) -> _Stored:
        text = judged.text
        session = None if judged.session_text is None else _delta(text, judged.session_text)
        version, delta, placeholders = -1, None, _NONE_EMITTED
        if judged.forwarded is not None and judged.session_text is not None:
            version, out, placeholders = judged.forwarded
            delta = _delta(judged.session_text, out)
        return _Stored(judged.action, session, judged.signals or _NO_SIGNALS, judged.emitted or _NONE_EMITTED, version,
                       delta, placeholders or _NONE_EMITTED, judged.gen)

    def judged(self, text: str, key: bytes) -> _Judged:
        session_text = None if self.action is Action.REJECT else _rebuild(text, self.session)
        forwarded = None
        if self.fwd_version >= 0 and session_text is not None:
            forwarded = (self.fwd_version, _rebuild(session_text, self.fwd_delta), self.fwd_emitted)
        return _Judged(self.action, session_text, self.signals, self.emitted, forwarded, key, text, self.gen)

    @property
    def nbytes(self) -> int:
        """What it costs the budget (approximate): nothing beyond `ENTRY_BYTES` for an unchanged text."""
        n = ENTRY_BYTES + _delta_bytes(self.session) + _delta_bytes(self.fwd_delta)
        for strings in (self.signals, self.emitted, self.fwd_emitted):
            n += sum(48 + sys.getsizeof(x) for x in strings)
        return n


@dataclass
class _Treated:
    text: str
    rejection: Rejection | None = None


class _Exhausted(Exception):
    """A category's placeholder numbers are used up: the segment is refused whatever `fail_mode` says."""


class _HostedFailure(Exception):
    """Hybrid mode: the hosted gate gave no usable verdict, or (closed) the account's terms are not synced."""

    def __init__(self, error: HostedError) -> None:
        super().__init__(error.value)
        self.error = error


CacheKey = bytes  # a SHA-256 digest (`Pipeline._cache_key`)

# `Pipeline._cache_key`'s default: the request's judging version for the policy and target model.
_THE_REQUESTS = object()


@dataclass
class _Request:
    """One request in progress (under the pipeline lock): its target model and terms snapshot, and in hybrid mode the
    gather pass's work. `local` and `merged` hold this request's judgments with their per-request maps — radioactive,
    in memory for this request only, never cached or shown."""

    target_model: str | None
    terms: Terms
    generation: int = 0  # this request's number (`Pipeline._generation`)
    gathering: bool = False
    local: dict[tuple[str, bytes], Judgment | EngineError] = field(default_factory=dict, repr=False)
    queued: list[tuple[CacheKey, Judgment, str]] = field(default_factory=list, repr=False)
    queued_keys: set[CacheKey] = field(default_factory=set, repr=False)
    merged: dict[CacheKey, Judgment] = field(default_factory=dict, repr=False)
    # The hosted gate's judging versions this request keys merged judgments by, by (policy id, target model), taken
    # once at its start (`Hybrid.judging_versions`): what its verdicts carry applies from the next request.
    judging: dict[tuple[str, str | None], str | None] = field(default_factory=dict)
    versioned: bool = False  # whether the gate had sent a judging version when the request began
    # Each merged judgment's judging version, as its verdicts carry it (`MIXED` when they differ: not kept).
    merged_versions: dict[CacheKey, object] = field(default_factory=dict)
    # This request's judgments by key: its passes share them even when the cache is too small to keep them all.
    judged: dict[CacheKey, _Judged] = field(default_factory=dict, repr=False)
    failed: dict[CacheKey, PartlyJudged] = field(default_factory=dict)


T = TypeVar("T")


def _is_dict(x: Any) -> TypeGuard[dict[Any, Any]]:
    return isinstance(x, dict)


def _is_binary(part: dict) -> bool:
    """A part whose payload is not text: a non-text media type, or a base64 / URL / file source."""
    for key in ("media_type", "mime_type"):
        mt = part.get(key)
        if isinstance(mt, str) and not (mt.startswith("text/") or mt.endswith(("json", "xml"))):
            return True
    source = part.get("source")
    return _is_dict(source) and source.get("type") in ("base64", "url", "file")


def _withheld_shape(value: Any) -> Any:
    """What a value of an unknown shape becomes (as Rust's `withheld_shape`): a string becomes the withheld
    marker; a dict keeps only its `type`, and only when that reads as an API type name (`shape_name`), and loses
    everything else — values, nested dicts, ids, names and key names alike, none of which can be told from text or a
    token — for one `text` entry holding the marker. None: nothing to withhold (an empty string, a number, a dict
    holding only such a `type`)."""
    if isinstance(value, str):
        return WITHHELD if value else None
    if isinstance(value, list):
        out = [_withheld_shape(v) for v in value]
        return [w if w is not None else v for w, v in zip(out, value)] if any(w is not None for w in out) else None
    if _is_dict(value):
        kept = {k: v for k, v in value.items() if k == "type" and isinstance(v, str) and shape_name(v) == v}
        return {**kept, "text": WITHHELD} if len(kept) != len(value) else None
    return None


# What stands for a known word of a tool call's string, with a number, while the engine looks for what a word names: a
# password by its look, but one that nothing gives away where no word names it. Each is another one, since the engine hides
# the repeats of a password.
_STAND_IN = "Tiger"
# What a string in one piece doesn't hold: control characters and what JSON escapes. One is read with what stands beside it
# and may name it (`_Beside`).
_NOT_ONE_PIECE = re.compile(r'[\x00-\x1f"\\]')
# The longest of them, in bytes: some login tokens and client secrets have over a thousand.
_ONE_PIECE = 4096


class _Words(str):
    """The words of the command before a string: `curl -u` in `["curl", "-u", "jane:…"]`."""


# What stands beside a string of a tool call and may name what it is: the key it stands under (a list's strings under the
# list's), the `name` beside its `value`, or the words of the command before it.
_Beside = str | None
_COMMAND_WORD = re.compile(r'[^\x00- "\\]+')


def _around(text: str, beside: _Beside) -> tuple[str, str]:
    """What is read before and behind `text` for what stands beside it."""
    if beside is None or _NOT_ONE_PIECE.search(text) or len(text.encode("utf-8", "surrogatepass")) > _ONE_PIECE:
        return "", ""
    if isinstance(beside, _Words):
        return f"{beside} ", ""
    return "{" + json.dumps(beside, ensure_ascii=False) + ':"', '"}'


def _words_before(items: list[Any], i: int) -> _Words | None:
    """The words of a command, a list of them, that say what its `i`th is: the program, the next one (`docker login`) and the
    one right before. Only for an option or what stands behind one."""
    def word(value: Any) -> str | None:
        one = isinstance(value, str) and len(value.encode("utf-8", "surrogatepass")) <= 64 and _COMMAND_WORD.fullmatch(value)
        return value if one else None

    text, last = items[i], word(items[i - 1]) if i else None
    if not isinstance(text, str) or " " in text or last is None or not (last.startswith("-") or text.startswith("-")):
        return None
    program, second = word(items[0]), word(items[1]) if i > 2 else None
    if program is None:
        return None
    return _Words(" ".join([program, *([second] if second else []), *([last] if i > 1 else [])]))


def _name_beside(pairs: Iterable[tuple[str, Any]]) -> str | None:
    """The name that an object gives beside its `value`: `{"name": "DB_PASSWORD", "value": "…"}`."""
    given = {k: v for k, v in pairs if isinstance(v, str)}
    return next((given[k] for k in ("name", "Name", "key", "Key") if k in given), None)


def _named(key: str, value: Any, name: str | None) -> str:
    """What names the `value` under `key` of an object with the name `name`."""
    return name if name is not None and key in ("value", "Value") and isinstance(value, str) else key


def _in_text(start: int, end: int, before: int, text: str, words: list[tuple[int, int, str]]) -> tuple[int, int] | None:
    """A place in the string the engine read, in `text`: that string began `before` characters earlier, and stand-ins stood
    for `words`. A sign the engine took for a part of a known word (`PASSWORD=sunflower,`) is none. None: beside `text`."""
    def of(at: int, is_end: bool) -> int:
        asked = own = 0  # where the text behind the last word begins, in both
        for k, (a, b, _) in enumerate(words):
            begins = asked + a - own
            if at < begins or (is_end and at == begins):
                break
            asked, own = begins + len(_STAND_IN) + len(str(1001 + k)), b
            if at < asked:
                return b if is_end else a
        return min(own + at - asked, len(text))

    start, end = of(max(0, start - before), False), of(max(0, end - before), True)
    for a, b, _ in words:
        if start <= a and b <= end and not any(c.isalnum() for c in text[start:a] + text[b:end]):
            return a, b
    return (start, end) if start < end else None


def _replaced(text: str, places: Iterable[tuple[int, int, str]]) -> str:
    """`text` with other strings in some places (start, end, string), in order."""
    out: list[str] = []
    at = 0
    for start, end, with_ in places:
        out += (text[at:start], with_)
        at = end
    return "".join((*out, text[at:]))


def _members_of(raw: str) -> Iterator[_Beside]:
    """For each string token of the JSON document `raw`, in order, what stands beside it (None for a key itself, and for one
    under none). Raises ValueError when `raw` isn't JSON."""
    members: list[_Beside] = []

    def walk(value: Any, beside: _Beside) -> None:
        if isinstance(value, str):
            members.append(beside)
        elif isinstance(value, _Pairs):
            name = _name_beside(value)
            for k, v in value:
                members.append(None)
                walk(v, _named(k, v, name))
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(v, _words_before(value, i) or beside)

    walk(json.loads(raw, object_pairs_hook=_Pairs), None)
    return iter(members)


class _Pairs(list[tuple[str, Any]]):
    """A JSON object as its pairs, repeated keys included."""


Segmenter = Callable[[str], list[tuple[str, str]]]


class Emitted(set[str]):
    """One request's emitted placeholders (§4.5), shared by every prepare call of that request via `emitted=`.
    A rejection closes it: it is emptied and every later addition is ignored, so the prepare calls a caller
    still makes after a rejected one (a system prompt, tool definitions) cannot refill it — the TS
    `AamRequest.emitted` does the same. Names only, never originals."""

    closed = False

    def close(self) -> None:
        self.closed = True
        self.clear()

    def add(self, placeholder: str) -> None:
        if not self.closed:
            super().add(placeholder)

    def update(self, *others: Any) -> None:
        if not self.closed:
            super().update(*others)

    # `|=` and `^=` must return this same set, closed flag included, where set's `|` and `^` return a new
    # one; typeshed reads that as incompatible signatures, hence the two narrow ignores.
    def __ior__(self, other: Any) -> Emitted:  # type: ignore[override,misc]  # noqa: PYI034
        self.update(other)
        return self

    def symmetric_difference_update(self, other: Any) -> None:
        if not self.closed:
            super().symmetric_difference_update(other)

    def __ixor__(self, other: Any) -> Emitted:  # type: ignore[override,misc]  # noqa: PYI034
        self.symmetric_difference_update(other)
        return self
_DEFAULT: Any = object()  # "use the pipeline's own segmenter"


# What the non-`Prepared` prepare_* methods return under an invalid config (the integrations reject the
# request before they get here; these keep anything unjudged from going out if one is called anyway).
_BLOCKED_RESULT: dict[str, Any] = {"prepare_system": WITHHELD, "prepare_tools": [], "prepare_prediction": None,
                                   "prepare_prompt": None}


def _locked(method: Callable[..., Any]) -> Callable[..., Any]:
    """One request at a time per pipeline (a shared pipeline is used from several threads, e.g. Circuitry's
    tree flow), with an optional per-call `segmenter=` and `emitted=` (a set the placeholders this call
    emits are added to; a fresh `Emitted` per call by default, the caller's when nested; emptied when the call
    is rejected, and closed to later additions when it is an `Emitted` — pass one to share it across the prepare
    calls of a request); a `Prepared` result carries the session it was prepared against and the restorer for exactly
    what this call emitted — nothing, when it was rejected.

    A call outside `prepare_request` is a request of its own (`target_model=` names its model, for hybrid mode); inside
    one, it is part of that request. In hybrid mode's gather pass nothing is emitted: the caller's set is not touched."""

    @functools.wraps(method)
    def run(self: Pipeline, *args: Any, segmenter: Segmenter | None = _DEFAULT, emitted: set[str] | None = None,
            target_model: str | None = None, **kwargs: Any) -> Any:
        if self.config_error is not None:  # §6: an invalid config judges nothing and blocks every send
            if method.__name__ in _BLOCKED_RESULT:
                return _BLOCKED_RESULT[method.__name__]
            return Prepared(None, self.config_error, self.session, self.session.restorer(()))
        with self._lock:
            if self._request is None:
                return self.prepare_request(
                    functools.partial(run, self, *args, segmenter=segmenter, emitted=emitted, **kwargs),
                    target_model=target_model)
            gathering = self._request.gathering
            outer = self._active_segmenter
            outer_emitted = self._emitted
            if segmenter is not _DEFAULT:
                self._active_segmenter = segmenter
            if outer_emitted is not None:
                collected = outer_emitted if gathering or emitted is None else emitted
            else:
                collected = Emitted() if gathering or emitted is None else emitted
            self._emitted = collected
            try:
                result = method(self, *args, **kwargs)
            finally:
                self._active_segmenter = outer
                self._emitted = outer_emitted
            if gathering:  # discarded by `prepare_request`; nothing to restore
                if isinstance(result, Prepared):
                    return Prepared(result.payload, result.rejection, self.session, self.session.restorer(()))
                return result
            if isinstance(result, Prepared):
                if result.rejection is not None:
                    # A rejected request never reaches the model, so it emitted nothing (§4.5) — not even what
                    # its re-sent history was forward-mapped to before the rejected newest turn. An `Emitted`
                    # set also refuses what the request's later prepare calls would add.
                    if isinstance(collected, Emitted):
                        collected.close()
                    else:
                        collected.clear()
                return Prepared(result.payload, result.rejection, self.session, self.session.restorer(collected))
            return result

    return run


class Pipeline:
    def __init__(
        self,
        config: AamConfig | None = None,
        *,
        engine: Engine | None = None,
        session: Session | None = None,
        segmenter: Segmenter | None = None,
        max_segment_bytes: int = MAX_SEGMENT_BYTES,
        cache_bytes: int = CACHE_BYTES,
        config_error: Rejection | None = None,
        hybrid: Hybrid | None = None,
    ) -> None:
        """`max_segment_bytes` (UTF-8) caps what is judged: a larger segment fails closed whatever the
        fail mode — the newest user turn is rejected (`aam.segment_too_large`), anything else withheld.
        `cache_bytes` bounds the judgment cache (default 32 MiB, a 20 MB conversation; the least recently used
        judgments go first past it); worst-case memory for a store of pipelines is `max_conversations × cache_bytes`.

        `segmenter` splits a user or system string into `(role, text)` segments, for tools that
        splice documents into a message (Open WebUI wraps retrieved chunks in `<source>` tags; see
        `archangel_aam.segment`): document segments are judged with the document policy and can never
        reject. It is the default for every call; the `prepare_*` methods take `segmenter=` to override
        it for one call (None to judge the whole string by its role).

        `hybrid` (from `hybrid.attach`, shared by the pipelines of one integration) turns on hybrid mode (§1): the
        hosted gate after the local engine, and the account's synced terms. Both policies must then be `aam.user` or
        `aam.document`."""
        self._segmenter = segmenter
        self._active_segmenter = segmenter
        # The emitted set of the prepare_* call in progress (under the lock); None between calls.
        self._emitted: set[str] | None = None
        # Set when the config was invalid: every prepare_* call is rejected with it (see `from_config`).
        self.config_error = config_error
        self.config = config or AamConfig()
        if config_error is None:
            # A config built in code keeps gate-core's term limit too (`load_config` checks a parsed one): a longer
            # category's names could not be told from a planted word, which the session ignores.
            for i, term in enumerate(self.config.custom_terms):
                if len(term.category.encode("utf-8", "surrogatepass")) > 256:  # bytes, as gate-core counts
                    raise ConfigError(f"custom_terms[{i}].category is over 256 bytes")
            # ...and the cap every port keeps on a term's normalised form (gate-core's): every term past it.
            expanding = [f"custom_terms[{i}].value {TERM_EXPANDS_PROBLEM}"
                         for i, term in enumerate(self.config.custom_terms) if term_expands_too_far(term.value)]
            if expanding:
                raise ConfigError(*expanding)
        self.hybrid = hybrid if config_error is None else None
        if self.hybrid is not None:
            for setting, policy in (("policies.user", self.config.policy_user),
                                    ("policies.document", self.config.policy_document)):
                if policy not in HYBRID_POLICIES:
                    raise ConfigError(f"remote.url is set, but {setting} is a policy that masks nothing, so "
                                      "private values would leave this computer: use aam.user or aam.document")
        # The request in progress (under the lock): its target model, its terms and hybrid mode's work.
        self._request: _Request | None = None
        self.engine = engine or Engine()
        self.session = session if session is not None else Session()
        self._configure(self.session)
        self.stats = Stats()
        if max_segment_bytes <= 0 or cache_bytes < 0:
            raise ValueError("max_segment_bytes must be positive and cache_bytes non-negative")
        self.max_segment_bytes = max_segment_bytes
        self.cache_bytes = cache_bytes
        self._cache: OrderedDict[CacheKey, _Stored] = OrderedDict()
        self._cached_bytes = 0
        self._generation = 0  # requests so far (the cache never evicts what the current one used)
        self._shared: PipelineStore | None = None  # the store whose budget this cache shares
        # (role, digest of an output this pipeline produced) -> forward-map size it was forwarded at
        self._produced: OrderedDict[tuple[str, bytes], int] = OrderedDict()
        # Digests of texts the session reserved (`_reserve`): a re-sent one is not scanned again. Forgotten with the
        # session.
        self._reserved: OrderedDict[bytes, None] = OrderedDict()
        self._reserved_for: Session | None = None
        # Where the values stand in the strings of tool calls that nobody remembered (`_values_in_call`), by what decided
        # the judgment: places, never a text.
        self._call_places: OrderedDict[tuple[str, str, int, bytes], tuple[Found, ...]] = OrderedDict()
        self._lock = threading.RLock()

    @classmethod
    def from_config(cls, config: AamConfig | None = None, **kwargs: Any) -> Pipeline:
        """A pipeline for `config`, or for the config file (§7) when None. If that config is invalid the
        pipeline judges nothing and rejects every send with `config.invalid` — whatever `fail_mode` says,
        and never with defaults, which would silently drop the user's custom terms (§6). With `remote.url` set it
        judges in hybrid mode (§1); a hybrid problem (no key, a sync the key may not make under `fail_mode: closed`)
        is an invalid config too."""
        from .config import load_config
        from .hybrid import attach

        try:
            config = load_config() if config is None else config
            if "hybrid" not in kwargs:
                kwargs["hybrid"] = attach(config)
            return cls(config, **kwargs)
        except ConfigError as exc:
            log.error("AAM config is invalid; every send is rejected (config.invalid)")
            kwargs.pop("hybrid", None)
            return cls(AamConfig(), config_error=config_rejection(exc), **kwargs)

    def __repr__(self) -> str:
        return f"Pipeline(session={self.session!r}, judged={self.stats.judged})"

    def reset(self) -> None:
        """Start a fresh conversation in place: new session, empty cache, zeroed counts. Calls already
        prepared keep restoring against their own `Prepared.session`."""
        with self._lock:
            self.session = self._configure(Session())
            self.stats = Stats()
            self._charge(-self._cached_bytes)
            self._cache.clear()
            self._produced.clear()
            self._reserved.clear()
            self._call_places.clear()

    def _configure(self, session: Session) -> Session:
        """Give the session this config's tool-call restore modes (§4.5, `restore.tool_calls` / `.categories`)."""
        session.tool_calls = self.config.restore_tool_calls
        session.tool_call_categories = dict(self.config.restore_categories)
        return session

    # ------------------------------------------------------------------ segments

    def _policy_for(self, role: str) -> str:
        return self.config.policy_user if role == USER else self.config.policy_document

    def _policy_version(self, policy: str) -> str:
        version = getattr(self.engine, "policy_version", None)
        return version(policy) if callable(version) else ""

    def _cache_key(self, role: str, digest: bytes, judging: object = _THE_REQUESTS) -> CacheKey:
        """A SHA-256 digest of everything that decides the judgment, each part with its length: the role, its policy's
        id and version, the terms revision, whether it is merged with the hosted gate's (hybrid mode, terms synced), for
        which target model (None: the gate's general pack) and under which of its judging versions (the request's, or
        `judging` when given: the version a new merged judgment's verdicts carry; None: none known), and the
        segment's own digest."""
        request = self._request
        assert request is not None  # every judging path runs inside a request (`_locked`)
        terms = request.terms
        policy = self._policy_for(role)
        h = hashlib.sha256()

        def part(b: bytes) -> None:
            h.update(len(b).to_bytes(8, "little"))
            h.update(b)

        part(role.encode())
        part(policy.encode("utf-8", "surrogatepass"))
        part(self._policy_version(policy).encode("utf-8", "surrogatepass"))
        part(terms.rev.to_bytes(8, "little", signed=True))
        if not self._judges_hosted(terms):
            part(b"local")
        else:
            if request.target_model is None:
                part(b"merged, general")
            else:
                part(b"merged, for")
                part(request.target_model.encode("utf-8", "surrogatepass"))
            version: object
            if judging is _THE_REQUESTS:
                # A pair with no version on a gate that sends them matches nothing kept before it did.
                version = request.judging.get((policy, request.target_model))
                if version is None and request.versioned:
                    version = UNKNOWN_JUDGING_VERSION
            else:
                version = judging
            if version is None:
                part(b"no judging version")
            else:
                assert isinstance(version, str)
                part(b"judging version")
                part(version.encode("utf-8", "surrogatepass"))
        part(digest)
        return h.digest()

    def _judges_hosted(self, terms: Terms) -> bool:
        """Hybrid mode with the terms synced — or not, under `fail_mode: open`, which judges on the hosted gate with
        the terms in force (closed sends nothing until a sync succeeds)."""
        return self.hybrid is not None and (terms.sync_problem is None or self.config.fail_mode == "open")

    def _local(self, text: str, role: str, digest: bytes) -> Judgment:
        """Step `local_judge`: the engine's verdict on the raw segment, as plain data; once per request (the gather
        pass's judgment is the sending pass's). Raises `EngineError` for an engine failure or a malformed verdict."""
        request = self._request
        assert request is not None
        memo = request.local.get((role, digest))
        if isinstance(memo, EngineError):
            raise memo
        if memo is not None:
            return memo
        try:
            page = {"page": True} if role == PAGE else {}  # an engine of the caller's own may not take it
            verdict = check_verdict(self.engine.judge(text, self._policy_for(role), request.terms.terms,
                                                      names=self.config.names, **page))
        except EngineError as exc:
            request.local[(role, digest)] = exc
            raise
        judgment = request.local[(role, digest)] = Judgment.of(verdict, text, request.terms.terms)
        return judgment

    def _needs_hosted(self, local: Judgment) -> bool:
        """Whether `local` goes on to the hosted gate: hybrid mode, terms synced (or, under `fail_mode: open`, not), and
        a local verdict that sends something."""
        request = self._request
        return (request is not None and self._judges_hosted(request.terms)
                and local.action is not Action.REJECT and local.output != "")

    def _gather(self, text: str, role: str, digest: bytes) -> None:
        """The gather pass (hybrid mode): judge locally, queue a new cleaned text for the hosted gate."""
        request = self._request
        assert request is not None
        key = self._cache_key(role, digest)
        if key in request.judged or key in request.merged or key in request.failed or key in request.queued_keys:
            return
        hit = self._cache.get(key)
        if hit is not None:  # pinned for this request's other passes
            self._cache.move_to_end(key)
            hit.gen = request.generation
            self.stats.cache_hits += 1
            request.judged[key] = hit.judged(text, key)
            return
        try:
            local = self._local(text, role, digest)
        except EngineError:
            return
        if self._needs_hosted(local):
            request.queued_keys.add(key)
            request.queued.append((key, local, self._policy_for(role)))

    def _flush(self) -> None:
        """Send the queued cleaned texts to the hosted gate in one call (steps `remote_judge` and `merge_parts`); keep
        the merged judgments and the failures for this request."""
        request = self._request
        if request is None or not request.queued or self.hybrid is None:
            return
        queued, request.queued = request.queued, []
        request.queued_keys.clear()
        started = time.monotonic()
        results, retries = remote_judge_counted(
            self.hybrid.gate, [RemoteWork(local.output, policy) for _, local, policy in queued], request.target_model)
        elapsed_ms = (time.monotonic() - started) * 1000
        self.stats.hosted_calls += 1
        self.stats.hosted_calls_retried += int(retries > 0)
        self.stats.hosted_retries += retries
        self.stats.hosted_judged += len(queued)
        self.stats.hosted_ms += elapsed_ms
        failed: set[str] = set()
        # Every version the call's verdicts carry is noted before any answer is kept, so a version-less answer is
        # never kept from a call that shows the gate sends versions, whatever the order.
        judgments = [merge_parts(local, result) for (_, local, _), result in zip(queued, results)]
        for (_, _, policy), result, merged in zip(queued, results, judgments):
            if result.failed is None or not isinstance(merged, PartlyJudged):
                version = shared_judging_version([v for _, v in result.pieces] + [v for _, v in result.probes])
                if isinstance(version, str):
                    self.hybrid.note_judging_version(policy, request.target_model, version)
        for (key, _, policy), result, merged in zip(queued, results, judgments):
            if isinstance(merged, PartlyJudged):
                self.stats.hosted_errors += 1
                failed.add(merged.error.value)
                request.failed[key] = merged
            else:
                request.merged[key] = merged
                version = shared_judging_version(
                    [v for _, v in result.pieces] + [v for _, v in result.probes])
                request.merged_versions[key] = version
                if version is not MIXED:
                    assert version is None or isinstance(version, str)
                    if not self.hybrid.note_judging_version(policy, request.target_model, version):
                        request.merged_versions[key] = MIXED  # none from a gate that sends them: not kept
        log.debug("judged on the hosted gate segments=%d ms=%d target_model=%s", len(queued), elapsed_ms,
                  request.target_model)
        if failed:
            log.warning("the hosted gate gave no verdict (%s; fail_mode=%s): closed judging refuses, open judging "
                        "keeps the local verdict unless the text may be the cause", ",".join(sorted(failed)), self.config.fail_mode)

    def _final(self, text: str, role: str, digest: bytes, key: CacheKey) -> tuple[Judgment, CacheKey | None]:
        """The judgment a segment is sent by, and the key it is cached under (None: not cached): the local one, merged
        with the hosted gate's in hybrid mode. A merged judgment is kept under the judging version its verdicts carry
        (the next request keys by it), and not at all when they differ. A hosted failure raises `_HostedFailure`; under
        `fail_mode: open` the local judgment stands after one no text can cause (`HostedError.open_passes`), with
        what the gate asked for in the parts it answered (`PartlyJudged`), never cached, so the next request asks
        again."""
        local = self._local(text, role, digest)
        request = self._request
        if self.hybrid is None or request is None or local.action is Action.REJECT or not local.output:
            return local, key
        fail_open = self.config.fail_mode == "open"
        if request.terms.sync_problem is not None and not fail_open:
            raise _HostedFailure(request.terms.sync_problem)  # closed sends nothing until a sync succeeds
        if key not in request.merged and key not in request.failed:
            # Not gathered (evicted from the cache in between, say): judge it alone, now.
            request.queued.append((key, local, self._policy_for(role)))
            self._flush()
        merged = request.merged.get(key)
        if merged is not None:
            version = request.merged_versions.get(key, MIXED)
            return merged, (None if version is MIXED else self._cache_key(role, digest, version))
        failed = request.failed.get(key, PartlyJudged(HostedError.INVALID))
        if fail_open and failed.open is not None:
            return failed.open, None
        raise _HostedFailure(failed.error)

    def _judge(self, text: str, role: str, digest: bytes) -> _Judged:
        """Judge the raw segment, absorb its per-request map into the session (§5: judge raw,
        then forward). Cached (`_cache_key`); the engine is deterministic. Raises `EngineError` for an engine
        failure or a malformed verdict, and `_HostedFailure` for a hosted one (`_final`), before the session is
        touched."""
        policy = self._policy_for(role)
        key = self._cache_key(role, digest)
        request = self._request
        assert request is not None
        pinned = request.judged.get(key)
        if pinned is not None:  # judged or found earlier in this request (and counted there)
            return pinned
        hit = self._cache.get(key)
        if hit is not None:
            self._cache.move_to_end(key)
            hit.gen = request.generation
            self.stats.cache_hits += 1
            judged = request.judged[key] = hit.judged(text, key)
            return judged
        judgment, store_key = self._final(text, role, digest, key)
        renamed: set[str] = set()
        if judgment.action is Action.REJECT:
            session_text = None
        else:
            # Always the engine's output (§4.5), a clean allow included: it is the prompt as sent with
            # only enforced spans replaced and smuggling-capable invisibles removed, so a
            # clean prompt reaches the model byte for byte and re-sent history stays byte-identical
            # for provider prompt caches. In hybrid mode, the hosted spans applied over it.
            session_text = judgment.output
            if judgment.map:
                before = Counter(self.session.categories())
                try:
                    session_text = self.session.absorb(session_text, judgment.map, renamed, judgment.members,
                                                       lambda original: any(t[0] == original for t in request.terms.terms))
                except PlaceholdersExhausted:
                    raise _Exhausted from None  # refused whatever fail_mode says, never cached
                except Exception:  # noqa: BLE001 -- any rejection of the map is a malformed verdict
                    raise EngineError("malformed verdict: obfuscation map rejected by the session") from None
                self.stats.obfuscated.update(Counter(self.session.categories()) - before)
        judged = _Judged(judgment.action, session_text, judgment.signals,
                         frozenset(renamed) if session_text is not None else frozenset(), text=text,
                         gen=request.generation)
        self.stats.judged += 1
        self.stats.by_action[(DOCUMENT if role == PAGE else role, judgment.action.value)] += 1
        self.stats.count_signals(judged.signals)
        # Counts only: a signal name may be the hosted gate's (checked, but not ours), never logged.
        log.debug("judged role=%s policy=%s action=%s signals=%d", role, policy, judgment.action.value,
                  len(judged.signals))
        request.judged[key] = judged
        if store_key is not None:
            judged.key = store_key
            self._store(judged)
        return judged

    def _store(self, judged: _Judged) -> None:
        """Keep `judged` in the cache (or update it there), within the budget and the store's (`PipelineStore`): the
        least recently used entries the current request has not used go first. It resists a scan — every client
        re-sends its conversation in the same order, which plain LRU would turn into evicting each entry just before
        it is needed — so when only this request's entries are left, or `judged` is larger than the budget, it is not
        kept, and a conversation larger than the cache re-judges only what does not fit."""
        key = judged.key
        assert key is not None
        old = self._cache.pop(key, None)
        if old is not None:
            self._charge(-old.nbytes)
        stored = _Stored.of(judged)
        size = stored.nbytes
        if size > self.cache_bytes or (self._cached_bytes + size > self.cache_bytes
                                       and not self._shed(self._cached_bytes + size - self.cache_bytes, judged.gen)):
            judged.key = None
            return
        shared = self._shared
        if shared is None:
            self._cache[key] = stored
            self._charge(size)
            return
        # The room is checked and taken under the store's lock in one step: concurrent inserts never both fit in it.
        with shared._lock:
            if self._shared is shared and not shared._room(self, size, judged.gen):
                judged.key = None
                return
            self._cache[key] = stored
            self._charge(size)

    def _shed(self, nbytes: int, protect: int | None) -> bool:
        """Evict the least recently used entries until `nbytes` are freed — never one request `protect` used. Whether
        it freed that much."""
        freed = 0
        while freed < nbytes and self._cache:
            oldest = next(iter(self._cache.values()))
            if protect is not None and oldest.gen == protect:
                break
            _, evicted = self._cache.popitem(last=False)
            freed += evicted.nbytes
            self._charge(-evicted.nbytes)
        return freed >= nbytes

    def _charge(self, nbytes: int) -> None:
        """The cache's entries now cost `nbytes` more (or less): counted here and, under its lock, in the store's
        budget (so the store's `_detach` always sees the two agree)."""
        shared = self._shared
        if shared is None:
            self._cached_bytes += nbytes
            return
        with shared._lock:
            self._cached_bytes += nbytes
            if self._shared is shared:
                shared._used += nbytes

    @property
    def _gathering(self) -> bool:
        return self._request is not None and self._request.gathering

    def _reserve(self, text: str) -> None:
        """The pre-scan: reserve `text`'s placeholder words for the session (`Session.reserve`), once per text: the
        session keeps what it reserved for its lifetime, so a text whose digest it has seen is not scanned again."""
        if not text:
            return
        if self._reserved_for is not self.session:  # a session put in place since: its own memo
            self._reserved.clear()
            self._reserved_for = self.session
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()
        # Once a word could not be recorded (the literal taint), a re-sent text is scanned again: the set may have
        # room by now, as in Rust and TypeScript, which scan every time. Before, scanning it again changes nothing.
        if digest in self._reserved and not self.session.literals_tainted:
            self._reserved.move_to_end(digest)
            return
        self.session.reserve(text)
        self._reserved[digest] = None
        if len(self._reserved) > _RESERVED_MAX:
            self._reserved.popitem(last=False)

    _NOT_READABLE = frozenset({"type", "id", "signature", "encrypted_content", "data", "cache_control", "status"})

    def _reserve_untouched(self, part: dict) -> None:
        """The pre-scan: the readable text of a part sent untouched — a thinking block, a compaction summary, a
        reasoning item's summary — reaches the model, so its placeholder words are reserved too. Signatures, encrypted
        and redacted data are skipped."""
        if self._gathering and part.get("type") != "redacted_thinking":
            self._reserve_json({k: v for k, v in part.items() if k not in self._NOT_READABLE})

    def _reserve_json(self, value: Any) -> None:
        """The pre-scan: reserve the placeholder words of every string value and object key of `value` (decoded, as
        restore reads them)."""
        if isinstance(value, str):
            self._reserve(value)
        elif isinstance(value, list):
            for item in value:
                self._reserve_json(item)
        elif isinstance(value, dict):
            for k, v in value.items():
                if isinstance(k, str):
                    self._reserve(k)
                self._reserve_json(v)

    def _forward(self, text: str) -> str:
        """Forward-map outgoing text (§4.4), recording what it emits for this call's restore (§4.5)."""
        if self._gathering:
            self._reserve(text)
            return text
        return self.session.forward(text, self._emitted)

    def _forward_own_words(self, text: str) -> str:
        """The assistant's own words in the history: forward-mapped, simple values (a PIN) included."""
        if self._gathering:
            self._reserve(text)
            return text
        return self.session.forward_own_words(text, self._emitted)

    def _forward_json(self, value: Any) -> Any:
        if self._gathering:
            self._reserve_json(value)
            return value
        return self.session.forward_json(value, self._emitted)

    def _record(self, placeholders: frozenset[str]) -> None:
        if self._emitted is not None:
            self._emitted |= placeholders

    def _forwarded(self, judged: _Judged) -> str:
        """The judged segment as sent: its session text, forward-mapped. Everything substituted into it —
        absorb's renaming and forward mapping — is emitted again by this send."""
        assert judged.session_text is not None
        self._record(judged.emitted)
        version = len(self.session.forward_map)
        if judged.forwarded is not None and judged.forwarded[0] == version:
            self._record(judged.forwarded[2])
            return judged.forwarded[1]
        forwarded: set[str] = set()
        out = self.session.forward(judged.session_text, forwarded)
        self._record(frozenset(forwarded))
        judged.forwarded = (version, out, frozenset(forwarded))
        if judged.key is not None and judged.key in self._cache:  # one already evicted is not stored again
            self._store(judged)
        return out

    def _taint(self, judged: _Judged) -> None:
        """§4.5: an injection signal in a judged document taints the session (when `restore.taint` is on):
        from now on no SECRET placeholder is restored into tool-call arguments. Checked on cache hits too."""
        if self.session.tainted or not self.config.restore_taint:
            return
        if any(name.startswith(INJECTION_SIGNAL_PREFIXES) for name in judged.signals):
            self.session.tainted = True
            self.stats.tainted = True
            log.warning("injection signal in a document: tool calls get SECRET placeholders, not values, for the "
                        "rest of the session (taint does not stop an agent with a shell)")

    def _treat(self, text: str, role: str, *, newest_user: bool = False) -> _Treated:
        if not text:
            return _Treated(text)
        if role == ASSISTANT:
            return _Treated(self._forward_own_words(text))
        if role == SYSTEM and not self.config.judge_system:
            return _Treated(self._forward(text))
        # System text, when judged, and system messages are judged as documents: censored, never rejected.
        judge_role = role if role in (USER, PAGE) else DOCUMENT
        raw = text.encode("utf-8", "surrogatepass")
        gathering = self._gathering
        if gathering:
            self._reserve(text)  # every text handed to the request, a too-large one too (as in Rust and TypeScript)
        if gathering and len(raw) > self.max_segment_bytes:
            return _Treated(text)
        if len(raw) > self.max_segment_bytes:
            # Too large to judge in reasonable time: fail closed, whatever the fail mode.
            log.debug("segment too large role=%s bytes=%d limit=%d", judge_role, len(raw), self.max_segment_bytes)
            if role == USER and newest_user:
                self.stats.rejected += 1
                return _Treated("", Rejection((SEGMENT_TOO_LARGE,)))
            self.stats.withheld += 1
            return _Treated(WITHHELD)
        digest = hashlib.sha256(raw)
        produced = (judge_role, digest.digest())
        if gathering:
            if self.hybrid is not None and produced not in self._produced:
                self._gather(text, judge_role, digest.digest())
            return _Treated(text)
        if produced in self._produced:
            # §5 "judge raw, then forward": this is this pipeline's own output for a segment it already
            # judged in the same role (Open WebUI's request step re-sees what inlet produced). Judging it
            # again would treat session placeholders as raw text. Forward only. The placeholders already in
            # it are not counted as emitted by this call: the caller sent them (Open WebUI restores with the
            # union of what its inlet and request steps emitted).
            self._produced.move_to_end(produced)
            if self._produced[produced] == len(self.session.forward_map):
                return _Treated(text)  # forwarded at this very forward-map version: nothing to map
            return _Treated(self._forward(text))
        try:
            judged = self._judge(text, judge_role, digest.digest())
        except _HostedFailure as failure:
            # Hybrid mode: the hosted gate gave no verdict. Never sent raw, whatever the role.
            log.debug("hosted failure role=%s signal=%s", judge_role, failure.error.value)
            if role == USER and newest_user:
                self.stats.rejected += 1
                return _Treated("", Rejection((failure.error.value,)))
            self.stats.withheld += 1
            return _Treated(WITHHELD)
        except _Exhausted:
            # Never an engine error, never raw: refused whatever fail_mode says.
            log.warning("a category's placeholder numbers are used up (%s); refused", PLACEHOLDERS_EXHAUSTED_SIGNAL)
            if role == USER and newest_user:
                self.stats.rejected += 1
                return _Treated("", Rejection((PLACEHOLDERS_EXHAUSTED_SIGNAL,)))
            self.stats.withheld += 1
            return _Treated(WITHHELD)
        except EngineError:
            self.stats.engine_errors += 1
            # The same text fails every time: refused under fail_mode open too, or it would be a way past judging.
            log.debug("engine error role=%s", judge_role)
            if role == USER and newest_user:
                self.stats.rejected += 1
                return _Treated("", Rejection((ENGINE_ERROR,)))
            self.stats.withheld += 1
            return _Treated(WITHHELD)
        if role in (DOCUMENT, PAGE):  # tool results, files, MCP tool definitions; not a system prompt or message
            self._taint(judged)
        if judged.action is Action.REJECT or judged.session_text is None:
            if role == USER and newest_user:
                self.stats.rejected += 1
                return _Treated("", Rejection(judged.signals))
            # A rejected earlier turn, or a document the engine would not pass: withhold it so
            # one bad segment cannot poison the rest of the conversation.
            self.stats.withheld += 1
            return _Treated(WITHHELD)
        out = self._forwarded(judged)
        if out == text and self.hybrid is not None:
            # Hybrid mode: text sent unchanged is not taken for this pipeline's own output — it is judged again as
            # raw text (from the cache), so a new target model, or a request after a hosted failure under fail_mode
            # open, still goes to the hosted gate.
            return _Treated(out)
        self._produced[(judge_role, hashlib.sha256(out.encode("utf-8", "surrogatepass")).digest())] = len(
            self.session.forward_map
        )
        if len(self._produced) > _PRODUCED_MAX:
            self._produced.popitem(last=False)
        return _Treated(out)

    # ------------------------------------------------------------------ content shapes

    def _content(self, content: Any, role: str, newest_user: bool, rejections: list[Rejection]) -> Any:
        if isinstance(content, str):
            pieces = []
            for seg, text in self._segments(content, role):
                t = self._treat(text, seg, newest_user=newest_user and seg == USER)
                if t.rejection:
                    rejections.append(t.rejection)
                pieces.append(t.text)
            return "".join(pieces)
        if not isinstance(content, list):
            return content
        out = []
        for part in content:
            out.append(self._part(part, role, newest_user, rejections))
        return out

    def _quoted(self, value: Any, rejections: list[Rejection]) -> Any:
        """Citations and annotations (§5, any role): quoted outside text — `cited_text`, `document_title`,
        `title` — is a document at any depth; urls, indexes and encrypted fields stay as they are."""
        if isinstance(value, list):
            return [self._quoted(v, rejections) for v in value]
        if not _is_dict(value):
            return value
        out = {}
        for key, v in value.items():
            if key in _QUOTED_KEYS and isinstance(v, str):
                out[key] = self._content(v, DOCUMENT, False, rejections)
            elif isinstance(v, (dict, list)):
                out[key] = self._quoted(v, rejections)
            else:
                out[key] = v
        return out

    def _segments(self, text: str, role: str) -> list[tuple[str, str]]:
        """Split one string into (role, text) segments: context a tool injected into the message is a
        document (§5, matched by exact shape) — Claude Code's leading <system-reminder> blocks in user
        text, and whatever the active segmenter finds (Open WebUI's <source> blocks) in user or system
        text. Everything else keeps the message's role."""
        segments = split_system_reminders(text) if role == USER else [(USER_SEGMENT, text)]
        segmenter = self._active_segmenter if role in (USER, SYSTEM) else None
        out: list[tuple[str, str]] = []
        for kind, piece in segments:
            if kind == DOCUMENT_SEGMENT:
                out.append((DOCUMENT, piece))
            elif segmenter is not None:
                out.extend((DOCUMENT if k == DOCUMENT_SEGMENT else role, t) for k, t in segmenter(piece))
            else:
                out.append((role, piece))
        return out

    def _part(self, part: Any, role: str, newest_user: bool, rejections: list[Rejection]) -> Any:
        if isinstance(part, str):
            return self._content(part, role, newest_user, rejections)
        if not _is_dict(part):
            return part
        ptype = part.get("type")
        if ptype in ("thinking", "reasoning") or ptype in _SIGNED_TYPES:
            self._reserve_untouched(part)  # the model reads it
        if ptype in _UNTOUCHED_PART_TYPES or ptype in _REFERENCE_PART_TYPES:
            return part
        if ptype in _SIGNED_TYPES:  # a compaction block may lead an assistant or a user message
            return part
        if role == SYSTEM_MESSAGE and ptype in ("tool_addition", "tool_removal"):
            return self._tool_change(part)
        if ptype in _TEXT_PART_TYPES and isinstance(part.get("text"), str):
            new = {**part, "text": self._content(part["text"], role, newest_user, rejections)}
            for key in ("citations", "annotations"):
                if isinstance(part.get(key), list):
                    new[key] = self._quoted(part[key], rejections)
            return new
        if ptype == "refusal" and isinstance(part.get("refusal"), str):  # assistant history
            return {**part, "refusal": self._forward_own_words(part["refusal"])}
        if ptype in _TOOL_CALL_PART_TYPES:
            return self._forward_tool_call(part)  # history: forward only
        if ptype in _RESULT_PART_TYPES:
            # Whatever role carries it, a tool result is a document — every text-bearing part of it.
            new = dict(part)
            if "content" in part:
                new["content"] = self._content(part["content"], DOCUMENT, False, rejections)
            return new
        if isinstance(ptype, str) and ptype.endswith("_tool_result"):
            # Anthropic server-tool results (web_fetch, code execution, …) carried in assistant turns.
            return {**part, "content": self._doc(part.get("content"), rejections)} if "content" in part else part
        if ptype == "document":
            return self._document(part, rejections)
        if ptype in _DOC_CONTAINER_TYPES:
            return self._doc_fields(part, rejections)
        return self._unknown(part)

    def _document(self, part: dict, rejections: list[Rejection]) -> dict:
        source = part.get("source")
        new = dict(part)
        if _is_dict(source) and source.get("type") == "text" and isinstance(source.get("data"), str):
            new["source"] = {**source, "data": self._content(source["data"], DOCUMENT, False, rejections)}
        elif _is_dict(source) and source.get("type") == "content":
            new["source"] = {**source, "content": self._content(source.get("content"), DOCUMENT, False, rejections)}
        elif not _is_binary(part) and source is not None and _withheld_shape(source) is not None:
            return self._unknown(part)  # a source of a kind we do not know
        if isinstance(part.get("title"), str):
            new["title"] = self._content(part["title"], DOCUMENT, False, rejections)
        if isinstance(part.get("context"), str):
            new["context"] = self._content(part["context"], DOCUMENT, False, rejections)
        return new

    def _doc(self, value: Any, rejections: list[Rejection]) -> Any:
        """Judge a tool/fetch result payload as a document, at any depth."""
        if isinstance(value, str):
            return self._content(value, DOCUMENT, False, rejections)
        if isinstance(value, list):
            return [self._doc(v, rejections) for v in value]
        if _is_dict(value):
            if "type" in value:
                return self._part(value, DOCUMENT, False, rejections)
            return self._doc_fields(value, rejections)
        return value

    def _doc_fields(self, value: dict, rejections: list[Rejection]) -> dict:
        """A known result payload: its text-like fields are documents; ids, urls and codes stay."""
        if _is_binary(value):
            return value
        return {k: (self._doc(v, rejections) if k in _TEXT_KEYS else v) for k, v in value.items()}

    def _tool_change(self, part: dict) -> dict:
        """An Anthropic tool_addition / tool_removal block: a `tool_definition` is judged per judge_tools exactly as
        an entry of `tools` (§5); a reference names a declared tool and carries no text; anything else is unknown."""
        tool = part.get("tool")
        if not _is_dict(tool) or tool.get("type") in _TOOL_REFERENCE_TYPES:
            return part
        if tool.get("type") == "tool_definition" and _is_dict(tool.get("definition")):
            definition = self._tool(tool["definition"])
            return part if definition is tool["definition"] else {**part, "tool": {**tool, "definition": definition}}
        self.stats.unknown_shape("tool", tool.get("type"))
        withheld = _withheld_shape(tool)
        if withheld is None:
            return part
        self.stats.withheld += 1
        return {**part, "tool": withheld}

    def _unknown(self, part: dict) -> dict:
        """§5: an unknown content type that carries text is withheld, never forwarded unjudged; unknown
        binary passes untouched."""
        self.stats.unknown_shape("block", part.get("type"))
        if _withheld_shape(part) is None:  # a type-only part: nothing in it can carry text
            return part
        self.stats.withheld += 1
        log.debug("withheld an unknown content type")
        return {"type": "text", "text": WITHHELD}

    def _forward_tool_call(self, part: dict) -> dict:
        new = dict(part)
        call = call_id(part)
        for key in ("input", "action"):  # Anthropic tool_use (JSON), Responses custom_tool_call (free text); shell and the like
            if key in part:
                new[key] = self._call_value(part[key], call)
        if isinstance(part.get("arguments"), str):  # Responses function_call / mcp_call / mcp_approval_request
            new["arguments"] = self._forward_arguments(part["arguments"], call)
        if isinstance(part.get("code"), str):  # Responses code_interpreter_call
            new["code"] = self._call_string(part["code"], call)
        return new

    def _call_value(self, value: Any, call: str, beside: _Beside = None) -> Any:
        """The arguments of the assistant's tool call `call` in the history, a JSON value: every string in it (`beside`: what
        may name it) and every key, as the model wrote them."""
        if isinstance(value, str):
            return self._call_string(value, call, beside)
        if isinstance(value, list):
            return [self._call_value(v, call, _words_before(value, i) or beside) for i, v in enumerate(value)]
        if isinstance(value, dict):
            name = _name_beside(value.items())
            return {self._call_string(k, call): self._call_value(v, call, _named(k, v, name)) for k, v in value.items()}
        return value

    def _call_string(self, text: str, call: str, beside: _Beside = None) -> str:
        """A string of the assistant's tool call `call` in the history (a file it wrote, a command). The client sends it as
        it got it, with the values restore put in: the model gets back what it wrote (`Session.written`). Where nobody
        remembers that (after a restart, or when the client changed the string), its values are hidden (`_hide_values`)."""
        if self._gathering:
            self._reserve(text)
            return text
        session = self.session
        recalled = session.written.recall(call, text, session.knows)
        if recalled is None:
            return self._hide_values(text, beside)
        self._record(frozenset(recalled[1]))
        return session.forward(recalled[0], self._emitted)

    def _hide_values(self, text: str, beside: _Beside) -> str:
        """A string of a tool call that nobody remembers, with its values hidden: what the local engine finds in it,
        registered as a document's are, and what the session knows, of the simple ones a number wherever it stands. A known
        word (`sunflower`) is hidden where a word names it: `password: sunflower`, `curl -u admin:sunflower`. The engine takes
        a plain word for one of the text, so it reads the string with a password that is none in the place of each
        (`_STAND_IN`). A string in one piece is read with what stands `beside` it and may name it:
        `{"password": "Winter-2026!"}`, `curl -u jane:…`. An attack phrase stays: the model wrote it."""
        session = self.session
        start, end = core(text)
        if start >= end:
            return text
        words = session.words_in(text)
        asked = _replaced(text, [(a, b, f"{_STAND_IN}{1001 + k}") for k, (a, b, _) in enumerate(words)])
        before, after = _around(asked, beside)
        asked = f"{before}{asked}{after}"
        found = self._values_in_call(asked)
        if found is None:  # not judged (too large, or the engine failed on it): never sent unread
            self.stats.withheld += 1
            return WITHHELD
        places = [(*place, value) for value in found
                  if (place := _in_text(value.start, value.end, len(before), text, words)) is not None]
        names: dict[str, str] = {}  # each value -> a placeholder of this string alone, in the order they stand in it
        for a, b, value in places:
            names.setdefault(text[a:b], f"{value.category}_{len(names) + 1}")
        if names:
            request = self._request
            assert request is not None
            members = {names[text[a:b]]: value.members for a, b, value in places if value.members}
            before_ = Counter(session.categories())
            try:
                session.absorb(" ".join(names.values()), {p: value for value, p in names.items()}, None, members,
                               lambda original: any(t[0] == original for t in request.terms.terms))
            except PlaceholdersExhausted:
                self.stats.withheld += 1
                return WITHHELD
            self.stats.obfuscated.update(Counter(session.categories()) - before_)
        hidden = [(a, b, session.name_of(text[a:b])) for a, b, _ in places]
        self._record(frozenset(name for _, _, name in hidden))
        return session.forward_call(_replaced(text, hidden), self._emitted)

    def _values_in_call(self, asked: str) -> tuple[Found, ...] | None:
        """Where the local engine finds values in a string of a tool call (`values_in`): read once, then remembered by its
        places. Never the hosted gate's: the text is the model's own, what the gate adds is about attacks, and the account's
        terms are here already. None: no judgment to go by."""
        raw = asked.encode("utf-8", "surrogatepass")
        if len(raw) > self.max_segment_bytes:
            return None
        request = self._request
        assert request is not None
        policy, terms = self._policy_for(DOCUMENT), request.terms
        key = (policy, self._policy_version(policy), terms.rev, hashlib.sha256(raw).digest())
        found = self._call_places.get(key)
        if found is not None:
            self._call_places.move_to_end(key)
            return found
        try:
            verdict = check_verdict(self.engine.judge(asked, policy, terms.terms, names=self.config.names))
            found = values_in(verdict, asked, terms.terms, policy in HYBRID_POLICIES)
        except EngineError:
            return None
        self._call_places[key] = found
        if len(self._call_places) > _RESERVED_MAX:
            self._call_places.popitem(last=False)
        return found

    def _forward_arguments(self, raw: str, call: str = "") -> str:
        """Tool-call arguments (JSON text) in history: byte for byte as the model wrote them, if this session restored them;
        otherwise only the strings that change are encoded anew. Unparseable arguments that hold a known original are
        withheld: a textual forward could miss it (§4.5), and nothing unjudged may go out."""
        if self._gathering:
            try:
                self._reserve_json(json.loads(raw))
            except ValueError:
                self._reserve(raw)
            return raw
        session = self.session
        if not raw.strip():
            return raw
        if session.written.recall(call, raw, session.knows) is not None:
            out = session.forward_json_text(raw, self._emitted, call)
        else:
            try:
                members = _members_of(raw)
            except ValueError:
                sent, self._emitted = self._emitted, set()  # only looked at: it goes out as it is, or not at all
                held = self._call_string(raw, call) != raw or session.forward_json_text(raw) is None
                self._emitted = sent
                out = None if held else raw
            else:
                out = map_json_text_with(raw, lambda text: self._call_string(text, call, next(members)))
        if out is None:
            self.stats.withheld += 1
            return WITHHELD
        return out

    def _message(self, msg: Any, newest_user: bool, rejections: list[Rejection], anthropic: bool = False) -> Any:
        if not _is_dict(msg):
            return msg
        role = _ROLE_OF.get(str(msg.get("role")))
        if anthropic and role == SYSTEM:
            role = SYSTEM_MESSAGE  # Anthropic's system prompt is top-level; in `messages` it is a system message
        if role is None:
            # §5: an unknown role that carries text is withheld, never forwarded unjudged.
            self.stats.unknown_shape("role", msg.get("role"))
            content = msg.get("content")
            if isinstance(content, str) and content:
                self.stats.withheld += 1
                return {**msg, "content": WITHHELD}
            if isinstance(content, list):
                # Only a known binary part is exempt; anything else is withheld whole.
                return {**msg, "content": [p if _is_dict(p) and p.get("type") in _BINARY_PART_TYPES
                                           else self._unknown(p) if _is_dict(p)
                                           else (WITHHELD if isinstance(p, str) and p else p)
                                           for p in content]}
            return msg
        new = dict(msg)  # reasoning_content, thinking_blocks, signatures ride along untouched
        if "content" in msg:
            new["content"] = self._content(msg["content"], role, newest_user, rejections)
        if isinstance(msg.get("annotations"), list):  # chat completions url citations
            new["annotations"] = self._quoted(msg["annotations"], rejections)
        if role == ASSISTANT:
            if isinstance(msg.get("refusal"), str):  # chat completions: its words too, beside `content`
                new["refusal"] = self._forward_own_words(msg["refusal"])
            calls = msg.get("tool_calls")
            if isinstance(calls, list):
                new["tool_calls"] = [self._forward_openai_call(c) for c in calls]
            fc = msg.get("function_call")
            if _is_dict(fc):
                new["function_call"] = self._forward_openai_function(fc)
        return new

    def _forward_openai_function(self, fn: dict, call: str = "") -> dict:
        if isinstance(fn.get("arguments"), str):
            return {**fn, "arguments": self._forward_arguments(fn["arguments"], call)}
        return fn

    def _forward_openai_call(self, call: Any) -> Any:
        if _is_dict(call) and _is_dict(call.get("function")):
            return {**call, "function": self._forward_openai_function(call["function"], call_id(call))}
        return call

    # ------------------------------------------------------------------ public API

    def _terms(self) -> Terms:
        return self.hybrid.terms() if self.hybrid is not None else Terms(self.config.terms)

    def prepare_request(self, build: Callable[[], T], *, target_model: str | None = None) -> T:
        """Run `build` — the `prepare_*` calls of one API request (messages, system prompt, tools, …) — as one request,
        and return what it returns. `target_model` is the model the request is headed to, normalised
        (`hosted.target_model`). `build` runs twice: first a gather pass (nothing is emitted, changed or counted; every
        prepare call's result is discarded) that reserves the placeholder-shaped words of every text, so no new
        placeholder of the request takes one (`Session.absorb`), and in hybrid mode sends the new cleaned texts to the
        hosted gate in one call; then for real. So `build` must do nothing but call this pipeline's `prepare_*` methods
        and collect their results. One snapshot of the custom terms serves the whole request."""
        with self._lock:
            if self._request is not None:
                return build()
            self._generation += 1  # what earlier requests used may be evicted again
            judging = self.hybrid.judging_versions() if self.hybrid is not None else {}
            versioned = self.hybrid is not None and self.hybrid.versioned
            self._request = _Request(target_model, self._terms(), self._generation, judging=judging, versioned=versioned)
            if self.hybrid is not None and self._request.terms.sync_problem is not None and self.config.fail_mode == "open":
                self.stats.hosted_unsynced += 1
            try:
                if self.config_error is None:
                    # The pre-scan, in every mode: reserve the placeholder words of every text (`Session.absorb`); in
                    # hybrid mode also judge locally and queue the new cleaned texts for the hosted gate.
                    stats = self.stats
                    self.stats = Stats()  # the gather pass counts nothing
                    self._request.gathering = True
                    try:
                        build()
                    finally:
                        self._request.gathering = False
                        self.stats = stats
                    self._flush()
                return build()
            finally:
                self._request = None
                if self.session.literals_tainted and not self.stats.placeholder_literals:
                    self.stats.placeholder_literals = True
                    log.warning("more placeholder-shaped literals than the session reserves (%s): tool calls get "
                                "placeholders, not values, for the rest of the session", PLACEHOLDER_LITERALS_SIGNAL)

    @_locked
    def prepare_messages(self, messages: Iterable[Any], *, anthropic: bool = False) -> Prepared:
        """Chat-style messages (OpenAI chat completions or Anthropic messages shape).
        Only the newest user turn can reject; the input is not mutated. `anthropic=True` (Anthropic Messages): a
        `role: "system"` entry is a mid-conversation system message — judged as a document whatever judge_system says,
        never tainting — not the system prompt, which is the top-level `system` (`prepare_system`)."""
        msgs = list(messages)
        newest = max((i for i, m in enumerate(msgs) if _is_dict(m) and m.get("role") == "user"), default=-1)
        rejections: list[Rejection] = []
        out = [self._message(m, i == newest, rejections, anthropic) for i, m in enumerate(msgs)]
        if rejections:
            return Prepared(None, _merge(rejections))
        return Prepared(out)

    @_locked
    def prepare_system(self, system: Any) -> Any:
        """A top-level system prompt (Anthropic `system`, `instructions`): str or text blocks."""
        return self._content(system, SYSTEM, False, [])

    @_locked
    def prepare_text(self, text: str, role: str = USER) -> Prepared:
        """One bare string — a `prompt` field, a Circuitry prompt. Roles: user | document | page | system | assistant
        (`page`: what a tool brought back from the web; every HTML comment in it is censored)."""
        t = self._treat(text, role, newest_user=role == USER)
        return Prepared(None if t.rejection else t.text, t.rejection)

    @_locked
    def prepare_responses_input(self, items: Any) -> Prepared:
        """OpenAI Responses API `input`: a string, or a list of items."""
        if isinstance(items, str):
            return self.prepare_text(items)
        if not isinstance(items, list):
            return Prepared(items)
        newest = max(
            (i for i, m in enumerate(items) if _is_dict(m) and m.get("role") == "user"), default=-1
        )
        rejections: list[Rejection] = []
        out = []
        for i, item in enumerate(items):
            out.append(self._responses_item(item, i == newest, rejections))
        if rejections:
            return Prepared(None, _merge(rejections))
        return Prepared(out)

    def _responses_item(self, item: Any, newest_user: bool, rejections: list[Rejection]) -> Any:
        if not _is_dict(item):
            return item
        itype = item.get("type")
        if itype in ("function_call_output", "custom_tool_call_output", "local_shell_call_output", "shell_call_output"):
            # Tool output: a string, text/image parts, or {stdout, stderr} records — documents, every text part.
            return {**item, "output": self._doc(item.get("output"), rejections)} if "output" in item else item
        if itype == "mcp_call":  # arguments are the model's (forward); output and error come from the server
            new = self._forward_tool_call(item)
            for key in ("output", "error"):
                if isinstance(item.get(key), str):
                    new[key] = self._content(item[key], DOCUMENT, False, rejections)
            return new
        if itype == "file_search_call":
            results = item.get("results")
            return {**item, "results": self._doc(results, rejections)} if isinstance(results, list) else item
        if itype == "code_interpreter_call":
            new = self._forward_tool_call(item)
            if isinstance(item.get("outputs"), list):
                new["outputs"] = self._doc(item["outputs"], rejections)
            return new
        if itype == "mcp_list_tools":  # tool descriptions come from the MCP server: documents
            tools = item.get("tools")
            if not isinstance(tools, list):
                return item
            return {**item, "tools": [{**t, "description": self._content(t["description"], DOCUMENT, False, rejections)}
                                      if _is_dict(t) and isinstance(t.get("description"), str) else t for t in tools]}
        if itype in ("function_call", "custom_tool_call", "local_shell_call", "shell_call", "computer_call",
                     "web_search_call", "mcp_approval_request"):
            return self._forward_tool_call(item)  # the model's own calls: forward only
        if "role" in item and itype in (None, "message"):
            return self._message(item, newest_user, rejections)
        if itype in _UNTOUCHED_ITEM_TYPES:
            if itype == "reasoning":
                self._reserve_untouched(item)  # its summary is read by the model
            return item
        if itype in _DOC_CONTAINER_TYPES:
            return self._doc_fields(item, rejections)
        self.stats.unknown_shape("item", itype)
        if _withheld_shape(item) is None:
            return item
        self.stats.withheld += 1
        log.debug("withheld an unknown Responses item")
        return {"type": "message", "role": "user", "content": [{"type": "input_text", "text": WITHHELD}]}

    @_locked
    def prepare_tools(self, tools: Any, mcp_names: Iterable[str] = ()) -> Any:
        """Tool definitions (`tools`, legacy `functions`) per `judge_tools` (§5, §7). Judged ones — MCP under
        `mcp`, every one under `all` — have their descriptions and every parameter description judged with the
        document policy (censored, never rejected; a withheld one becomes `[withheld by Archangel Michael]`).
        The rest are vendor-authored and forward-only, like the system prompt: returned as the same object
        unless they contain a known original. `mcp_names` names tools the host itself marks as MCP (Open WebUI
        keeps that marker in the request metadata, not in the tool definition)."""
        if not isinstance(tools, list):
            return tools
        known = frozenset(mcp_names)
        return [self._tool(t, known) if _is_dict(t) else t for t in tools]

    def _tool(self, tool: dict, mcp_names: frozenset[str] = frozenset()) -> dict:
        fn = tool.get("function")
        name = tool.get("name") if isinstance(tool.get("name"), str) else (fn or {}).get("name") if _is_dict(fn) else None
        mcp = tool.get("type") in _MCP_TOOL_TYPES or (
            isinstance(name, str) and (name.startswith(_MCP_PREFIX) or name in mcp_names))
        mode = self.config.judge_tools
        judge = mode == "all" or (mode == "mcp" and mcp)
        new = self._tool_fields(tool, judge)
        if _is_dict(fn):
            new_fn = self._tool_fields(fn, judge)
            if new_fn is not fn:
                new = {**new, "function": new_fn}
        return new

    def _tool_fields(self, obj: dict, judge: bool) -> dict:
        changes: dict[str, Any] = {}
        for key in _TOOL_TEXT_KEYS:
            if isinstance(obj.get(key), str):
                changes[key] = self._tool_text(obj[key], judge)
        for key in _TOOL_SCHEMA_KEYS:
            if _is_dict(obj.get(key)):
                changes[key] = self._schema(obj[key], judge)
        changed = {k: v for k, v in changes.items() if v is not obj[k] and v != obj[k]}
        return {**obj, **changed} if changed else obj

    def _tool_text(self, text: str, judge: bool) -> str:
        if judge:
            return self._treat(text, DOCUMENT).text
        return self._forward(text)

    def _schema(self, schema: Any, judge: bool) -> Any:
        """Every `description` string at any depth of a JSON schema (properties, items, anyOf, $defs, …)."""
        if isinstance(schema, list):
            items = [self._schema(v, judge) for v in schema]
            return schema if all(a is b for a, b in zip(items, schema)) else items
        if not _is_dict(schema):
            return schema
        out = {}
        changed = False
        for key, value in schema.items():
            if key == "description" and isinstance(value, str):
                new = self._tool_text(value, judge)
            elif isinstance(value, (dict, list)):
                new = self._schema(value, judge)
            else:
                new = value
            changed = changed or new is not value and new != value
            out[key] = new
        return out if changed else schema

    @_locked
    def prepare_prediction(self, prediction: Any) -> Any:
        """OpenAI predicted outputs (`prediction.content`, a string or text parts): user-supplied text, judged
        with the user policy (§5). It is never the newest user turn, so a rejected one is withheld."""
        if not _is_dict(prediction) or "content" not in prediction:
            return prediction
        return {**prediction, "content": self._content(prediction["content"], USER, False, [])}

    @_locked
    def prepare_prompt(self, prompt: Any) -> Any:
        """Responses prompt templates (`prompt.variables`: name → string or input parts): user-supplied text,
        judged with the user policy (§5); a rejected value is withheld. Images and files are untouched."""
        if not _is_dict(prompt) or not _is_dict(prompt.get("variables")):
            return prompt
        variables = {}
        for name, value in prompt["variables"].items():
            if isinstance(value, str):
                variables[name] = self._content(value, USER, False, [])
            elif _is_dict(value):
                variables[name] = self._part(value, USER, False, [])
            else:
                variables[name] = value
        return {**prompt, "variables": variables}

    def summary(self) -> str:
        return self.stats.summary()


def _merge(rejections: list[Rejection]) -> Rejection:
    names: dict[str, None] = {}
    for r in rejections:
        for s in r.signals:
            names[s] = None
    return Rejection(tuple(names))


# What a `PipelineStore`'s conversations may hold in judgment caches together, by default: 1 GiB, as quis's `--memory`.
# Each conversation's cache stays within its own `cache_bytes` (32 MiB); this bounds the store whatever
# `max_conversations` is (256 full conversations would otherwise be 8 GiB). Past it, the least recently used
# conversations' oldest judgments go first.
STORE_CACHE_BYTES = 1 << 30


class PipelineStore:
    """Conversation id → Pipeline, in memory only, bounded (oldest-idle evicted). The conversations' judgment caches
    share one budget, `cache_bytes_total` (default `STORE_CACHE_BYTES`): past it, the least recently used
    conversations lose their oldest judgments first (a busy one is skipped, never waited for), and a conversation
    that is let go gives its share back."""

    def __init__(self, factory: Callable[[], Pipeline], max_conversations: int = 256,
                 cache_bytes_total: int = STORE_CACHE_BYTES) -> None:
        if cache_bytes_total < 0:
            raise ValueError("cache_bytes_total must be non-negative")
        self._factory = factory
        self._max = max_conversations
        self.cache_bytes_total = cache_bytes_total
        self._items: OrderedDict[str, Pipeline] = OrderedDict()
        self._used = 0
        self._lock = threading.RLock()

    @property
    def cache_bytes_used(self) -> int:
        """What every conversation's judgments cost together: never more than `cache_bytes_total`, requests in
        progress included (an insert takes its room under the store's lock)."""
        return self._used

    def get(self, key: str) -> Pipeline:
        with self._lock:
            pipeline = self._items.get(key)
            if pipeline is None:
                pipeline = self._factory()
                self._attach(pipeline)
                self._items[key] = pipeline
                while len(self._items) > self._max:
                    self._detach(self._items.popitem(last=False)[1])
            else:
                self._items.move_to_end(key)
            return pipeline

    def resize(self, max_conversations: int) -> None:
        """Change the bound in place; the oldest idle conversations go if it shrank."""
        with self._lock:
            self._max = max(1, max_conversations)
            while len(self._items) > self._max:
                self._detach(self._items.popitem(last=False)[1])

    def peek(self, key: str) -> Pipeline | None:
        return self._items.get(key)

    def drop(self, key: str) -> None:
        with self._lock:
            pipeline = self._items.pop(key, None)
            if pipeline is not None:
                self._detach(pipeline)

    def __len__(self) -> int:
        return len(self._items)

    def _attach(self, pipeline: Pipeline) -> None:
        with pipeline._lock:
            pipeline._shared = self
            self._used += pipeline._cached_bytes

    def _detach(self, pipeline: Pipeline) -> None:
        """A conversation let go: its share goes back, and its cache is dropped unless it is busy (then it goes with
        the pipeline once nothing holds it)."""
        if pipeline._shared is self:
            pipeline._shared = None
            self._used -= pipeline._cached_bytes
        if pipeline._lock.acquire(blocking=False):
            try:
                pipeline._cache.clear()
                pipeline._cached_bytes = 0
            finally:
                pipeline._lock.release()

    def _room(self, current: Pipeline, nbytes: int, protect: int) -> bool:
        """Room for `nbytes` more for `current`: the least recently used conversations' oldest judgments go first
        (a busy conversation is skipped), then `current`'s that its request `protect` has not used."""
        with self._lock:
            if self._used + nbytes <= self.cache_bytes_total:
                return True  # the common case: no scan
            # Under the store's lock, `_items` doesn't change: iterate it in place, least recently used first.
            for pipeline in self._items.values():
                excess = self._used + nbytes - self.cache_bytes_total
                if excess <= 0:
                    return True
                if pipeline is current or not pipeline._lock.acquire(blocking=False):
                    continue
                try:
                    pipeline._shed(excess, None)
                finally:
                    pipeline._lock.release()
            excess = self._used + nbytes - self.cache_bytes_total
            return excess <= 0 or current._shed(excess, protect)
