"""Segmenters: split one message string into `(role, text)` segments, for tools that splice retrieved
documents into a user or system message (docs/aam-plugin.md §5 — documents are judged with the
document policy and never reject). Non-document segments carry the role "user"; the pipeline gives them
the role of the message they came from.

`split_retrieved_sources` reads Open WebUI's RAG framing (v0.11.4, utils/middleware.py
`get_source_context` + utils/task.py `rag_template`): retrieved chunks are rendered as
`<source id="…" name="…">…</source>` inside the template's `<context>…</context>` block, which is
prepended to the newest user message or appended to the system message (`RAG_SYSTEM_CONTEXT`).

Only `<source>` blocks *inside* a `<context>` block count as documents. Text alone cannot prove who wrote
the framing, so a caller should apply this only where the integration added it (the Open WebUI filter
does so in its `request` step, after `inlet` has judged everything the user typed with the user policy).
Residual risk where that is not possible (the LiteLLM guardrail behind Open WebUI): a user who types the
whole `<context><source>…</source></context>` framing gets an injection inside it censored (document
policy) rather than rejected — it still never reaches the model unjudged.
"""

from __future__ import annotations

import re

_CONTEXT_RE = re.compile(r"<context>.*?</context>", re.DOTALL)
_SOURCE_RE = re.compile(r"<source\b[^>]*>.*?</source>", re.DOTALL)

USER_SEGMENT = "user"
DOCUMENT_SEGMENT = "document"


def split_retrieved_sources(text: str) -> list[tuple[str, str]]:
    """`<source>` blocks inside `<context>…</context>` are documents; everything else is the message's own
    text. The segments concatenate back to `text` exactly."""
    parts: list[tuple[str, str]] = []
    pos = 0
    for context in _CONTEXT_RE.finditer(text):
        for source in _SOURCE_RE.finditer(text, context.start(), context.end()):
            parts.append((USER_SEGMENT, text[pos : source.start()]))
            parts.append((DOCUMENT_SEGMENT, source.group(0)))
            pos = source.end()
    parts.append((USER_SEGMENT, text[pos:]))
    return [p for p in parts if p[1]]


# Claude Code injects context into user messages as <system-reminder>…</system-reminder> blocks at the start of a
# user text part (file contents it read, hook output, todo state). Exact shape (docs/aam-plugin.md §5, all
# languages): the whole run of complete blocks at the very start of the part, with the whitespace after each block
# (ASCII space, tab, CR and LF only), is one document; anything else — a block after other text, or after leading
# whitespace — is the user's own words.
_REMINDER_RE = re.compile(r"<system-reminder>.*?</system-reminder>", re.DOTALL)
_SPACE_RE = re.compile(r"[ \t\r\n]*")  # §5: ASCII only — `\s` would also take U+0085 and U+001C–U+001F


def split_system_reminders(text: str) -> list[tuple[str, str]]:
    """The leading run of `<system-reminder>` blocks is one document (judged with the document policy, never
    rejects — an injection spread over several blocks is judged whole); the rest is the user's text. A user
    who types such a block downgrades only their own text from reject to censor (docs/aam-plugin.md §5). The
    segments concatenate back to `text` exactly."""
    pos = 0
    while (block := _REMINDER_RE.match(text, pos)) is not None:
        pos = _SPACE_RE.match(text, block.end()).end()  # type: ignore[union-attr]  # `*` always matches
    if pos == 0:
        return [(USER_SEGMENT, text)]
    parts = [(DOCUMENT_SEGMENT, text[:pos])]
    if pos < len(text):
        parts.append((USER_SEGMENT, text[pos:]))
    return parts
