"""Restore on the way back (docs/aam-plugin.md §4.5, §5 "Response"): text deltas, tool-call
arguments (JSON mode) and non-streaming bodies. Thinking / reasoning is never touched.

The walkers accept plain dicts *or* attribute objects (LiteLLM's pydantic `ModelResponse`,
`ModelResponseStream`, the OpenAI SDK's models) and mutate them in place. Each takes the `Restorer` of
the request being answered (`Prepared.restore`, `Session.restorer(emitted)`): only the placeholders the
plugin emitted into that request are restored, and tool-call arguments follow taint (§4.5).
"""

from __future__ import annotations

import codecs
import copy
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from .session import Restorer
from .stream import JsonStreamRestorer, StreamRestorer


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _set(obj: Any, key: str, value: Any) -> None:
    if isinstance(obj, dict):
        obj[key] = value
    else:
        setattr(obj, key, value)


def _items(value: Any) -> Iterator[Any]:
    return iter(value) if isinstance(value, (list, tuple)) else iter(())


# ---------------------------------------------------------------- non-streaming bodies


def call_id(call: Any) -> str:
    """What tells a tool call from another: a Responses item's `call_id`, else its `id`."""
    known = _get(call, "call_id") or _get(call, "id")
    return known if isinstance(known, str) else ""


def _restore_function(fn: Any, restore: Restorer, call: str = "") -> None:
    args = _get(fn, "arguments")
    if isinstance(args, str):
        _set(fn, "arguments", restore.restore_json_text(args, call))


def restore_chat_completion(body: Any, restore: Restorer) -> Any:
    """OpenAI chat completion body: message text and tool-call arguments, per choice."""
    if not restore:
        return body
    for choice in _items(_get(body, "choices")):
        message = _get(choice, "message")
        if message is None:
            continue
        content = _get(message, "content")
        if isinstance(content, str):
            _set(message, "content", restore.restore_text(content))
        elif isinstance(content, list):
            for part in content:
                if _get(part, "type") in ("text", "output_text") and isinstance(_get(part, "text"), str):
                    _set(part, "text", restore.restore_text(_get(part, "text")))
        for call in _items(_get(message, "tool_calls")):
            fn = _get(call, "function")
            if fn is not None:
                _restore_function(fn, restore, call_id(call))
        fc = _get(message, "function_call")
        if fc is not None:
            _restore_function(fc, restore)
    return body


def restore_text_completion(body: Any, restore: Restorer) -> Any:
    if not restore:
        return body
    for choice in _items(_get(body, "choices")):
        text = _get(choice, "text")
        if isinstance(text, str):
            _set(choice, "text", restore.restore_text(text))
    return body


def restore_anthropic_message(body: Any, restore: Restorer) -> Any:
    """Anthropic message body: text blocks and tool_use input; thinking blocks untouched."""
    if not restore:
        return body
    for block in _items(_get(body, "content")):
        btype = _get(block, "type")
        if btype == "text" and isinstance(_get(block, "text"), str):
            _set(block, "text", restore.restore_text(_get(block, "text")))
        elif btype in ("tool_use", "server_tool_use") and _get(block, "input") is not None:
            _set(block, "input", restore.restore_json(_get(block, "input"), call_id(block)))
    return body


def restore_responses(body: Any, restore: Restorer) -> Any:
    """OpenAI Responses API body: output_text parts and function_call arguments."""
    if not restore:
        return body
    for item in _items(_get(body, "output")):
        itype = _get(item, "type")
        if itype == "message":
            for part in _items(_get(item, "content")):
                if _get(part, "type") == "output_text" and isinstance(_get(part, "text"), str):
                    _set(part, "text", restore.restore_text(_get(part, "text")))
        elif itype == "function_call":
            _restore_function(item, restore, call_id(item))
    return body


# ---------------------------------------------------------------- streaming (OpenAI chat chunks)


@dataclass
class _ChoiceState:
    text: StreamRestorer
    tools: dict[int, JsonStreamRestorer] = field(default_factory=dict)
    templates: dict[int, Any] = field(default_factory=dict)


class ChatStreamRestorer:
    """Restore a stream of OpenAI chat-completion chunks (dicts or `ModelResponseStream`s).

    One instance per response. Text is restored per choice through a `StreamRestorer`, so the
    concatenated output equals non-streaming restore for every chunking. Each tool call's
    argument fragments are buffered whole (JSON mode) and emitted once, in the chunk that
    carries the choice's `finish_reason`. `finish()` returns a trailing chunk only if the
    stream ended without a `finish_reason` while something was still held.
    """

    def __init__(self, restore: Restorer) -> None:
        self._restore = restore
        self._choices: dict[int, _ChoiceState] = {}
        self._active = bool(restore)

    def _state(self, index: int) -> _ChoiceState:
        state = self._choices.get(index)
        if state is None:
            state = self._choices[index] = _ChoiceState(self._restore.stream_restorer())
        return state

    def feed(self, chunk: Any) -> Any:
        if not self._active:
            return chunk
        for pos, choice in enumerate(_items(_get(chunk, "choices"))):
            index = _get(choice, "index")
            state = self._state(pos if index is None else index)
            delta = _get(choice, "delta")
            if delta is None:
                continue
            content = _get(delta, "content")
            if isinstance(content, str):
                _set(delta, "content", state.text.push(content))
            for call in _items(_get(delta, "tool_calls")):
                fn = _get(call, "function")
                tindex = _get(call, "index")
                tindex = 0 if tindex is None else tindex
                args = _get(fn, "arguments") if fn is not None else None
                if tindex not in state.templates:
                    state.templates[tindex] = copy.deepcopy(call)
                    template_fn = _get(state.templates[tindex], "function")
                    if template_fn is not None:
                        _set(template_fn, "arguments", "")
                if isinstance(args, str):
                    # The first piece of a call carries its id.
                    call_known = call_id(state.templates[tindex])
                    state.tools.setdefault(tindex, self._restore.json_stream_restorer(call_known)).push(args)
                    _set(fn, "arguments", "")
            if _get(choice, "finish_reason") is not None:
                self._flush_choice(delta, state)
        return chunk

    def _flush_choice(self, delta: Any, state: _ChoiceState) -> None:
        tail = state.text.finish()
        if tail:
            content = _get(delta, "content")
            _set(delta, "content", (content if isinstance(content, str) else "") + tail)
        emitted = [(i, buf.finish()) for i, buf in sorted(state.tools.items()) if buf.started]
        state.tools.clear()
        if not emitted:
            return
        calls = _get(delta, "tool_calls")
        calls = list(calls) if isinstance(calls, (list, tuple)) else []
        for tindex, args in emitted:
            call = self._tool_delta(state, tindex, args)
            # The call's header chunk already carried id/name; keep only index + arguments.
            calls.append(call)
        _set(delta, "tool_calls", calls)

    @staticmethod
    def _tool_delta(state: _ChoiceState, tindex: int, args: str) -> Any:
        template = copy.deepcopy(state.templates[tindex])
        fn = _get(template, "function")
        if fn is not None:
            _set(fn, "arguments", args)
            _set(fn, "name", None)
        if isinstance(template, dict):
            template.pop("id", None)
        else:
            _set(template, "id", None)
        return template

    def flush_text(self) -> dict[int, str]:
        """Restored text still held per choice index, for a stream that ended without a `finish_reason`
        when there is no chunk to carry it (the caller appends it to the stored message)."""
        if not self._active:
            return {}
        tails = {index: state.text.finish() for index, state in self._choices.items()}
        return {index: tail for index, tail in tails.items() if tail}

    def finish(self, last_chunk: Any = None) -> list[Any]:
        """Trailing chunk(s) for anything still held. Needs the last chunk to copy envelope fields from."""
        if not self._active or last_chunk is None:
            return []
        trailer = copy.deepcopy(last_chunk)
        produced = False
        for pos, choice in enumerate(_items(_get(trailer, "choices"))):
            index = _get(choice, "index")
            state = self._choices.get(pos if index is None else index)
            delta = _get(choice, "delta")
            if state is None or delta is None:
                continue
            _set(delta, "content", None)
            _set(delta, "tool_calls", None)
            _set(delta, "role", None)
            _set(choice, "finish_reason", None)
            tail = state.text.finish()
            if tail:
                _set(delta, "content", tail)
                produced = True
            before = _get(delta, "tool_calls")
            self._flush_choice(delta, state)
            produced = produced or _get(delta, "tool_calls") != before
        return [trailer] if produced else []


# ---------------------------------------------------------------- streaming (Anthropic SSE)


_FRAME_END = re.compile(r"\r\n\r\n|\n\n")  # SSE: a blank line ends an event
_LINE = re.compile(r"\r\n|\n|\r")


class AnthropicSSERestorer:
    """Restore an Anthropic Messages event stream (`event:`/`data:` frames, as `bytes` or `str`).

    Per content block: text deltas go through a `StreamRestorer` (anything still held is flushed in an
    extra `text_delta` just before `content_block_stop`); a `tool_use` block's `input_json_delta`
    fragments are buffered whole, parsed, restored in every string and re-emitted as one delta just
    before `content_block_stop`. Thinking and signature deltas, and every other event, pass through
    byte for byte. Frames may arrive split or merged arbitrarily — even inside a multi-byte UTF-8
    character — and may end in `\\n\\n` or `\\r\\n\\r\\n`; a partial frame is held until its blank line.
    Output has the input's type (bytes in, bytes out).
    """

    def __init__(self, restore: Restorer) -> None:
        self._restore = restore
        self._active = bool(restore)
        self._buffer = ""
        # Network chunks can split a multi-byte character; surrogateescape keeps invalid bytes byte for byte.
        self._decoder = codecs.getincrementaldecoder("utf-8")("surrogateescape")
        self._as_bytes: bool | None = None  # what the stream arrives as, and so what it leaves as
        # Keyed by the event's content-block index (None when an event carries none).
        self._text: dict[int | None, StreamRestorer] = {}
        self._json: dict[int | None, JsonStreamRestorer] = {}

    def feed(self, raw: bytes | str) -> list[bytes | str]:
        if not self._active:
            return [raw]
        as_bytes = isinstance(raw, (bytes, bytearray))
        if self._as_bytes is None:
            self._as_bytes = as_bytes
        self._buffer += self._decoder.decode(bytes(raw)) if isinstance(raw, (bytes, bytearray)) else raw
        out: list[str] = []
        while True:
            m = _FRAME_END.search(self._buffer)
            if m is None:
                break
            frame, self._buffer = self._buffer[: m.end()], self._buffer[m.end():]
            out.extend(self._frame(frame))
        return self._out(out)

    def finish(self) -> list[bytes | str]:
        """Whatever is left in the buffer (an unterminated frame) passes through unchanged."""
        rest = self._buffer + (self._decoder.decode(b"", final=True) if self._as_bytes else "")
        self._buffer = ""
        return self._out([rest]) if rest else []

    def _out(self, frames: list[str]) -> list[bytes | str]:
        if self._as_bytes:
            return [f.encode("utf-8", "surrogateescape") for f in frames]
        return list(frames)

    @staticmethod
    def _encode(name: str | None, payload: dict, eol: str = "\n") -> str:
        head = f"event: {name}{eol}" if name else ""
        return f"{head}data: {json.dumps(payload, ensure_ascii=False)}{eol}{eol}"

    def _frame(self, frame: str) -> list[str]:
        eol = "\r\n" if frame.endswith("\r\n\r\n") else "\n"
        name = None
        data_lines = []
        for line in _LINE.split(frame):
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
        if not data_lines:
            return [frame]
        try:
            payload = json.loads("\n".join(data_lines))
        except ValueError:
            return [frame]
        kind = payload.get("type") if isinstance(payload, dict) else None
        index = payload.get("index") if isinstance(payload, dict) else None
        if kind == "content_block_start":
            block = payload.get("content_block") or {}
            if block.get("type") == "text":
                self._text[index] = self._restore.stream_restorer()
                if block.get("text"):
                    block["text"] = self._text[index].push(block["text"])
                    return [self._encode(name, payload, eol)]
            elif block.get("type") in ("tool_use", "server_tool_use"):
                self._json[index] = self._restore.json_stream_restorer(call_id(block))
            return [frame]
        if kind == "content_block_delta":
            delta = payload.get("delta") or {}
            if delta.get("type") == "text_delta" and index in self._text:
                delta["text"] = self._text[index].push(delta.get("text", ""))
                return [self._encode(name, payload, eol)]
            if delta.get("type") == "input_json_delta" and index in self._json:
                self._json[index].push(delta.get("partial_json", ""))
                delta["partial_json"] = ""
                return [self._encode(name, payload, eol)]
            return [frame]
        if kind == "content_block_stop":
            out: list[str] = []
            if index in self._text:
                tail = self._text.pop(index).finish()
                if tail:
                    out.append(self._encode("content_block_delta", {
                        "type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": tail}}, eol))
            if index in self._json:
                restored = self._json.pop(index).finish()
                if restored:
                    out.append(self._encode("content_block_delta", {
                        "type": "content_block_delta", "index": index,
                        "delta": {"type": "input_json_delta", "partial_json": restored}}, eol))
            return out + [frame]
        return [frame]
