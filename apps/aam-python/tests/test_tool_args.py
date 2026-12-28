"""Tool-call arguments in history (docs/aam-plugin.md §4.4–§4.5): forward(restore(x)) == x byte for byte,
and no textual forward on JSON text that does not parse."""

from __future__ import annotations

import json

import pytest

from archangel_aam import WITHHELD, AamConfig, ChatStreamRestorer, Pipeline, Session
from fakes import FakeEngine

KEY = "sk-test-CANARY-abc123"


def session():
    s = Session()
    s.absorb("SECRET_1 EMAIL_1", {"SECRET_1": KEY, "EMAIL_1": "jane@example.com"})
    return s


@pytest.mark.parametrize("x", [
    '{"command": "echo \\"SECRET_1\\"\\n", "path" : "x"}',            # model spacing
    '{\n  "to": "EMAIL_1",\n  "body": "hi"\n}',                         # pretty-printed
    '{"note":"caf\\u00e9 SECRET_1","n":1.50}',                          # non-canonical escape, 1.50
    '{"SECRET_1": ["EMAIL_1", {"k": "SECRET_1x"}]}',                    # keys, nesting, boundary
])
def test_forward_of_restored_arguments_is_byte_identical(x):
    s = session()
    restored = s.restorer(s.reverse_map).restore_json_text(x)
    assert KEY in restored or "jane@example.com" in restored
    assert s.forward_json_text(restored) == x
    fresh = session()  # a session that did not restore it still gets the same value back
    assert json.loads(fresh.forward_json_text(restored)) == json.loads(x)


def test_restore_keeps_the_models_formatting():
    s = session()
    x = '{"command": "echo SECRET_1",   "path": "a"}'
    assert s.restorer(s.reverse_map).restore_json_text(x) == '{"command": "echo ' + KEY + '",   "path": "a"}'


def test_streamed_tool_call_round_trips_too():
    s = session()
    x = '{"cmd": "echo \\"SECRET_1\\"", "dir" : "/tmp"}'
    r = ChatStreamRestorer(s.restorer(s.reverse_map))
    r.feed({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c", "type": "function",
                                                               "function": {"name": "sh", "arguments": ""}}]}, "finish_reason": None}]})
    for i in range(0, len(x), 4):
        r.feed({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": x[i:i + 4]}}]}, "finish_reason": None}]})
    last = r.feed({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
    restored = last["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]
    assert KEY in restored and s.forward_json_text(restored) == x


def test_unparseable_arguments_are_never_forwarded_textually():
    p = Pipeline(AamConfig(), engine=FakeEngine())
    p.prepare_messages([{"role": "user", "content": f"key {KEY}"}])
    broken = '{"cmd": "echo \\n' + KEY  # truncated JSON: "\\n" + original defeats a textual boundary scan
    clean = '{"cmd": "ls'
    out = p.prepare_messages([
        {"role": "user", "content": f"key {KEY}"},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "1", "type": "function", "function": {"name": "sh", "arguments": broken}},
            {"id": "2", "type": "function", "function": {"name": "sh", "arguments": clean}}]},
        {"role": "user", "content": "ok"},
    ]).payload
    calls = out[1]["tool_calls"]
    assert calls[0]["function"]["arguments"] == WITHHELD  # holds a known original: withheld, not guessed at
    assert calls[1]["function"]["arguments"] == clean  # nothing known in it: untouched
    assert KEY not in json.dumps(out)
