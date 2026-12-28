from __future__ import annotations

import json
import random

from archangel_aam import (
    AnthropicSSERestorer,
    ChatStreamRestorer,
    Session,
    restore_anthropic_message,
    restore_chat_completion,
    restore_responses,
)

KEY = "sk-test-CANARY-abc123"


def session_with(**pairs):
    """The restorer of a request that emitted every one of `pairs` (placeholder=original)."""
    s = Session()
    for placeholder, original in pairs.items():
        s._reverse_map[placeholder] = original
        s.forward_map[original] = placeholder
    return s.restorer(pairs)


def test_chat_completion_body():
    s = session_with(SECRET_1=KEY)
    body = {"choices": [{"message": {
        "role": "assistant", "content": "use SECRET_1", "reasoning_content": "SECRET_1",
        "tool_calls": [{"id": "1", "type": "function", "function": {"name": "sh", "arguments": '{"c": "echo SECRET_1\\n"}'}}],
    }}]}
    restore_chat_completion(body, s)
    m = body["choices"][0]["message"]
    assert m["content"] == f"use {KEY}" and m["reasoning_content"] == "SECRET_1"
    assert json.loads(m["tool_calls"][0]["function"]["arguments"]) == {"c": f"echo {KEY}\n"}


def test_anthropic_and_responses_bodies():
    s = session_with(SECRET_1=KEY)
    msg = {"content": [{"type": "thinking", "thinking": "SECRET_1", "signature": "s"},
                       {"type": "text", "text": "SECRET_1"},
                       {"type": "tool_use", "id": "t", "name": "n", "input": {"a": ["SECRET_1"]}}]}
    restore_anthropic_message(msg, s)
    assert msg["content"][0]["thinking"] == "SECRET_1"
    assert msg["content"][1]["text"] == KEY and msg["content"][2]["input"] == {"a": [KEY]}
    resp = {"output": [{"type": "message", "content": [{"type": "output_text", "text": "SECRET_1"}]},
                       {"type": "function_call", "arguments": '{"k": "SECRET_1"}'}]}
    restore_responses(resp, s)
    assert resp["output"][0]["content"][0]["text"] == KEY
    assert json.loads(resp["output"][1]["arguments"]) == {"k": KEY}


def chunk(content=None, tool_calls=None, finish=None, index=0):
    delta = {}
    if content is not None:
        delta["content"] = content
    if tool_calls is not None:
        delta["tool_calls"] = tool_calls
    return {"id": "x", "choices": [{"index": index, "delta": delta, "finish_reason": finish}]}


def run_stream(session, chunks):
    r = ChatStreamRestorer(session)
    out = [r.feed(c) for c in chunks]
    return out + r.finish(chunks[-1])


def collect_text(chunks):
    return "".join(c["delta"].get("content") or "" for ch in chunks for c in ch["choices"])


def test_text_restored_across_every_split_of_a_chunk_stream():
    s = session_with(SECRET_1=KEY, EMAIL_1="jane@example.com")
    text = "Use SECRET_1 or mail EMAIL_1, not SECRET_10 or XSECRET_1."
    expected = s.restore_text(text)
    rng = random.Random(7)
    for _ in range(200):
        cuts = sorted(rng.sample(range(1, len(text)), rng.randint(1, 8)))
        parts = [text[i:j] for i, j in zip([0, *cuts], [*cuts, len(text)])]
        chunks = [chunk(p) for p in parts] + [chunk(finish="stop")]
        assert collect_text(run_stream(s, [copy_(c) for c in chunks])) == expected


def copy_(c):
    return json.loads(json.dumps(c))


def test_tool_call_arguments_are_buffered_and_emitted_once():
    s = session_with(SECRET_1=KEY)
    args = json.dumps({"command": 'echo "SECRET_1"\n'})
    frags = [args[i:i + 4] for i in range(0, len(args), 4)]
    chunks = [chunk(tool_calls=[{"index": 0, "id": "call_1", "type": "function", "function": {"name": "sh", "arguments": ""}}])]
    chunks += [chunk(tool_calls=[{"index": 0, "function": {"arguments": f}}]) for f in frags]
    chunks.append(chunk(finish="tool_calls"))
    out = run_stream(s, chunks)
    emitted = [tc["function"]["arguments"] for ch in out for c in ch["choices"] for tc in c["delta"].get("tool_calls", []) if tc["function"].get("arguments")]
    assert len(emitted) == 1
    assert json.loads(emitted[0]) == {"command": f'echo "{KEY}"\n'}
    assert out[0]["choices"][0]["delta"]["tool_calls"][0]["id"] == "call_1"
    assert KEY not in json.dumps(out[:-1])  # nothing restored before the end of the call


def test_two_choices_are_independent():
    s = session_with(SECRET_1=KEY)
    chunks = [chunk("SEC", index=0), chunk("RET_1", index=0), chunk("a SECRET_1", index=1), chunk(finish="stop", index=0), chunk(finish="stop", index=1)]
    out = run_stream(s, chunks)
    per = {0: "", 1: ""}
    for ch in out:
        for c in ch["choices"]:
            per[c["index"]] += c["delta"].get("content") or ""
    assert per == {0: KEY, 1: f"a {KEY}"}


def test_no_finish_reason_still_flushes_via_trailer():
    s = session_with(SECRET_1=KEY)
    out = run_stream(s, [chunk("hello SECRET_1")])
    assert collect_text(out) == f"hello {KEY}"


def test_empty_session_is_a_pass_through():
    r = ChatStreamRestorer(Session().restorer(()))
    c = chunk("hi")
    assert r.feed(c) is c and r.finish(c) == []


# ---------------------------------------------------------------- Anthropic SSE


def sse(name, payload):
    return f"event: {name}\ndata: {json.dumps(payload)}\n\n"


def anthropic_stream(text_parts, tool_fragments=None):
    frames = [sse("message_start", {"type": "message_start", "message": {"id": "m", "content": []}}),
              sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
              sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "SECRET_1 is private"}}),
              sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig"}}),
              sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
              sse("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}})]
    frames += [sse("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": t}}) for t in text_parts]
    frames.append(sse("content_block_stop", {"type": "content_block_stop", "index": 1}))
    if tool_fragments is not None:
        frames.append(sse("content_block_start", {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "t", "name": "sh", "input": {}}}))
        frames += [sse("content_block_delta", {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": f}}) for f in tool_fragments]
        frames.append(sse("content_block_stop", {"type": "content_block_stop", "index": 2}))
    frames.append(sse("message_stop", {"type": "message_stop"}))
    return frames


def decode_anthropic(frames):
    text, tool, thinking, order = "", "", "", []
    for frame in frames:
        frame = frame.decode() if isinstance(frame, bytes) else frame
        data = json.loads(frame.split("data: ", 1)[1])
        order.append(data["type"])
        d = data.get("delta") or {}
        text += d.get("text", "")
        tool += d.get("partial_json", "")
        thinking += d.get("thinking", "")
    return text, tool, thinking, order


def test_anthropic_sse_text_tool_and_thinking():
    s = session_with(SECRET_1=KEY)
    args = json.dumps({"command": 'echo "SECRET_1"\n'})
    frames = anthropic_stream(["Use SEC", "RET_", "1 now"], [args[:5], args[5:12], args[12:]])
    r = AnthropicSSERestorer(s)
    out = []
    for f in frames:
        out += r.feed(f.encode())
    text, tool, thinking, order = decode_anthropic(out)
    assert text == f"Use {KEY} now"
    assert json.loads(tool) == {"command": f'echo "{KEY}"\n'}
    assert thinking == "SECRET_1 is private"  # never touched
    assert order[-1] == "message_stop" and out[-1].decode() == frames[-1]
    assert r.finish() == []


def test_anthropic_sse_survives_arbitrary_splits_of_the_wire():
    s = session_with(SECRET_1=KEY)
    wire = "".join(anthropic_stream(["Use SEC", "RET_", "1, SECRET_10 and SECRET_1."]))
    rng = random.Random(3)
    for _ in range(100):
        cuts = sorted(rng.sample(range(1, len(wire)), rng.randint(1, 12)))
        parts = [wire[i:j] for i, j in zip([0, *cuts], [*cuts, len(wire)])]
        r = AnthropicSSERestorer(s)
        out = [f for p in parts for f in r.feed(p)] + r.finish()
        assert decode_anthropic(out)[0] == f"Use {KEY}, SECRET_10 and {KEY}."


def test_anthropic_sse_empty_session_passes_through():
    r = AnthropicSSERestorer(Session().restorer(()))
    assert r.feed(b"event: x\ndata: {}\n\n") == [b"event: x\ndata: {}\n\n"]


def utf8_stream(text_parts, sep="\n\n"):
    """Frames with raw (not \\u-escaped) non-ASCII, as Anthropic sends them."""
    def frame(name, payload):
        return f"event: {name}\ndata: {json.dumps(payload, ensure_ascii=False)}{sep}"
    frames = [frame("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})]
    frames += [frame("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}}) for t in text_parts]
    frames += [frame("content_block_stop", {"type": "content_block_stop", "index": 0}), frame("message_stop", {"type": "message_stop"})]
    return "".join(frames).encode("utf-8")


def test_anthropic_sse_utf8_split_at_every_byte():
    """A multi-byte character can straddle two network chunks; every split point must decode."""
    s = session_with(SECRET_1=KEY)
    expected = f"café — SECRET_1 🎉 東京 {KEY}".replace("SECRET_1", KEY)
    wire = utf8_stream(["café — SEC", "RET_1 🎉 東京 SECRET_1"])
    for cut in range(1, len(wire)):
        r = AnthropicSSERestorer(s)
        out = r.feed(wire[:cut]) + r.feed(wire[cut:]) + r.finish()
        assert all(isinstance(f, bytes) for f in out)
        assert decode_anthropic(out)[0] == expected, cut
    # and byte by byte
    r = AnthropicSSERestorer(s)
    out = [f for i in range(len(wire)) for f in r.feed(wire[i:i + 1])] + r.finish()
    assert decode_anthropic(out)[0] == expected


def test_anthropic_sse_crlf_frames():
    s = session_with(SECRET_1=KEY)
    wire = utf8_stream(["key SECRET_", "1 é"], sep="\r\n\r\n")
    for cut in range(1, len(wire), 7):
        r = AnthropicSSERestorer(s)
        out = r.feed(wire[:cut]) + r.feed(wire[cut:]) + r.finish()
        text = ""
        for f in out:
            data = f.decode().replace("\r\n", "\n").split("data: ", 1)[1]
            text += (json.loads(data).get("delta") or {}).get("text", "")
        assert text == f"key {KEY} é", cut


def test_anthropic_sse_finish_keeps_the_input_type():
    s = session_with(SECRET_1=KEY)
    r = AnthropicSSERestorer(s)
    assert r.feed(b"event: ping\ndata: {\"type\": \"ping\"}") == []
    assert r.finish() == [b"event: ping\ndata: {\"type\": \"ping\"}"]
    r = AnthropicSSERestorer(s)
    r.feed("data: partial")
    assert r.finish() == ["data: partial"]
