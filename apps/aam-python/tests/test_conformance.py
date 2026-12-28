"""The shared conformance vectors (conformance/aam/*.json) — docs/aam-plugin.md §4."""

from __future__ import annotations

import json
from typing import Any

import pytest

from archangel_aam import (
    WITHHELD,
    AamConfig,
    Action,
    Emitted,
    Engine,
    EngineError,
    Pipeline,
    Session,
    Signal,
    StreamRestorer,
    Verdict,
    forward,
    forward_tracked,
    restore_json,
    restore_text,
)
from archangel_aam.scan import placeholder_words
from archangel_aam.session import PLACEHOLDERS_EXHAUSTED_SIGNAL, PlaceholdersExhausted
from archangel_aam.stream import restore_json_text
from conftest import CONFORMANCE, load_vectors


def all_splits(text: str):
    n = len(text)
    yield [text]
    for i in range(1, n):
        yield [text[:i], text[i:]]
    for i in range(1, n):
        for j in range(i + 1, n):
            yield [text[:i], text[i:j], text[j:]]


def stream(chunks, reverse_map):
    r = StreamRestorer(reverse_map)
    return "".join(r.push(c) for c in chunks) + r.finish()


@pytest.mark.parametrize("case", load_vectors("restore_text.json"), ids=lambda c: c["name"])
def test_restore_text(case):
    assert restore_text(case["input"], case["map"]) == case["expected"]


@pytest.mark.parametrize("case", load_vectors("restore_text.json"), ids=lambda c: c["name"])
def test_stream_restore_every_split(case):
    for chunks in all_splits(case["input"]):
        assert stream(chunks, case["map"]) == case["expected"], chunks
    assert stream(list(case["input"]), case["map"]) == case["expected"]


@pytest.mark.parametrize("case", load_vectors("restore_json.json"), ids=lambda c: c["name"])
def test_restore_json(case):
    assert restore_json(case["input"], case["map"]) == case["expected"]


@pytest.mark.parametrize("case", load_vectors("restore_json.json"), ids=lambda c: c["name"])
def test_restore_json_text(case):
    """The same through the restorer of tool-call arguments held as JSON text (§4: never a textual replace inside
    JSON text, where an escape such as `\\n` glues a word character to a placeholder)."""
    for text in (json.dumps(case["input"]), json.dumps(case["input"], ensure_ascii=False, indent=1)):
        assert json.loads(restore_json_text(text, case["map"])) == case["expected"]


@pytest.mark.parametrize("case", load_vectors("forward.json"), ids=lambda c: c["name"])
def test_forward(case):
    assert forward(case["input"], case["map"]) == case["expected"]


def test_forward_inverts_restore_on_restored_text(vectors):
    case = next(c for c in vectors("forward.json") if c["name"] == "restore_then_forward_round_trips")
    reverse = {v: k for k, v in case["map"].items()}
    assert restore_text(case["expected"], reverse) == case["input"]


def _request_text(item) -> str:
    """A session.json request text: a string, {category, from, to} or {repeat, times, then}."""
    if isinstance(item, str):
        return item
    if "category" in item:
        return " ".join(f"{item['category']}_{n}" for n in range(item["from"], item["to"] + 1))
    return item["repeat"] * item["times"] + item["then"]


def _reserve(session: Session, step: dict) -> None:
    """A session step's texts the session was handed first: reserved."""
    for text in step["request_texts"]:
        session.reserve(_request_text(text))


def _begun(case: dict) -> Session:
    session = Session()
    for category, n in case["begin"].items():
        session.begin(category, n)
    return session


@pytest.mark.parametrize("case", load_vectors("session.json"), ids=lambda c: c["name"])
def test_session(case):
    session = _begun(case)
    for step in case["steps"]:
        _reserve(session, step)
        if step["expected_error"] is not None:
            assert step["expected_error"] == PLACEHOLDERS_EXHAUSTED_SIGNAL
            with pytest.raises(PlaceholdersExhausted):
                session.absorb(step["output_prompt"], step["map"])
        else:
            assert session.absorb(step["output_prompt"], step["map"]) == step["expected"]
        assert session.literals_tainted == step["expected_literals_tainted"]
    assert session.reverse_map == case["expected_reverse_map"]


def test_the_removable_invisibles_are_gate_cores():
    """session.json's invisible_ranges (checked against gate-core by aam-core): scan.INVISIBLE_RE over every scalar."""
    from archangel_aam.scan import INVISIBLE_RE

    ranges = json.loads((CONFORMANCE / "session.json").read_text(encoding="utf-8"))["invisible_ranges"]
    wrong = [cp for cp in range(0x110000) if not 0xD800 <= cp <= 0xDFFF
             and bool(INVISIBLE_RE.match(chr(cp))) != any(a <= cp <= b for a, b in ranges)]
    assert [hex(cp) for cp in wrong[:10]] == []


@pytest.mark.parametrize("case", json.loads((CONFORMANCE / "session.json").read_text(encoding="utf-8"))["word_cases"],
                         ids=lambda c: c["name"])
def test_placeholder_words(case):
    words: set[str] = set()
    placeholder_words(case["text"], words)
    assert sorted(words) == case["expected"]


@pytest.mark.parametrize("case", load_vectors("forward.json"), ids=lambda c: c["name"])
def test_forward_reports_what_it_emitted(case):
    out, emitted = forward_tracked(case["input"], case["map"])
    assert out == case["expected"]
    assert sorted(emitted) == case["emitted"]


@pytest.mark.parametrize("case", load_vectors("session.json"), ids=lambda c: c["name"])
def test_session_absorb_reports_what_it_emitted(case):
    session = _begun(case)
    for step in case["steps"]:
        _reserve(session, step)
        if step["expected_error"] is not None:
            with pytest.raises(PlaceholdersExhausted):
                session.absorb_tracked(step["output_prompt"], step["map"])
            continue
        text, emitted = session.absorb_tracked(step["output_prompt"], step["map"])
        assert text == step["expected"]
        assert sorted(emitted) == step["emitted"]


# ---------------------------------------------------------------- requests.json: restore only what was sent, taint

_ROLE_POLICY = {"user": "aam.user", "document": "aam.document", "system": "aam.document",
                "system_message": "aam.document", "tool_description": "aam.document"}
_UNJUDGED = ("history", "signed", "unknown")
_ACTIONS = {"allow": Action.ALLOW, "censor": Action.CENSOR, "obfuscate": Action.OBFUSCATE, "reject": Action.REJECT}


def _judgments_of(seg: dict) -> list[dict]:
    """The judgments a segment needs: its own, or its `parts` (a user turn led by <system-reminder> blocks)."""
    if seg["role"] == "call":
        return seg["judged"]
    if seg["role"] in _UNJUDGED:
        return []
    return seg.get("parts", [seg])


class VectorEngine(Engine):
    """The engine of a requests.json case: its judgment of each (role, raw text), as the vectors give it."""

    def __init__(self, case: dict) -> None:
        super().__init__()
        self.judgments: dict[tuple[str, str], dict] = {}
        self.calls = any(seg["role"] == "call" for request in case["requests"] for seg in request["segments"])
        for request in case["requests"]:
            for seg in request["segments"]:
                for part in _judgments_of(seg):
                    self.judgments[(_ROLE_POLICY[part["role"]], part["raw"])] = part

    def judge(self, text, policy_id, custom_terms=(), *, names=False):
        if self.calls and (policy_id, text) not in self.judgments:  # a string of a call that isn't listed holds nothing
            return Verdict(Action.ALLOW, 0.0, (), policy_id, "1", output_prompt=text)
        seg = self.judgments[(policy_id, text)]
        if seg["action"] == "engine_error":  # the engine fails on this text
            raise EngineError("engine failed: Boom")
        signals = tuple(Signal(name.split(".")[0], name, None, 0.9) for name in seg["signals"])
        action = _ACTIONS[seg["action"]]
        output_prompt = None if action == Action.REJECT else seg["output_prompt"]
        return Verdict(action, 0.9 if signals else 0.0, signals, policy_id, "1",
                       output_prompt=output_prompt, obfuscation_map=dict(seg["map"]) or None)


def _message(seg: dict) -> dict:
    """A segment as an Anthropic Messages entry (`prepare_messages(..., anthropic=True)`); the system prompt goes
    through `prepare_system`."""
    role = seg["role"]
    if role == "user":
        return {"role": "user", "content": seg["raw"]}
    if role == "document":
        return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": seg["raw"]}]}
    if role == "system_message":
        return {"role": "system", "content": seg["raw"]}
    if role == "tool_description":
        definition = {"name": "mcp__vectors__tool", "description": seg["raw"], "input_schema": {"type": "object"}}
        return {"role": "system", "content": [{"type": "tool_addition",
                                               "tool": {"type": "tool_definition", "definition": definition}}]}
    if role == "signed":
        return {"role": "assistant", "content": [{"type": "compaction", "content": seg["text"], "signature": "sig"}]}
    if role == "call":
        return {"role": "assistant", "content": [
            {"type": "tool_use", "id": seg["id"], "name": "run", "input": seg["input"]}]}
    if role == "unknown":
        return {"role": "assistant", "content": [seg.get("block") or {"type": "future_block", "text": seg["text"]}]}
    assert role == "history", role
    return {"role": "assistant", "content": seg["text"]}


def _messages(segments: list[dict]) -> tuple[list[dict], list[tuple[int, int | None]]]:
    """The segments as messages, and where each segment's text sits: (message index, block index or None). A signed
    segment in a user message leads it; the next (user) segment's text is that message's second block."""
    messages: list[dict] = []
    owners: list[tuple[int, int | None]] = []
    lead = False
    for seg in segments:
        if lead:
            assert seg["role"] == "user"
            messages[-1]["content"].append({"type": "text", "text": seg["raw"]})
            owners.append((len(messages) - 1, 1))
            lead = False
            continue
        if seg["role"] == "signed" and seg.get("message") == "user":
            messages.append({"role": "user", "content": [{"type": "compaction", "content": seg["text"], "signature": "sig"}]})
            owners.append((len(messages) - 1, None))
            lead = True
            continue
        messages.append(_message(seg))
        owners.append((len(messages) - 1, None))
    return messages, owners


def _sent(seg: dict, message: dict, block: int | None = None) -> Any:
    """What the prepared message sends for its segment."""
    content = message["content"]
    if block is not None:
        return content[block]["text"]
    if seg["role"] == "document":
        return content[0]["content"]
    if seg["role"] == "call":
        return content[0]["input"]
    if seg["role"] == "tool_description":
        return content[0]["tool"]["definition"]["description"]
    if seg["role"] == "signed":
        return content[0]["content"]
    if seg["role"] == "unknown" and "block" in seg:
        # The text was in the block's structure: none of it may go out.
        sent = json.dumps(content[0], ensure_ascii=False)
        assert seg["text"] not in sent and WITHHELD in sent, sent
        return WITHHELD
    if seg["role"] == "unknown":
        return content[0]["text"]
    return content


@pytest.mark.parametrize("case", load_vectors("requests.json"), ids=lambda c: c["name"])
def test_requests(case):
    """Each request goes through the real pipeline (§5); the reply is restored with that request's restorer."""
    config = AamConfig(restore_taint=case["taint"], restore_tool_calls=case["tool_calls"],
                       restore_categories=tuple(sorted(case["categories"].items())), judge_system=case["judge_system"],
                       fail_mode=case["fail_mode"])
    pipeline = Pipeline(config, engine=VectorEngine(case))
    for category, n in case["begin"].items():
        pipeline.session.begin(category, n)
    records: dict[str, set[str]] = {}  # the browser's conversation record: emitted sets by conversation root
    for i, request in enumerate(case["requests"]):
        segments = request["segments"]
        emitted = Emitted()
        prompt = None
        if segments and segments[0]["role"] == "system":  # the system prompt comes first
            prompt = segments[0]["raw"]
            segments = segments[1:]
        messages, owners = _messages(segments)

        def build(prompt=prompt, messages=messages, emitted=emitted):
            # One request, as the integrations make it: the system prompt and the messages together.
            system = [] if prompt is None else [pipeline.prepare_system(prompt, emitted=emitted)]
            return system, pipeline.prepare_messages(messages, anthropic=True, emitted=emitted)

        system, prepared = pipeline.prepare_request(build)
        rejection = None if prepared.rejection is None else list(prepared.rejection.signals)
        assert rejection == request["expected_rejection"], i
        sent = [] if prepared.payload is None else system + [
            _sent(s, prepared.payload[m], block) for s, (m, block) in zip(segments, owners)]
        assert sent == request["expected_sent"], i
        assert sorted(prepared.restore.emitted) == request["expected_emitted"], i
        restore = prepared.restore
        if case["scope"] == "conversation":
            record = records.setdefault(request["conversation"], set())
            record |= prepared.restore.emitted
            restore = pipeline.session.restorer(record)
        assert sorted(restore.emitted) == request["expected_restorable"], i
        assert pipeline.session.tainted == request["expected_tainted"], i
        assert pipeline.session.literals_tainted == request["expected_literals_tainted"], i
        reply, expected = request["reply"], request["expected_reply"]
        assert restore.restore_text(reply["text"]) == expected["text"], i
        for chunks in [*all_splits(reply["text"]), list(reply["text"])]:
            r = restore.stream_restorer()
            assert "".join(r.push(c) for c in chunks) + r.finish() == expected["text"], (i, chunks)
        ids = reply.get("call_ids", [""] * len(reply["tool_calls"]))
        assert [restore.restore_json(t, call) for t, call in zip(reply["tool_calls"], ids)] == expected["tool_calls"], i
        # Tool-call arguments as streamed JSON text take the same (tainted) dictionary.
        for call, id_, want in zip(reply["tool_calls"], ids, expected["tool_calls"]):
            j = restore.json_stream_restorer(id_)
            j.push(json.dumps(call))
            assert json.loads(j.finish()) == want, i


def test_is_word_is_exactly_the_engine_set_over_every_scalar_value():
    """word_chars.json lists gate-core's word characters (§4.2); `is_word` must agree on every scalar value."""
    from archangel_aam.scan import is_word
    from conftest import CONFORMANCE

    ranges = json.loads((CONFORMANCE / "word_chars.json").read_text(encoding="utf-8"))["ranges"]
    want = bytearray(0x110000)
    for start, end in ranges:
        want[start : end + 1] = b"\x01" * (end - start + 1)
    wrong = [cp for cp in range(0x110000) if not 0xD800 <= cp <= 0xDFFF and is_word(chr(cp)) != bool(want[cp])]
    assert [hex(cp) for cp in wrong[:10]] == [] and not wrong


def test_the_word_run_expressions_are_is_word():
    """The hosted checks find placeholders by runs of word characters (`word_run_re`): its expressions match exactly
    the characters `is_word` accepts, every scalar value and lone surrogate (the ASCII one over ASCII)."""
    from archangel_aam.scan import is_word, word_run_re

    every = "".join(map(chr, range(0x110000)))
    matched = bytearray(0x110000)
    for m in word_run_re(every).finditer(every):
        matched[m.start() : m.end()] = b"\x01" * (m.end() - m.start())
    wrong = [cp for cp in range(0x110000) if is_word(chr(cp)) != bool(matched[cp])]
    assert [hex(cp) for cp in wrong[:10]] == []
    ascii_ = "".join(map(chr, range(0x80)))
    assert "".join(word_run_re(ascii_).findall(ascii_)) == "".join(c for c in ascii_ if is_word(c))


@pytest.mark.parametrize("case", load_vectors("names.json"), ids=lambda c: c["name"])
def test_names_with_the_real_engine(case):
    """names.json (§7): the real engine's judgment with names off and on, then the restore of a reply."""
    from archangel_aam import judge

    v = judge(case["raw"], case["policy"], names=case["names"])
    assert v.action.value == case["action"]
    assert v.output_prompt == case["output_prompt"]
    assert (v.obfuscation_map or {}) == case["map"]
    pipeline = Pipeline(AamConfig(names=case["names"]))
    prepared = pipeline.prepare_text(case["raw"]) if case["policy"] == "aam.user" else None
    if prepared is not None:
        assert prepared.payload == case["output_prompt"]
        assert prepared.restore.restore_text(case["reply"]) == case["expected_reply"]
    session = Session()
    assert session.absorb(v.output_prompt, v.obfuscation_map or {}) == case["output_prompt"]
    assert restore_text(case["reply"], session.reverse_map) == case["expected_reply"]


def test_names_vectors_cover_names_off_and_on():
    assert {c["names"] for c in load_vectors("names.json")} == {False, True}


@pytest.mark.parametrize("case", load_vectors("overlaps.json"), ids=lambda c: c["name"])
def test_overlaps_with_the_real_engine(case):
    """overlaps.json: the real engine's judgment of overlapping sensitive matches (the union rule)."""
    from archangel_aam import AamConfig, CustomTerm, Pipeline, judge, restore_anthropic_message
    from archangel_aam.hosted import Judgment

    terms = [(t["value"], t["category"]) for t in case["terms"]]
    v = judge(case["raw"], case["policy"], terms, names=case["names"])
    assert v.action.value == case["action"]
    assert v.output_prompt == case["output_prompt"]
    assert (v.obfuscation_map or {}) == case["map"]
    assert sorted(s.name for s in v.signals) == case["signals"]
    members = Judgment.of(v, case["raw"], terms).members
    assert {k: list(c) for k, c in members.items()} == case["members"]
    restore = case.get("restore")
    if restore is not None:
        p = Pipeline(AamConfig(custom_terms=tuple(CustomTerm(v_, c_) for v_, c_ in terms),
                               restore_tool_calls=restore["tool_calls"],
                               restore_categories=tuple(restore["categories"].items())))
        out = p.prepare_messages([{"role": "user", "content": case["raw"]}])
        assert out.rejection is None
        assert out.restore.restore_text(restore["reply"]) == restore["expected_reply"]
        msg = restore_anthropic_message({"content": [{"type": "tool_use", "input": restore["tool_call"]}]}, out.restore)
        assert msg["content"][0]["input"] == restore["expected_tool_call"]


# ---------------------------------------------------------------- attack_sentences.json: an attack goes with its sentence (real engine)


@pytest.mark.parametrize("case", load_vectors("attack_sentences.json"), ids=lambda c: c["name"])
def test_attack_sentences(case):
    engine = Engine()
    for role in ("document", "user"):
        v, expected = engine.judge(case["raw"], f"aam.{role}"), case[role]
        assert (v.action.value, v.output_prompt) == (expected["action"], expected["output_prompt"])
        assert (v.obfuscation_map or {}) == expected["map"]
        assert sorted(s.name for s in v.signals) == case["signals"]
    sent = Pipeline(AamConfig(), engine=engine).prepare_text(case["raw"], "document").payload
    assert sent == case["document"]["output_prompt"]


# ---------------------------------------------------------------- pages.json: a page's comments are censored (real engine)


@pytest.mark.parametrize("case", load_vectors("pages.json"), ids=lambda c: c["name"])
def test_pages(case):
    engine = Engine()
    for page, expected in ((False, case["document"]), (True, case["page"])):
        v = engine.judge(case["raw"], "aam.document", page=page)
        assert (v.action.value, v.output_prompt) == (expected["action"], expected["output_prompt"])
        assert (v.obfuscation_map or {}) == case["map"]
        assert sorted(s.name for s in v.signals) == expected["signals"]
    pipeline = Pipeline(AamConfig(), engine=engine)
    roles = ("document", "page", "document")
    for _ in range(2):  # the second time from the cache: neither role ever gets the other's judgment
        sent = [pipeline.prepare_text(case["raw"], role).payload for role in roles]
        assert sent == [case[role]["output_prompt"] for role in roles]
    assert pipeline.stats.judged == 2
    for role in ("document", "page"):  # alone in a session, each taints it or doesn't
        alone = Pipeline(AamConfig(), engine=engine)
        assert alone.prepare_text(case["raw"], role).payload == case[role]["output_prompt"]
        assert alone.session.tainted is case[role]["tainted"]
