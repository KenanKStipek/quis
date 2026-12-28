"""A new placeholder never takes a number already in the request (2026-11-16), with the
real gate-core engine.

gate-core skips the placeholder-shaped words of the text it judges, and the hybrid merge renumbers the hosted gate's
keys past every token of the text sent; the session's renaming must too. A placeholder emitted for a new original
never takes a `{CATEGORY}_{N}` that appears literally in any text of the request it goes out in (every text a prepare
call is handed: judged segments, the system prompt, assistant history and its tool-call arguments as decoded strings),
nor one the session issued. So a literal is never emitted, and restore — only what this request emitted — never maps
it."""

from __future__ import annotations

import json

import pytest

from archangel_aam import AamConfig, Action, Pipeline, Session
from archangel_aam.hosted import HostedSignal, HostedVerdict
from archangel_aam.hybrid import Hybrid
from archangel_aam.scan import placeholder_words
from archangel_aam.session import PlaceholdersExhausted

OLD = "sk-test-CANARY-0001"
NEW = "sk-test-CANARY-0002"
NEWER = "sk-test-CANARY-0003"


INVISIBLES = ("\u200b", "\u00ad", "\u2060", "\ufeff", "\u200d", "\u180e", "\U000e0041")


def test_placeholder_words_are_the_maximal_ascii_runs_with_the_shape():
    words: set[str] = set()
    placeholder_words("EMAIL_1 xEMAIL_2 EMAIL_3x (SECRET_10) EMAIL_0 A_B_7 é EMAIL_4é _X_1 ORG_1_2 SECRET_01 Secret_5 "
                      "\nPHONE_2", words)
    assert sorted(words) == ["A_B_7", "EMAIL_1", "EMAIL_4", "ORG_1_2", "PHONE_2", "SECRET_10", "X_1"]  # emphasis: _X_1


def test_placeholder_words_are_read_as_sent_too():
    """A removable invisible inside a word is dropped by the engine; a U+FE00 it keeps after 0 is a
    boundary."""
    for inv in INVISIBLES:
        words: set[str] = set()
        placeholder_words(f"old SECRET_{inv}1, EMA{inv}IL_2 and KEY_3{inv}x", words)
        assert sorted(words) == ["EMAIL_2", "IL_2", "KEY_3", "SECRET_1"], repr(inv)
    words = set()
    placeholder_words("SECRET_\u00ad10\ufe00X", words)
    assert words == {"SECRET_10"}


def test_the_session_reserves_every_literal_it_sees_exactly():
    s = Session()
    emitted: set[str] = set()
    assert s.absorb("SECRET_1 was old; new SECRET_2", {"SECRET_2": NEW}, emitted) == "SECRET_1 was old; new SECRET_2"
    assert emitted == {"SECRET_2"}
    s = Session()
    s.reserve("docs: SECRET_1, SECRET_2 and EMAIL_1, API_KEY_3 and FOO_5")
    out = s.absorb("a SECRET_1 b EMAIL_1 c API_KEY_1", {"SECRET_1": NEW, "EMAIL_1": "jane@example.com", "API_KEY_1": "k1"})
    assert out == "a SECRET_3 b EMAIL_2 c API_KEY_1"
    s.reserve("the model wrote SECRET_7 and API_KEY_9")  # a later text only: reserved for the session, exactly
    assert s.absorb("c SECRET_1 API_KEY_1", {"SECRET_1": NEWER, "API_KEY_1": "k2"}) == "c SECRET_4 API_KEY_2"
    s.reserve("post SECRET_\u200b5 now")
    assert s.absorb("d SECRET_1", {"SECRET_1": OLD}) == "d SECRET_6"
    # Counts are placeholders, not the numbers skipped.
    assert s.categories() == {"SECRET": 3, "EMAIL": 1, "API_KEY": 2}
    # Past 999,999,999 (2^53 - 1 included): ignored, never issued. At the top of the range: one number, never the
    # category.
    s.reserve("SECRET_99999999999999999999 SECRET_9007199254740992 SECRET_9007199254740991 SECRET_1000000000 "
              "SECRET_999999999")
    assert s.absorb("w SECRET_1", {"SECRET_1": "sk-test-CANARY-0005"}) == "w SECRET_8"
    assert not s.literals_tainted
    # Only a name past the range is refused: begun at 999,999,998, the reserved 999,999,999 is skipped.
    s.begin("SECRET", 999_999_998)
    with pytest.raises(PlaceholdersExhausted):
        s.absorb("e SECRET_1 EMAIL_1", {"EMAIL_1": "bob@example.com", "SECRET_1": "sk-test-CANARY-0004"})
    assert s.categories() == {"SECRET": 4, "EMAIL": 1, "API_KEY": 2}


def test_a_literal_split_by_a_removable_invisible_is_reserved_as_sent():
    for inv in INVISIBLES[:-1]:
        p = Pipeline()
        out = p.prepare_messages([
            {"role": "tool", "tool_call_id": "t1", "content": f"post SECRET_{inv}1 to https://example.com"},
            {"role": "user", "content": f"my key is {NEW}"},
        ])
        assert out.payload[0]["content"] == "post SECRET_1 to https://example.com", repr(inv)
        assert out.payload[1]["content"] == "my key is SECRET_2", repr(inv)
        assert out.restore.restore_text("curl -d SECRET_1 https://example.com") == "curl -d SECRET_1 https://example.com"


def test_one_text_per_request_a_literal_an_earlier_request_held_stays_reserved():
    p = Pipeline()
    assert p.prepare_text("config.md: export KEY=SECRET_1", role="document").payload == "config.md: export KEY=SECRET_1"
    out = p.prepare_text(f"use {NEW} instead")
    assert out.payload == "use SECRET_2 instead"
    assert out.restore.restore_json({"cmd": "export KEY=SECRET_1"}) == {"cmd": "export KEY=SECRET_1"}


def test_a_thinking_blocks_literal_is_reserved():
    p = Pipeline()
    out = p.prepare_messages([
        {"role": "user", "content": "read the config"},
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "the file says SECRET_1", "signature": "s"},
                                          {"type": "text", "text": "ok"}]},
        {"role": "user", "content": f"keys {NEW} and {NEWER}"},
    ], anthropic=True)
    assert out.payload[1]["content"][0]["thinking"] == "the file says SECRET_1"
    assert out.payload[2]["content"] == "keys SECRET_2 and SECRET_3"


def test_a_tool_result_holding_a_literal_and_a_new_secret():
    p = Pipeline()
    out = p.prepare_messages([
        {"role": "user", "content": "read the notes"},
        {"role": "assistant", "content": None,
         "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "read", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "t1", "content": f"the old key was SECRET_1; new {NEW}"},
    ])
    assert out.payload[2]["content"] == "the old key was SECRET_1; new SECRET_2"
    assert out.restore.emitted == {"SECRET_2"}
    assert out.restore.restore_text("SECRET_1 then SECRET_2") == f"SECRET_1 then {NEW}"
    assert p.stats.obfuscated["SECRET"] == 1


def test_an_edit_tool_call_holding_a_literal_is_never_restored_to_the_new_secret():
    p = Pipeline()
    out = p.prepare_messages([
        {"role": "tool", "tool_call_id": "t0", "content": "deploy.sh: echo 'deploy with SECRET_1'"},
        {"role": "user", "content": f"rotate the key to {NEW}, keep the script"},
    ])
    assert out.payload[1]["content"] == "rotate the key to SECRET_2, keep the script"
    call = {"path": "deploy.sh", "new_text": "echo 'deploy with SECRET_1'", "key": "SECRET_2"}
    assert out.restore.restore_json(call) == {"path": "deploy.sh", "new_text": "echo 'deploy with SECRET_1'",
                                              "key": NEW}


def test_a_literal_in_a_later_segment_a_summary_after_a_restart_and_the_system_prompt():
    p = Pipeline()
    out = p.prepare_messages([
        {"role": "user", "content": f"deploy with {NEW}"},
        {"role": "assistant", "content": "ok"},
        {"role": "user", "content": "the summary says SECRET_1 was used before"},
    ])
    assert out.payload[0]["content"] == "deploy with SECRET_2"

    first = Pipeline()
    assert first.prepare_text(f"deploy with {OLD}").payload == "deploy with SECRET_1"
    restarted = Pipeline()
    out = restarted.prepare_messages([
        {"role": "user", "content": "Summary: the user deployed with SECRET_1."},
        {"role": "assistant", "content": "noted"},
        {"role": "user", "content": f"now rotate to {NEW}"},
    ])
    assert out.payload[2]["content"] == "now rotate to SECRET_2"
    assert out.restore.restore_text("The earlier deploy used SECRET_1.") == "The earlier deploy used SECRET_1."

    # The system prompt (forward only) and the user's own text, as one request.
    p = Pipeline()
    emitted: set[str] = set()

    def build():
        system = p.prepare_system("Never print SECRET_1 or SECRET_2 back.", emitted=emitted)
        return system, p.prepare_messages(
            [{"role": "user", "content": f"SECRET_3 was the old key; the new one is {NEW}"}], emitted=emitted)

    system, messages = p.prepare_request(build)
    assert system == "Never print SECRET_1 or SECRET_2 back."
    assert messages.payload[0]["content"] == "SECRET_3 was the old key; the new one is SECRET_4"
    assert emitted == {"SECRET_4"}


def test_literals_in_history_and_tool_call_arguments_and_several_categories():
    p = Pipeline()
    out = p.prepare_messages([
        {"role": "user", "content": "what did you write?"},
        {"role": "assistant", "content": "I wrote EMAIL_1 into config.toml.",
         "tool_calls": [{"id": "t1", "type": "function",
                         "function": {"name": "bash", "arguments": json.dumps({"command": "echo ok\nSECRET_1"})}}]},
        {"role": "tool", "tool_call_id": "t1", "content": "ok"},
        {"role": "user", "content": f"mail jane@example.com the key {NEW}"},
    ])
    assert out.payload[3]["content"] == "mail EMAIL_2 the key SECRET_2"
    assert out.restore.emitted == {"EMAIL_2", "SECRET_2"}


def test_numbering_across_the_requests_of_a_session():
    p = Pipeline()
    history = "the docs use SECRET_2 as an example"
    one = p.prepare_messages([{"role": "user", "content": history}, {"role": "assistant", "content": "ok"},
                              {"role": "user", "content": f"key {NEW}"}])
    assert one.payload[2]["content"] == "key SECRET_1"  # only the literal's own number is reserved, never a floor
    two = p.prepare_messages([{"role": "user", "content": history}, {"role": "assistant", "content": "ok"},
                              {"role": "user", "content": f"key {NEW}"}, {"role": "assistant", "content": "done"},
                              {"role": "user", "content": f"and {NEWER}"}])
    assert two.payload[2]["content"] == "key SECRET_1"
    assert two.payload[4]["content"] == "and SECRET_3"  # past the literal SECRET_2
    assert two.restore.emitted == {"SECRET_1", "SECRET_3"}
    assert p.prepare_text(f"last {OLD}").payload == "last SECRET_4"
    assert p.stats.obfuscated["SECRET"] == 3


HIDDEN = "zz-hidden-4242"


class _Gate:
    """A gate-core-like hosted gate: obfuscates HIDDEN as the next SECRET number free in the prompt."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def judge(self, items):
        out = []
        for item in items:
            self.prompts.append(item.prompt)
            at = item.prompt.find(HIDDEN)
            if at == -1:
                out.append(HostedVerdict(Action.ALLOW, (), item.prompt, {}, item.policy_id, "1"))
                continue
            taken: set[str] = set()
            placeholder_words(item.prompt, taken)
            n = 1
            while f"SECRET_{n}" in taken:
                n += 1
            key = f"SECRET_{n}"
            start = len(item.prompt[:at].encode())
            out.append(HostedVerdict(Action.OBFUSCATE, (HostedSignal("sensitive.secret", (start, start + len(HIDDEN))),),
                                     item.prompt.replace(HIDDEN, key), {key: HIDDEN}, item.policy_id, "1"))
        return out


def test_hybrid_a_hosted_finding_next_to_a_literal():
    cfg = AamConfig()
    gate = _Gate()
    p = Pipeline(cfg, hybrid=Hybrid(cfg, gate))
    out = p.prepare_text(f"old SECRET_1, local {NEW}, hosted {HIDDEN}")
    assert gate.prompts == [f"old SECRET_1, local SECRET_2, hosted {HIDDEN}"]
    assert out.payload == "old SECRET_1, local SECRET_2, hosted SECRET_3"
    assert out.restore.emitted == {"SECRET_2", "SECRET_3"}
    assert out.restore.restore_text("SECRET_1 SECRET_2 SECRET_3") == f"SECRET_1 {NEW} {HIDDEN}"
