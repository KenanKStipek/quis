"""A simple secret, a word or a short number, is hidden where a word names it and in the assistant's own words, and not
remembered for the rest of the session; a custom term is remembered, whatever its category. What the shared vectors hold
(`requests.json`) isn't repeated here, and the assistant's tool calls are in `test_tool_echo.py`."""

from __future__ import annotations

import json

import pytest

from archangel_aam import AamConfig, Pipeline
from archangel_aam.session import Session, is_simple_secret
from fakes import FakeEngine


def test_what_is_simple():
    for value in ("function", "HttpClient", "a" * 16, "1", "12345678"):
        assert is_simple_secret("SECRET", value), value
    for value in ("a" * 17, "123456789", "hunter2", "a b", "größe", "١٢٣٤", "word\n", ""):
        assert not is_simple_secret("SECRET", value), value
    assert not is_simple_secret("CODENAME", "function")
    # Digits of any category: a short phone number, a record's.
    assert is_simple_secret("PHONE", "482913") and is_simple_secret("EMPLOYEE", "1")
    assert not any(is_simple_secret("PHONE", value) for value in ("5550100", "30028841", "555-010", "123456789", "482913\n", ""))


def test_it_keeps_its_name_and_is_never_forward_mapped():
    s = Session()
    assert s.absorb("PIN: SECRET_1", {"SECRET_1": "1000"}) == "PIN: SECRET_1"
    assert s.forward("max 1000") == "max 1000"
    emitted: set[str] = set()
    assert s.forward_own_words("max 1000", emitted) == "max SECRET_1" and emitted == {"SECRET_1"}
    assert s.forward_json({"max": "1000"}) == {"max": "1000"}
    assert s.forward_json_text('{"broken": 1000') == '{"broken": 1000'
    assert s.absorb("PIN: SECRET_1", {"SECRET_1": "1000"}) == "PIN: SECRET_1"
    assert s.categories() == {"SECRET": 1}
    assert s.restorer({"SECRET_1"}).restore_json({"new": "PIN: SECRET_1"}) == {"new": "PIN: 1000"}
    # A new one, simple or not, is known there at once.
    s.absorb("PIN: SECRET_1, SECRET_2", {"SECRET_1": "2000", "SECRET_2": "hunter2"})
    assert s.forward_own_words("1000 2000 hunter2") == "SECRET_1 SECRET_2 SECRET_3"


@pytest.mark.parametrize("again", [{"CODENAME_1": "falcon"}, {"SECRET_1": "falcon"}])
def test_one_that_comes_as_a_term_too_is_remembered_from_then_on(again):
    s = Session()
    s.absorb("password: SECRET_1", {"SECRET_1": "falcon"})
    name = next(iter(again))
    assert s.absorb(f"Ship {name}", again, is_term=lambda value: value == "falcon") == "Ship SECRET_1"
    assert s.forward("the falcon") == "the SECRET_1"
    s.absorb("password: SECRET_1", {"SECRET_1": "falcon"})
    assert s.forward("the falcon") == "the SECRET_1"


def test_it_is_hidden_in_the_assistants_words_and_a_number_in_its_tool_calls():
    """No rule reads the assistant's own words, so a PIN its reply repeated would go out with the next request. In what it
    wrote into a file or a command, where nobody remembers how, a number is hidden and a word that none names stays."""
    said, hidden = "Your PIN is 4711 for function.", "Your PIN is SECRET_1 for SECRET_2."
    call, written = {"content": "function a() { return 4711 }"}, {"content": "function a() { return SECRET_1 }"}
    text, user = {"type": "text", "text": said}, {"role": "user", "content": "Read 4711 bytes."}

    def sent(prepare, messages):
        p = Pipeline(AamConfig(), engine=FakeEngine())
        p.session.absorb('PIN: SECRET_1, password "SECRET_2"', {"SECRET_1": "4711", "SECRET_2": "function"})
        return getattr(p, prepare)(messages).payload

    def chat(words, args):
        return {"role": "assistant", "content": words, "refusal": words, "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "write", "arguments": json.dumps(args)}}]}

    assert sent("prepare_messages", [chat(said, call), user]) == [chat(hidden, written), user]
    use = {"type": "tool_use", "id": "c1", "name": "Write", "input": call}
    assert sent("prepare_messages", [{"role": "assistant", "content": [text, use]}, user]) == [
        {"role": "assistant", "content": [{**text, "text": hidden}, {**use, "input": written}]}, user]
    patch = {"type": "custom_tool_call", "call_id": "c1", "name": "apply_patch", "input": call["content"]}
    assert sent("prepare_responses_input", [{"role": "assistant", "content": said}, patch, user]) == [
        {"role": "assistant", "content": hidden}, {**patch, "input": written["content"]}, user]
