"""The hybrid-mode canary (docs/aam-plugin.md §1, §6): across every shape the library and its integrations take — the
library's prepare calls, a real LiteLLM proxy on each route, the Open WebUI filter and the Circuitry adapter — no
original, no API key and no path ever reaches the (mock) hosted gate, nor the model, nor the logs. Only the locally
cleaned text leaves, with the role's built-in policy and the target model; the key goes only in `Authorization`."""

from __future__ import annotations

import json
import logging

import pytest

import aam_guardrail
import hosted_gate
from archangel_aam import AamConfig, CustomTerm, Emitted, Engine, Pipeline, RemoteConfig, Secret, attach_hybrid
from archangel_circuitry import wrap_adapter
from litellm_harness import build
from test_circuitry_adapter import FakeAdapter
from test_openwebui_filter import call, load_filter

GATE_KEY_CANARY = "qk-canary-hosted-api-key"
SECRET = "sk-test-CANARY-7f3a9b2c"
MAIL = "jane.canary@example.com"
FILE_TERM = "Project Falcon"
SYNCED_TERM = "Acme Widgets"
HEADER = "header-canary-value"
CANARIES = (SECRET, MAIL, FILE_TERM, SYNCED_TERM)
ALL = f"key {SECRET}, mail {MAIL}, for {FILE_TERM} and {SYNCED_TERM}"


@pytest.fixture
def gate():
    g, server = hosted_gate.start()
    g.terms = [(SYNCED_TERM, "CLIENT")]
    yield g
    server.shutdown()
    server.server_close()


@pytest.fixture
def config_file(tmp_path, gate, monkeypatch):
    """A quis config with hybrid mode on, and the key in the environment."""
    path = tmp_path / "home" / "canary-user" / ".config" / "quis" / "config.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(f"judge_system: true\njudge_tools: all\nremote:\n  url: {gate.origin}\n  timeout_ms: 5000\n"
                    f"custom_terms:\n  - {{ value: \"{FILE_TERM}\", category: CODENAME }}\n", encoding="utf-8")
    monkeypatch.setenv("QUIS_API_KEY", GATE_KEY_CANARY)
    monkeypatch.setenv("QUIS_CONFIG", str(path))
    monkeypatch.setenv("HOME", str(tmp_path / "home" / "canary-user"))
    return path


def assert_only_cleaned_text(gate: hosted_gate.Gate, *, paths: tuple[str, ...] = (), markers: tuple[str, ...] = (),
                             targets: tuple[str | None, ...] = ()) -> None:
    bodies = gate.process_bodies()
    prompts = [b["prompt"] for b in bodies]
    for marker in markers:  # real traffic: every shape reached the gate
        assert any(p.startswith(marker) for p in prompts), (marker, prompts)
    for body in bodies:
        assert set(body) <= {"prompt", "policy_id", "target_model"}, body
        assert body["policy_id"] in ("aam.user", "aam.document"), body
    for target in targets:
        assert any(b.get("target_model") == target for b in bodies), (target, bodies)
    for seen in gate.seen:
        assert seen.authorization == f"Bearer {GATE_KEY_CANARY}", seen.path
        rest = json.dumps({k: v for k, v in seen.headers.items() if k != "authorization"}) + seen.path + seen.body
        for value in (*CANARIES, GATE_KEY_CANARY, HEADER, *paths):
            assert value not in rest, (value, seen.path)
    sent = gate.everything_sent()
    for value in (*CANARIES, HEADER, *paths):
        assert value not in sent, value
    assert all(p.count("[withheld") == 0 for p in prompts), prompts


def test_library_shapes(gate, config_file, caplog):
    caplog.set_level(logging.DEBUG, logger="archangel_aam")
    pipeline = Pipeline.from_config()
    assert pipeline.config_error is None and pipeline.hybrid is not None
    try:
        chat = pipeline.prepare_messages([
            {"role": "system", "content": f"setup: {ALL}"},
            {"role": "user", "content": f"user: {ALL}"},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "read", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": f"chat tool: {ALL}"},
        ], target_model="openai/gpt-5.2")
        anthropic = pipeline.prepare_request(lambda: (
            pipeline.prepare_system(f"anthropic system: {ALL}"),
            pipeline.prepare_tools([{"name": "mcp__notes__find", "description": f"tool definition: {ALL}",
                                     "input_schema": {"type": "object"}}]),
            pipeline.prepare_messages([
                {"role": "user", "content": [
                    {"type": "text", "text": f"anthropic user: {ALL}"},
                    {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": f"doc: {ALL}"}}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read", "input": {"p": "x"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": f"tool: {ALL}"}]},
            ], anthropic=True)), target_model="anthropic/claude-opus-5-5")
        responses = pipeline.prepare_responses_input([
            {"role": "user", "content": [{"type": "input_text", "text": f"responses: {ALL}"}]},
            {"type": "function_call", "call_id": "f1", "name": "read", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "f1", "output": f"responses tool: {ALL}"},
        ], target_model="openai/gpt-5.2")
        text = pipeline.prepare_text(f"text: {ALL}")
        payloads = json.dumps([chat.payload, anthropic[0], anthropic[1], anthropic[2].payload, responses.payload,
                               text.payload])
        for value in CANARIES:
            assert value not in payloads, value  # nor upstream
        assert_only_cleaned_text(gate, paths=(str(config_file), str(config_file.parent.parent.parent)), markers=(
            "setup:", "user:", "chat tool:", "anthropic system:", "tool definition:", "anthropic user:", "doc:", "tool:",
            "responses:", "responses tool:", "text:"), targets=("openai/gpt-5.2", "anthropic/claude-opus-5-5", None))
        assert all("SECRET_" in p and "EMAIL_" in p and "CODENAME_" in p and "CLIENT_" in p for p in gate.prompts())
        restored = text.restore.restore_text(text.payload)
        assert restored == f"text: {ALL}"  # restore stays local
        for value in (*CANARIES, GATE_KEY_CANARY):
            assert value not in caplog.text, value
    finally:
        pipeline.hybrid.close()


async def test_litellm_routes(tmp_path, monkeypatch, gate, config_file, caplog):
    """A real LiteLLM proxy (in process) with the guardrail in hybrid mode, on every route it judges. (LiteLLM's own
    debug log prints request bodies as the client sent them, before any guardrail runs: only AAM's loggers are
    checked.)"""
    caplog.set_level(logging.DEBUG, logger="archangel_aam")
    monkeypatch.setattr(aam_guardrail, "_proxy_authenticates", lambda: True)
    stack = await build(tmp_path, monkeypatch, params={"aam_config": str(config_file)}, engine=Engine)
    try:
        assert stack.guardrail.config_error is None and stack.guardrail._hybrid is not None
        headers = {"x-canary": HEADER}
        anthropic = {"anthropic-version": "2023-06-01", **headers}
        calls = [
            ("/v1/chat/completions", {"model": "fake", "messages": [
                {"role": "user", "content": f"chat: {ALL}"},
                {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "read", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": f"chat tool: {ALL}"}]}, headers),
            ("/v1/chat/completions", {"model": "fake", "stream": True,
                                      "messages": [{"role": "user", "content": f"stream: {ALL}"}]}, headers),
            ("/v1/completions", {"model": "fake", "prompt": f"completion: {ALL}", "max_tokens": 5}, headers),
            ("/v1/responses", {"model": "fake", "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"responses: {ALL}"}]},
                {"type": "function_call", "call_id": "f1", "name": "read", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "f1", "output": f"responses tool: {ALL}"}]}, headers),
            ("/v1/messages", {"model": "fake", "max_tokens": 5, "system": f"messages system: {ALL}", "messages": [
                {"role": "user", "content": [{"type": "text", "text": f"messages user: {ALL}"}]}]}, anthropic),
        ]
        for path, body, h in calls:
            response = await stack.client.post(path, json=body, headers=h)
            assert response.status_code == 200, (path, response.text)
        assert len(gate.calls()) == len(calls)  # one hosted call per request, every field of it included
        assert_only_cleaned_text(gate, paths=(str(config_file), str(tmp_path)), markers=(
            "chat:", "chat tool:", "stream:", "completion:", "responses:", "responses tool:", "messages system:",
            "messages user:"), targets=("openai/fake", "anthropic/fake"))
        upstream = json.dumps(stack.upstream.requests)
        for value in (*CANARIES, GATE_KEY_CANARY):
            assert value not in upstream, value
        logged = "\n".join(stack.capture.events) + "\n".join(
            r.getMessage() for r in caplog.records if r.name.startswith("archangel_aam"))
        for value in (*CANARIES, GATE_KEY_CANARY):
            assert value not in logged, value
    finally:
        if stack.guardrail._hybrid is not None:
            stack.guardrail._hybrid.close()
        stack.upstream.stop()


def test_litellm_guardrail_fails_closed_on_a_hybrid_problem(gate, config_file, monkeypatch):
    """No key, or a key that may not sync under fail_mode closed: the guardrail stays loaded and rejects every request
    (config.invalid), naming the problem, never a value."""
    monkeypatch.delenv("QUIS_API_KEY")
    no_key = aam_guardrail.AamGuardrail(aam_config=str(config_file))
    assert no_key.config_error is not None and no_key.config_error.signals == ("config.invalid",)
    assert "there is no API key for it: set QUIS_API_KEY" in no_key.config_error.text
    monkeypatch.setenv("QUIS_API_KEY", GATE_KEY_CANARY)
    gate.sync_mode = hosted_gate.Mode(status=403)
    no_scope = aam_guardrail.AamGuardrail(aam_config=str(config_file))
    assert no_scope.config_error is not None and "create a key with policy sync allowed" in no_scope.config_error.text
    assert gate.calls() == []  # nothing judged, nothing sent


async def test_litellm_hosted_failure_rejects_and_open_keeps_the_local_verdict(tmp_path, monkeypatch, gate,
                                                                                config_file):
    gate.mode = hosted_gate.Mode(status=503)
    stack = await build(tmp_path, monkeypatch, params={"aam_config": str(config_file)}, engine=Engine)
    try:
        response = await stack.client.post("/v1/chat/completions", json={
            "model": "fake", "messages": [{"role": "user", "content": f"deploy with {SECRET}"}]})
        assert response.status_code == 200
        text = response.json()["choices"][0]["message"]["content"]
        assert "Signals: hosted.unavailable" in text and "with fail_mode: open it is sent after the check on this computer alone" in text
        assert stack.upstream.requests == []  # never reached the model
    finally:
        stack.guardrail._hybrid.close()
        stack.upstream.stop()
    stack = await build(tmp_path, monkeypatch, params={"aam_config": str(config_file), "fail_mode": "open"},
                        engine=Engine)
    try:
        response = await stack.client.post("/v1/chat/completions", json={
            "model": "fake", "messages": [{"role": "user", "content": f"deploy with {SECRET}"}]})
        assert response.status_code == 200
        assert stack.upstream.requests[0]["messages"][0]["content"] == "deploy with SECRET_1"
    finally:
        stack.guardrail._hybrid.close()
        stack.upstream.stop()


def test_open_webui_filter(gate, config_file, caplog):
    caplog.set_level(logging.DEBUG, logger="archangel_aam")
    f, _, _ = load_filter()
    f.valves.config_path = str(config_file)
    f.valves.judge_system = True  # valves are the flags layer: they override the file's judge_system
    user = {"id": "u1", "name": "Canary User"}
    metadata = {"chat_id": "chat-1", "message_id": "m-1", "tools": {"notes": {"type": "mcp"}}}
    body = {"model": "llama3.1:8b", "messages": [
        {"role": "system", "content": f"webui system: {ALL}"},
        {"role": "user", "content": f"webui user: {ALL}"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "notes", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": f"webui tool: {ALL}"}],
        "tools": [{"type": "function", "function": {"name": "notes", "description": f"webui tool def: {ALL}",
                                                    "parameters": {"type": "object"}}}]}
    try:
        out = call(f, "inlet", json.loads(json.dumps(body)), __user__=user, __metadata__=metadata)
        out = call(f, "request", out, __user__=user, __metadata__=metadata)
        for value in CANARIES:
            assert value not in json.dumps(out), value
        assert_only_cleaned_text(gate, paths=(str(config_file),), markers=(
            "webui system:", "webui user:", "webui tool:", "webui tool def:"), targets=("openai/llama3.1:8b",))
        reply = {"messages": [{"role": "assistant", "content": "Done: SECRET_1 for EMAIL_1.", "id": "m-1"}]}
        restored = call(f, "outlet", reply, __user__=user, __metadata__=metadata)
        assert restored["messages"][0]["content"] == f"Done: {SECRET} for {MAIL}."
        for value in (*CANARIES, GATE_KEY_CANARY):
            assert value not in caplog.text, value
    finally:
        if f._hybrid is not None:
            f._hybrid.close()


def test_circuitry_adapter(gate, config_file):
    inner = FakeAdapter(name="openai")
    pipeline = Pipeline.from_config()
    try:
        adapter = wrap_adapter(inner, pipeline=pipeline)
        result = adapter.generate(model="gpt-5.2", prompt=f"circuitry: {ALL}")
        assert result.text == f"You said: circuitry: {ALL}"  # restored locally
        assert all(value not in json.dumps(inner.seen) for value in CANARIES)
        assert_only_cleaned_text(gate, paths=(str(config_file),), markers=("circuitry:",), targets=("openai/gpt-5.2",))
        vendor = wrap_adapter(FakeAdapter(name="Fancy Adapter!"), pipeline=pipeline)
        vendor.generate(model="anthropic/claude-sonnet-5-5", prompt="named vendor")
        vendor.generate(model="local-model", prompt="no vendor")
        targets = {b["prompt"]: b.get("target_model") for b in gate.process_bodies()}
        assert targets["named vendor"] == "anthropic/claude-sonnet-5-5" and targets["no vendor"] is None
    finally:
        assert pipeline.hybrid is not None
        pipeline.hybrid.close()


def test_a_hybrid_pipeline_built_by_hand_sends_only_cleaned_text(gate):
    cfg = AamConfig(custom_terms=(CustomTerm(FILE_TERM, "CODENAME"),),
                    remote=RemoteConfig(url=gate.origin, api_key=Secret(GATE_KEY_CANARY)))
    pipeline = Pipeline(cfg, hybrid=attach_hybrid(cfg, keep_synced=False))
    emitted = Emitted()
    pipeline.prepare_text(f"hand: {ALL}", emitted=emitted)
    assert_only_cleaned_text(gate, markers=("hand:",))
