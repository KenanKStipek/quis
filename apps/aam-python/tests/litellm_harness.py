"""A real LiteLLM proxy (in-process) in front of a mock OpenAI-compatible upstream.

The upstream records every request body it receives — so tests assert on exactly what would have
left the machine — and answers with scripted content. No network beyond loopback, no real keys.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import litellm
import uvicorn
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from litellm.integrations.custom_guardrail import CustomGuardrail
from litellm.integrations.custom_logger import CustomLogger

from fakes import FakeEngine


class Upstream:
    """Scripted upstream. `reply` is called with the request body and returns
    {"content": str} and/or {"tool_calls": [{"name", "arguments"}]}."""

    def __init__(self, reply=None) -> None:
        self.requests: list[dict] = []
        self.headers: list[dict] = []
        self.reply = reply or (lambda body: {"content": "You said: " + _last_user(body)})
        self.app = FastAPI()
        self.app.post("/v1/chat/completions")(self.chat)
        self.app.post("/v1/responses")(self.responses)
        self.app.post("/v1/completions")(self.completions)
        self.server: uvicorn.Server | None = None
        # Port 0: the OS picks a free loopback port; the bound socket is handed to uvicorn directly.
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.thread: threading.Thread | None = None

    async def chat(self, request: Request):
        body = await request.json()
        self.requests.append(body)
        self.headers.append(dict(request.headers))
        out = self.reply(body)
        content, calls = out.get("content"), out.get("tool_calls")
        if body.get("stream"):
            return StreamingResponse(self._sse(body, content, calls, out.get("chunk", 5)), media_type="text/event-stream")
        message = {"role": "assistant", "content": content}
        if calls:
            message["tool_calls"] = [
                {"id": f"call_{i}", "type": "function", "function": {"name": c["name"], "arguments": c["arguments"]}}
                for i, c in enumerate(calls)
            ]
        return JSONResponse({
            "id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": body["model"],
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if calls else "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })

    async def completions(self, request: Request):
        """Legacy text completions."""
        body = await request.json()
        self.requests.append(body)
        self.headers.append(dict(request.headers))
        prompt = body.get("prompt")
        prompt = prompt if isinstance(prompt, str) else " ".join(p for p in prompt or [] if isinstance(p, str))
        content = self.reply({"messages": [{"role": "user", "content": prompt}], **body}).get("content") or ""
        envelope = {"id": "cmpl-1", "object": "text_completion", "created": 1, "model": body["model"]}
        if not body.get("stream"):
            return JSONResponse({**envelope, "choices": [{"index": 0, "text": content, "finish_reason": "stop", "logprobs": None}],
                                 "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})

        async def events():
            size = 5
            for i in range(0, len(content), size):
                yield "data: " + json.dumps({**envelope, "choices": [{"index": 0, "text": content[i:i + size], "finish_reason": None, "logprobs": None}]}) + "\n\n"
            yield "data: " + json.dumps({**envelope, "choices": [{"index": 0, "text": "", "finish_reason": "stop", "logprobs": None}]}) + "\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(events(), media_type="text/event-stream")

    async def responses(self, request: Request):
        """OpenAI Responses API — LiteLLM routes /v1/messages for `openai/` models through it."""
        body = await request.json()
        self.requests.append(body)
        self.headers.append(dict(request.headers))
        out = self.reply({"messages": _responses_as_messages(body), **body})
        content = out.get("content") or ""
        item = {"type": "message", "id": "msg_1", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text", "text": content, "annotations": []}]}
        done = {"id": "resp_1", "object": "response", "created_at": 1, "model": body["model"], "status": "completed",
                "output": [item], "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}
        if not body.get("stream"):
            return JSONResponse(done)

        async def events():
            n = 0

            def ev(name, payload):
                nonlocal n
                n += 1
                return f"event: {name}\ndata: " + json.dumps({"type": name, "sequence_number": n, **payload}) + "\n\n"

            yield ev("response.created", {"response": {**done, "status": "in_progress", "output": []}})
            yield ev("response.output_item.added", {"output_index": 0, "item": {**item, "status": "in_progress", "content": []}})
            yield ev("response.content_part.added", {"output_index": 0, "item_id": "msg_1", "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}})
            size = out.get("chunk", 5)
            for i in range(0, len(content), size):
                yield ev("response.output_text.delta", {"output_index": 0, "item_id": "msg_1", "content_index": 0, "delta": content[i:i + size]})
            yield ev("response.output_text.done", {"output_index": 0, "item_id": "msg_1", "content_index": 0, "text": content})
            yield ev("response.content_part.done", {"output_index": 0, "item_id": "msg_1", "content_index": 0, "part": item["content"][0]})
            yield ev("response.output_item.done", {"output_index": 0, "item": item})
            yield ev("response.completed", {"response": done})

        return StreamingResponse(events(), media_type="text/event-stream")

    async def _sse(self, body, content, calls, size):
        def event(delta, finish=None):
            return "data: " + json.dumps({
                "id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": body["model"],
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }) + "\n\n"

        yield event({"role": "assistant", "content": ""})
        for i in range(0, len(content or ""), size):
            yield event({"content": content[i:i + size]})
        for ci, c in enumerate(calls or []):
            yield event({"tool_calls": [{"index": ci, "id": f"call_{ci}", "type": "function",
                                         "function": {"name": c["name"], "arguments": ""}}]})
            args = c["arguments"]
            for i in range(0, len(args), size):
                yield event({"tool_calls": [{"index": ci, "function": {"arguments": args[i:i + size]}}]})
        yield event({}, "tool_calls" if calls else "stop")
        yield "data: [DONE]\n\n"

    def start(self) -> None:
        config = uvicorn.Config(self.app, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.sock]}, daemon=True)
        self.thread.start()
        for _ in range(200):
            if self.server.started:
                return
            time.sleep(0.025)
        raise RuntimeError("upstream did not start")

    def stop(self) -> None:
        if self.server:
            self.server.should_exit = True
        if self.thread:
            self.thread.join(timeout=5)
        self.sock.close()

    @property
    def seen(self) -> str:
        """Everything the upstream received, as one string, for canary assertions."""
        return json.dumps(self.requests) + json.dumps(self.headers)


def _responses_as_messages(body: dict) -> list[dict]:
    items = body.get("input")
    if isinstance(items, str):
        return [{"role": "user", "content": items}]
    out = []
    for it in items or []:
        if isinstance(it, dict) and it.get("role"):
            c: Any = it.get("content")  # whatever the request carried
            out.append({"role": it["role"], "content": c if isinstance(c, str) else " ".join(p.get("text", "") for p in c)})
    return out


def _last_user(body: dict) -> str:
    for m in reversed(body.get("messages", [])):
        if m.get("role") == "user":
            c = m["content"]
            return c if isinstance(c, str) else " ".join(p.get("text", "") for p in c)
    return ""


def write_config(path: Path, upstream: Upstream, guardrail_params: dict | None = None, extra: dict | None = None) -> Path:
    params = {
        "guardrail": "aam_guardrail.AamGuardrail",
        "mode": ["pre_call", "post_call"],
        "default_on": True,
    } | (guardrail_params or {})
    config: dict[str, Any] = {
        "model_list": [{
            "model_name": "fake",
            "litellm_params": {"model": "openai/fake-model", "api_base": f"http://127.0.0.1:{upstream.port}/v1", "api_key": "sk-test-upstream-key"},
        }],
        "guardrails": [{"guardrail_name": "archangel-michael", "litellm_params": params}],
        "litellm_settings": {"callbacks": []},
    }
    for k, v in (extra or {}).items():
        if isinstance(v, dict):
            config.setdefault(k, {}).update(v)
        else:
            config[k] = v
    path.write_text(yaml.safe_dump(config))
    shutil_copy_guardrail(path.parent)
    return path


def shutil_copy_guardrail(directory: Path) -> None:
    import shutil

    src = Path(__file__).resolve().parents[1] / "integrations" / "litellm" / "aam_guardrail.py"
    shutil.copy(src, directory / "aam_guardrail.py")


def reset_litellm_state() -> None:
    """The proxy keeps guardrails and callbacks in process-wide registries; start each stack clean."""
    from litellm.proxy.guardrails.guardrail_registry import IN_MEMORY_GUARDRAIL_HANDLER as handler

    litellm.logging_callback_manager._reset_all_callbacks()
    handler.IN_MEMORY_GUARDRAILS.clear()
    handler.guardrail_id_to_custom_guardrail.clear()
    handler._sources.clear()


async def make_client(config_path: Path) -> httpx.AsyncClient:
    from litellm.proxy.proxy_server import app, initialize

    reset_litellm_state()

    await initialize(config=str(config_path))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://proxy")


# ---------------------------------------------------------------- a full stack: proxy + upstream + capture


class Capture(CustomLogger):
    """Everything a LiteLLM logging callback is handed, as text."""

    def __init__(self):
        super().__init__()
        self.events: list[str] = []

    def _grab(self, *objs):
        self.events.append(" ".join(json.dumps(o, default=repr) + repr(o) for o in objs))

    def log_pre_api_call(self, model, messages, kwargs):
        self._grab(model, messages, kwargs)

    async def async_log_pre_api_call(self, model, messages, kwargs):
        self._grab(model, messages, kwargs)

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        self._grab(kwargs, response_obj)

    async def async_log_failure_event(self, kwargs, response_obj, start_time, end_time):
        self._grab(kwargs, response_obj)

    async def async_log_stream_event(self, kwargs, response_obj, start_time, end_time):
        self._grab(kwargs, response_obj)

    async def async_post_call_failure_hook(self, request_data, original_exception, user_api_key_dict, traceback_str=None):
        self._grab(request_data, str(original_exception), traceback_str)


class Stack:
    def __init__(self, client, upstream, capture, guardrail):
        self.client, self.upstream, self.capture, self.guardrail = client, upstream, capture, guardrail

    async def chat(self, messages, stream=False, headers=None, **extra):
        body = {"model": "fake", "messages": messages, "stream": stream, **extra}
        return await self.client.post("/v1/chat/completions", json=body, headers=headers or {})


MASTER_KEY = "sk-test-master-key"


async def build(tmp_path, monkeypatch, reply=None, params=None, engine=FakeEngine, master_key=None):
    """`master_key` turns on LiteLLM's auth; the client then sends it on every request."""
    from litellm.proxy import proxy_server

    monkeypatch.setattr("archangel_aam.pipeline.Engine", engine)
    monkeypatch.setattr(proxy_server, "master_key", None)  # initialize() only ever sets it
    upstream = Upstream(reply)
    upstream.start()
    extra = {"general_settings": {"master_key": master_key}} if master_key else None
    client = await make_client(write_config(tmp_path / "litellm_config.yaml", upstream, params, extra))
    if master_key:
        client.headers["authorization"] = f"Bearer {master_key}"
    capture = Capture()
    litellm.logging_callback_manager.add_litellm_callback(capture)
    guardrail = next(iter(litellm.logging_callback_manager.get_custom_loggers_for_type(CustomGuardrail)))
    return Stack(client, upstream, capture, guardrail)
