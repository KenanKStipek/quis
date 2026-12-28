"""
title: Archangel Michael (AAM)
author: Archangel Michael
author_url: https://archangelmichael.app
funding_url: https://archangelmichael.app
version: 0.1.0
license: Apache-2.0
required_open_webui_version: 0.11.2
description: Judges every prompt locally before it leaves Open WebUI — injection rejected, secrets and personal data obfuscated into placeholders — and restores the placeholders in the model's reply, streamed or not. Nothing leaves the machine to be judged (in hybrid mode, only the locally cleaned text goes to the hosted gate).
"""

# Open WebUI Filter function (verified against Open WebUI v0.11.4, utils/filter.py + utils/middleware.py).
#
#   inlet   once per user turn   judge the user's text; reject (raise) or obfuscate
#   request once per model call  (v0.11.2+) enforce on the final payload: retrieved RAG chunks, tool
#                                results, history rebuilt for a tool-loop hop — the wire-level check
#   stream  every streamed event restore placeholders in text deltas and tool-call arguments
#   outlet  once, after the reply restore placeholders in the stored assistant message
#
# Sessions are keyed by chat id and live in this process's memory only (docs/aam-plugin.md §6): no
# disk, no logs with values, no network (in hybrid mode, the hosted gate alone). Run Open WebUI with a single worker so every hook of a
# chat lands in the same process; after a restart the map is gone and replies stay as placeholders
# rather than anything being persisted. Judging semantics: docs/aam-plugin.md §4-§7.
#
# Restore only what AAM sent (§4.5): a reply is restored with the placeholders AAM itself put into the
# model calls that produce it — what inlet and every request step emitted for that message (chat id and
# message id), by obfuscating or by forward-mapping the re-sent history. Open WebUI re-sends the whole
# chat on every call, so nothing earlier is needed; typing SECRET_1 gets SECRET_1 back. Taint (the
# restore_taint valve, on by default): after an injection signal in a retrieved chunk, tool result or MCP
# tool definition, no SECRET placeholder is restored into tool-call arguments for the rest of the chat;
# prose still restores. Taint does not stop an agent with a shell. Whoever can write into the same chat
# shares its restore.
#
# Hybrid mode (docs/aam-plugin.md §1): with remote.url in the quis config file (config_path valve) or QUIS_REMOTE_URL,
# and the key in the variable remote.api_key_env names (default QUIS_API_KEY) in Open WebUI's environment, each model
# call is judged locally first, then its locally cleaned text — never an original — goes to the hosted gate with the
# call's model as target_model, in one call, and the stricter verdict wins. That is the only network traffic.
#
# INSTALL: this file needs the archangel-aam wheel in Open WebUI's Python environment. There is deliberately no
# `requirements:` line: Open WebUI would `pip install` whatever has that name on the day it looks, beside your
# keys and chats. Install the wheel you built or checked into the Open WebUI image or venv, from a local directory only:
#   PIP_FIND_LINKS=/path/to/wheels pip install --no-index archangel-aam
# Without it the function fails to load (ImportError below) and nothing is judged — check that it is active.
#
# NOTE for maintainers: Open WebUI rewrites some import prefixes in stored function source (see
# utils/plugin.py replace_imports), so this file must never contain those prefixes — not even in
# prose. tests/test_openwebui_filter.py enforces it.

import asyncio
import logging
from collections import OrderedDict
from typing import Any

from pydantic import BaseModel, Field

try:
    from archangel_aam import (
        MAX_SEGMENT_BYTES,
        AamConfig,
        ChatStreamRestorer,
        ConfigError,
        Emitted,
        Pipeline,
        PipelineStore,
        Restorer,
        attach_hybrid,
        config_rejection,
        load_config,
        split_retrieved_sources,
        target_model,
    )
except ImportError:
    raise ImportError(
        "Archangel Michael needs the archangel-aam wheel in Open WebUI's environment: "
        "PIP_FIND_LINKS=<wheel dir> pip install --no-index archangel-aam"
    ) from None

log = logging.getLogger("archangel_aam.openwebui")

_ASSISTANT = "assistant"
_SENT_MAX = 1024  # messages whose emitted placeholders are kept until their outlet


def _parse_custom_terms(text: str) -> tuple:
    """(well-formed terms, problems). Problems name the line number, never its content."""
    terms, problems = [], []
    for number, line in enumerate((text or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        category, sep, value = line.partition("=")
        if not sep or not value.strip():
            problems.append(f"custom_terms valve, line {number}: expected CATEGORY=value")
            continue
        terms.append({"category": category.strip(), "value": value.strip()})
    return terms, problems


def parse_custom_terms(text: str) -> list:
    """One `CATEGORY=value` per line, e.g. `CODENAME=Project Falcon`. Blank lines and # comments skipped.
    Raises ConfigError listing every bad line by number — never its content."""
    terms, problems = _parse_custom_terms(text)
    if problems:
        raise ConfigError(*problems)
    return terms


class Filter:
    class Valves(BaseModel):
        priority: int = Field(
            default=100,
            description="Filter order (ascending). High on purpose: judge what the other filters produced.",
        )
        user_policy: str = Field(default="aam.user", description="Policy for text the user typed.")
        document_policy: str = Field(
            default="aam.document", description="Policy for retrieved chunks, tool results and files."
        )
        judge_system: bool = Field(default=False, description="Also judge system prompts (opt-in).")
        judge_tools: str = Field(
            default="mcp",
            description="Tool definitions to judge: mcp (MCP servers' tools), all, or none. Built-in tools are forwarded as written.",
        )
        fail_mode: str = Field(
            default="closed",
            description="With a hosted gate that doesn't answer: closed rejects the turn, open sends what the local "
            "engine makes of it. A text the engine itself fails on is refused either way.",
        )
        restore_taint: bool = Field(
            default=True,
            description="After an injection signal in a retrieved chunk, tool result or MCP tool, stop restoring "
            "secrets into tool-call arguments for the rest of the chat (prose still restores).",
        )
        custom_terms: str = Field(
            default="",
            description="Literals the model must never see, one CATEGORY=value per line (e.g. CODENAME=Project Falcon).",
        )
        enforce_on_request: bool = Field(
            default=True,
            description="Also judge the final payload of every model call (request step, Open WebUI 0.11.2+).",
        )
        restore: bool = Field(default=True, description="Restore placeholders in replies (stream and outlet).")
        max_chats: int = Field(default=256, description="Chat sessions kept in memory; the oldest idle is dropped.")
        max_segment_bytes: int = Field(
            default=MAX_SEGMENT_BYTES,
            description="Largest text segment judged (UTF-8 bytes). Larger ones are rejected (your message) or withheld.",
        )
        config_path: str = Field(
            default="", description="Optional path to a quis config.yaml (docs/aam-plugin.md §7); valves above override it."
        )

    def __init__(self) -> None:
        self.valves = self.Valves()
        self._config_key: tuple | None = None
        self._config: AamConfig = AamConfig()
        self._store = PipelineStore(self._new_pipeline, max_conversations=self.valves.max_chats)
        self._streams: dict = {}  # (chat_id, message_id) -> ChatStreamRestorer
        # (chat key, message_id) -> (session, placeholders AAM emitted into that message's model calls)
        self._sent: OrderedDict = OrderedDict()
        self._engine: Any = None  # tests inject one; None means the embedded gate-core engine
        self._hybrid: Any = None  # hybrid mode (§1): the hosted gate and the synced terms, for the current config

    # ------------------------------------------------------------------ plumbing

    def _current_config(self) -> AamConfig:
        v = self.valves
        if v.max_segment_bytes <= 0 or v.max_chats <= 0:
            raise ConfigError("max_segment_bytes and max_chats must be positive")
        key = (v.user_policy, v.document_policy, v.judge_system, v.judge_tools, v.fail_mode, v.restore_taint,
               v.custom_terms, v.config_path, v.max_segment_bytes)
        if key != self._config_key:
            overrides: dict = {
                "policies": {"user": v.user_policy, "document": v.document_policy},
                "judge_system": v.judge_system,
                "judge_tools": v.judge_tools,
                "fail_mode": v.fail_mode,
                "restore": {"taint": v.restore_taint},
            }
            problems: list = []
            if v.custom_terms.strip():
                # Well-formed lines are still validated (categories), so every problem is listed at once.
                overrides["custom_terms"], problems = _parse_custom_terms(v.custom_terms)
            hybrid = None
            try:
                config = load_config(v.config_path or None, overrides=overrides)
                if not problems:
                    hybrid = attach_hybrid(config)  # no key, or a sync the key may not make (closed): a problem
            except ConfigError as exc:
                problems.extend(exc.problems)
            if problems:  # never fall back to defaults: they would drop the custom terms (§6)
                raise ConfigError(*problems)
            if self._hybrid is not None:
                self._hybrid.close()
            self._hybrid = hybrid
            self._config = config
            self._config_key = key
            # Policy, terms or limits changed: judgments cached under the old config no longer apply.
            self._store = PipelineStore(self._new_pipeline, max_conversations=max(1, v.max_chats))
        else:
            self._store.resize(v.max_chats)  # a bound change alone keeps the sessions
        return self._config

    def _new_pipeline(self) -> Pipeline:
        return Pipeline(self._config, engine=self._engine, max_segment_bytes=self.valves.max_segment_bytes,
                        hybrid=self._hybrid)

    @staticmethod
    def _chat_key(user: dict | None, metadata: dict | None) -> str | None:
        chat_id = (metadata or {}).get("chat_id")
        if not chat_id:
            return None
        return f"{(user or {}).get('id', 'anon')}\x00{chat_id}"

    def _pipeline(self, user: dict | None, metadata: dict | None) -> Pipeline:
        self._current_config()
        key = self._chat_key(user, metadata)
        # No chat id (an API call): no conversation to stay stable across, so a throwaway session.
        return self._store.get(key) if key else self._new_pipeline()

    def _message_key(self, user: dict | None, metadata: dict | None) -> tuple | None:
        """(chat, message id), or None without either: then nothing is kept and nothing restored, never a
        chat-wide set. Open WebUI 0.11.4 gives every hook of a chat turn the same metadata with message_id set
        (main.py per-model metadata); only its legacy single-model path can leave it None (no `id` sent)."""
        chat = self._chat_key(user, metadata)
        message_id = (metadata or {}).get("message_id")
        return (chat, str(message_id)) if chat and message_id else None

    def _emitted_for(self, pipeline: Pipeline, user: dict | None, metadata: dict | None) -> set:
        """The set this message's model calls add their emitted placeholders to. A message whose chat has a new
        session since (config change, eviction) starts over: its placeholders belong to the old one."""
        key = self._message_key(user, metadata)
        if key is None:
            return set()  # no chat: nothing is restored, so nothing to keep
        record = self._sent.get(key)
        if record is None or record[0] is not pipeline.session:
            record = self._sent[key] = (pipeline.session, set())
            while len(self._sent) > _SENT_MAX:
                self._sent.popitem(last=False)
        return record[1]

    def _restorer(self, user: dict | None, metadata: dict | None, *, pop: bool = False) -> Restorer | None:
        """Restore for this message: only what AAM emitted into its model calls (§4.5); None if nothing."""
        key = self._message_key(user, metadata)
        if key is None:
            return None
        record = self._sent.pop(key, None) if pop else self._sent.get(key)
        if record is None:
            return None
        restore = record[0].restorer(record[1])
        return restore if restore else None

    async def _judge_body(self, body: dict, user: dict | None, metadata: dict | None, segmenter: Any = None) -> dict:
        try:
            pipeline = self._pipeline(user, metadata)
        except (ConfigError, ValueError) as exc:
            # §6: an invalid config (valves or file) fails closed whatever fail_mode says — judge nothing,
            # block every send with config.invalid. The problems name fields, never values.
            log.warning("AAM config is invalid; blocking the send (config.invalid)")
            # TRY002: Open WebUI's inlet protocol — the message of a raised Exception is what the user sees.
            raise Exception(config_rejection(exc).text) from None  # noqa: TRY002
        # Native function calling: Open WebUI marks MCP tools in the request metadata (type "mcp"), not in the
        # definitions it sends. Judged per judge_tools (§5): MCP descriptions are a known injection channel.
        tools_meta = (metadata or {}).get("tools")
        mcp_names = [name for name, t in tools_meta.items() if isinstance(t, dict) and t.get("type") == "mcp"] \
            if isinstance(tools_meta, dict) else []

        def build() -> tuple:
            """The model call's fields, judged as one request (in hybrid mode, one hosted call). Only calls the
            pipeline: it runs twice in hybrid mode (a gather pass first)."""
            # What this call emits, collected apart and kept only if the call goes out: a rejected call sends nothing.
            emitted = Emitted()  # a rejection closes it: nothing a later prepare call emits is recorded
            changes: dict = {}
            if isinstance(body.get("tools"), list):
                changes["tools"] = pipeline.prepare_tools(body["tools"], mcp_names=mcp_names, emitted=emitted)
            messages = body.get("messages")
            if not isinstance(messages, list):
                return None, changes, emitted
            prepared = pipeline.prepare_messages(messages, segmenter=segmenter, emitted=emitted)
            if prepared.rejection is not None:
                return prepared.rejection, changes, emitted
            changes["messages"] = prepared.payload
            if isinstance(body.get("system"), str):
                changes["system"] = pipeline.prepare_system(body["system"], segmenter=segmenter, emitted=emitted)
            return None, changes, emitted

        try:
            # target_model: the call's model, as an OpenAI-shaped chat body names it. Judging (and in hybrid mode the
            # hosted call, up to remote.timeout_ms) runs on a worker thread, so Open WebUI's event loop keeps serving;
            # the pipeline's lock serializes the calls of one chat.
            rejection, changes, emitted = await asyncio.to_thread(
                pipeline.prepare_request, build, target_model=target_model("openai", body.get("model")))
        except Exception as exc:  # noqa: BLE001 -- fail closed: any failure blocks the send
            # Never let a prompt reach the model because AAM broke on it, whatever fail_mode says: a hosted gate that
            # doesn't answer is no exception here (the pipeline sees to it), so the request itself is the cause.
            log.warning("AAM failed to judge a request (%s)", type(exc).__name__)
            raise Exception(  # noqa: TRY002 (Open WebUI's inlet protocol, above)
                "Archangel Michael could not judge this prompt, so it was not sent.") from None
        if rejection is not None:
            # Open WebUI has no way to answer from an inlet; raising shows the message to the user.
            raise Exception(rejection.text)  # noqa: TRY002 (Open WebUI's inlet protocol, above)
        body.update(changes)
        self._emitted_for(pipeline, user, metadata).update(emitted)
        return body

    # ------------------------------------------------------------------ request side

    async def inlet(
        self,
        body: dict,
        __user__: dict | None = None,
        __metadata__: dict | None = None,
    ) -> dict:
        # No segmenter: inlet runs before Open WebUI splices in retrieved chunks, so everything here was
        # typed by the user and is judged with the user policy — a typed <source> block included.
        return await self._judge_body(body, __user__, __metadata__)

    async def request(
        self,
        body: dict,
        __user__: dict | None = None,
        __metadata__: dict | None = None,
    ) -> dict:
        # Runs on every model call and re-sees the whole conversation. Idempotent: judging text that
        # is already placeholders changes nothing, and the session cache makes repeats free.
        if not self.valves.enforce_on_request:
            return body
        # Retrieved chunks are in the payload now (<source> blocks in the RAG <context>, in the newest user
        # message or the system message): judged as documents — censored, never rejected. What inlet
        # produced is recognized and only forwarded (§5: judge raw, then forward).
        return await self._judge_body(body, __user__, __metadata__, segmenter=split_retrieved_sources)

    # ------------------------------------------------------------------ response side

    async def stream(
        self,
        event: dict,
        __user__: dict | None = None,
        __metadata__: dict | None = None,
    ) -> dict:
        # A raised exception here drops the event (or kills a direct API stream): never raise. Failing
        # to restore leaves placeholders visible, which leaks nothing.
        try:
            if not self.valves.restore or not isinstance(event, dict) or "choices" not in event:
                return event
            key = (self._chat_key(__user__, __metadata__), (__metadata__ or {}).get("message_id"))
            restorer = self._streams.get(key)
            if restorer is None:
                restore = self._restorer(__user__, __metadata__)
                if restore is None:
                    return event
                restorer = self._streams[key] = ChatStreamRestorer(restore)
                while len(self._streams) > 64:
                    self._streams.pop(next(iter(self._streams)))
            event = restorer.feed(event)
            if any(c.get("finish_reason") is not None for c in event.get("choices", []) if isinstance(c, dict)):
                self._streams.pop(key, None)
            return event
        except Exception as exc:  # noqa: BLE001 -- a restore failure leaves the event as the model sent it
            log.warning("AAM could not restore a streamed event (%s)", type(exc).__name__)
            return event

    async def outlet(
        self,
        body: dict,
        __user__: dict | None = None,
        __metadata__: dict | None = None,
    ) -> dict:
        try:
            if not self.valves.restore:
                return body
            message_id = (__metadata__ or {}).get("message_id")
            restorer = self._streams.pop((self._chat_key(__user__, __metadata__), message_id), None)
            # A stream that ended without a finish_reason may still hold restored text Open WebUI never got.
            tail = restorer.flush_text().get(0, "") if restorer is not None else ""
            restore = self._restorer(__user__, __metadata__, pop=True)
            if restore is None:
                return body
            assistants = [m for m in body.get("messages", []) if isinstance(m, dict) and m.get("role") == _ASSISTANT]
            for message in assistants:
                if isinstance(message.get("content"), str):
                    message["content"] = restore.restore_text(message["content"])
                for item in message.get("output") or []:
                    self._restore_output_item(item, restore)
            if tail and assistants:
                target = next((m for m in assistants if m.get("id") == message_id), assistants[-1])
                if isinstance(target.get("content"), str):
                    target["content"] += tail  # already restored
        except Exception as exc:  # noqa: BLE001 -- a restore failure leaves the message as stored
            log.warning("AAM could not restore a stored message (%s)", type(exc).__name__)
        return body

    @staticmethod
    def _restore_output_item(item: Any, restore: Restorer) -> None:
        """Open WebUI keeps a Responses-style `output` list next to `content`. Reasoning is never touched."""
        if not isinstance(item, dict):
            return
        kind = item.get("type")
        if kind == "message":
            for part in item.get("content") or []:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    part["text"] = restore.restore_text(part["text"])
        elif kind == "function_call" and isinstance(item.get("arguments"), str):
            item["arguments"] = restore.restore_json_text(item["arguments"], str(item.get("call_id") or ""))
