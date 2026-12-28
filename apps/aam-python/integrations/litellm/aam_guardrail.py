"""AAM guardrail for the LiteLLM proxy — Archangel Michael between your tools and your models.

Pre-call: every outgoing prompt is judged locally (gate-core, embedded — nothing leaves the
machine to be judged) and flagged content is rejected, censored, redacted or obfuscated per
docs/aam-plugin.md §5. Post-call: placeholders in the reply — prose and tool-call arguments,
streamed or not — are restored. Maps and raw prompts live in this process's memory only (§6).

Restore only what AAM sent (§4.5): a reply is restored with the placeholders AAM itself put into
that call's request — by obfuscating, or by forward-mapping originals in the re-sent history — never
with the whole session map, so a request that types `SECRET_1` gets `SECRET_1` back. Clients of the
chat endpoints re-send their history, so the set is per call. Stateful APIs that don't (Responses
`previous_response_id`, stored Responses state) show placeholders for originals from turns not
re-sent. Taint (`restore.taint`, default on): after an injection signal in a judged document — a tool
result, an MCP tool definition — no SECRET placeholder is restored into tool-call arguments for the
rest of that session; prose restore continues. Taint does not stop an agent with a shell.
Hybrid mode (§1, `remote.url` in the AAM config or `QUIS_REMOTE_URL`): after judging locally, the guardrail sends the
locally cleaned text — never an original, a header or the key — to the hosted gate with the request's `model` as
`target_model`, in one call per request, and the stricter verdict wins. A hybrid problem at start (no key in the
variable `remote.api_key_env` names, a key the gate will not let sync the account's terms under `fail_mode: closed`)
is an invalid config: the guardrail stays loaded and rejects every request (`config.invalid`).
`restore_tool_calls` (all | prose_only) and `restore_categories` ({EMAIL: prose_only}) decide per
category whether placeholders are restored inside tool-call arguments at all (§7). Anyone
holding the same API key, end user and conversation id shares a session, and with it the restore of
what AAM emitted into their own requests.

Hook signatures relied on (litellm 1.103.2, litellm/integrations/custom_logger.py):

    async_pre_call_hook(self, user_api_key_dict, cache, data, call_type) -> Exception | str | dict | None
    async_post_call_success_hook(self, data, user_api_key_dict, response) -> Any
    async_post_call_streaming_iterator_hook(self, user_api_key_dict, response, request_data) -> AsyncGenerator
    async_post_call_failure_hook(self, request_data, original_exception, user_api_key_dict, traceback_str=None)

Config (litellm_config.yaml) — see litellm_config.snippet.yaml next to this file.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import secrets
from collections import OrderedDict
from typing import Any

from litellm.integrations.custom_guardrail import CustomGuardrail, get_session_id_from_request_data
from litellm.litellm_core_utils.core_helpers import get_metadata_variable_name_from_kwargs

from archangel_aam import (
    CACHE_BYTES,
    MAX_SEGMENT_BYTES,
    WITHHELD,
    AamConfig,
    AnthropicSSERestorer,
    ChatStreamRestorer,
    ConfigError,
    Emitted,
    Pipeline,
    PipelineStore,
    Rejection,
    Restorer,
    attach_hybrid,
    config_rejection,
    load_config,
    restore_anthropic_message,
    restore_chat_completion,
    restore_responses,
    restore_text_completion,
    split_retrieved_sources,
    target_model,
)

log = logging.getLogger("archangel_aam.litellm")

_CHAT = {"completion", "acompletion"}
_TEXT = {"text_completion", "atext_completion"}
_RESPONSES = {"responses", "aresponses"}
_ANTHROPIC = {"anthropic_messages", "aanthropic_messages"}
SUPPORTED_CALL_TYPES = _CHAT | _TEXT | _RESPONSES | _ANTHROPIC

# Headers that identify a conversation, first match wins. Sessions are namespaced by the authenticated
# API key and end user (see `_session_key`), so a guessed conversation id joins nothing.
_SESSION_HEADERS = ("x-quis-session", "x-openwebui-chat-id", "x-litellm-session-id")
_CALLS_MAX = 2048
# The key under LiteLLM's own request metadata where the pre-call stores the token that names this call's state.
CALL_TOKEN_KEY = "aam_call"
# Request fields that carry prompt text, in every shape AAM judges.
_PROMPT_FIELDS = ("messages", "prompt", "input", "system", "instructions", "tools", "functions", "prediction")


def _proxy_authenticates() -> bool:
    """False when the proxy runs without auth (LiteLLM's no-auth dev mode), or when that can't be told."""
    try:
        from litellm.proxy import proxy_server
        from litellm.proxy.auth.user_api_key_auth import is_no_auth_dev_mode

        return not is_no_auth_dev_mode(proxy_server.master_key, proxy_server.general_settings or {})
    except Exception:  # noqa: BLE001 -- any failure to read LiteLLM's auth setup counts as "no auth"
        return False


def _authenticated_owner(user_api_key_dict: Any) -> str | None:
    """The hashed API key (or user id) the proxy authenticated, or None. Without auth, LiteLLM still hashes
    whatever bearer string the client sent into `token` — that identifies nobody."""
    if not _proxy_authenticates():
        return None
    owner = getattr(user_api_key_dict, "token", None) or getattr(user_api_key_dict, "user_id", None)
    return str(owner) if owner else None


def _prompt_field(kind: str) -> str:
    return "messages" if kind in _CHAT | _ANTHROPIC else "prompt" if kind in _TEXT else "input"


def _as_logged_messages(sent: Any) -> Any:
    """The shape LiteLLM's `Logging.__init__` gives `messages` (litellm_core_utils/litellm_logging.py):
    a bare string or a list of strings becomes user messages."""
    if isinstance(sent, str):
        return [{"role": "user", "content": sent}]
    if isinstance(sent, list) and sent and isinstance(sent[0], str):
        return [{"role": "user", "content": m} for m in sent]
    return sent


class AamGuardrail(CustomGuardrail):
    """`guardrail: aam_guardrail.AamGuardrail` with `mode: [pre_call, post_call]`."""

    def __init__(
        self,
        guardrail_name: str | None = "archangel-michael",
        *,
        aam_config: str | AamConfig | None = None,
        user_policy: str | None = None,
        document_policy: str | None = None,
        judge_system: bool | None = None,
        judge_tools: str | None = None,
        fail_mode: str | None = None,
        restore_taint: bool | None = None,
        restore_tool_calls: str | None = None,
        restore_categories: dict[str, str] | None = None,
        custom_terms: list[dict[str, str]] | None = None,
        on_reject: str = "reply",
        max_sessions: int = 256,
        max_segment_bytes: int = MAX_SEGMENT_BYTES,
        cache_bytes: int = CACHE_BYTES,
        engine: Any = None,
        hybrid: Any = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(guardrail_name=guardrail_name, **kwargs)
        # §6: an invalid config fails closed whatever fail_mode says. Raising here is not enough — LiteLLM logs
        # a guardrail that fails to initialise and serves traffic without it — so the guardrail stays loaded
        # and rejects every request with `config.invalid`.
        self.config_error: Rejection | None = None
        self.aam_config = AamConfig()
        self._hybrid: Any = None  # hybrid mode (§1): the hosted gate and the synced terms, shared by every session
        try:
            if isinstance(aam_config, AamConfig):
                self.aam_config = aam_config
            else:
                overrides: dict[str, Any] = {}
                if user_policy or document_policy:
                    overrides["policies"] = {
                        k: v for k, v in (("user", user_policy), ("document", document_policy)) if v
                    }
                if judge_system is not None:
                    overrides["judge_system"] = judge_system
                if judge_tools is not None:
                    overrides["judge_tools"] = judge_tools
                if fail_mode is not None:
                    overrides["fail_mode"] = fail_mode
                restore = {k: v for k, v in (("taint", restore_taint), ("tool_calls", restore_tool_calls),
                                              ("categories", restore_categories)) if v is not None}
                if restore:
                    overrides["restore"] = restore
                if custom_terms is not None:
                    overrides["custom_terms"] = custom_terms
                self.aam_config = load_config(aam_config, overrides=overrides)
            if on_reject not in ("reply", "error"):
                raise ConfigError("on_reject: expected 'reply' or 'error'")
            if int(max_segment_bytes) <= 0 or int(cache_bytes) < 0:
                raise ConfigError("max_segment_bytes must be positive and cache_bytes non-negative")
            # Hybrid mode: no key, or a sync the key may not make under fail_mode closed, is a ConfigError here.
            self._hybrid = hybrid if hybrid is not None else attach_hybrid(self.aam_config)
        except (ConfigError, ValueError, TypeError) as exc:
            self.config_error = config_rejection(exc if isinstance(exc, ConfigError) else ConfigError("invalid guardrail settings"))
            log.error("AAM config is invalid; every request is rejected (config.invalid): %s",
                      "; ".join(self.config_error.problems))
            on_reject, max_segment_bytes, cache_bytes = "reply", MAX_SEGMENT_BYTES, CACHE_BYTES
            self._hybrid = None
        except Exception as exc:  # noqa: BLE001 -- whatever else stops the start, the guardrail stays loaded and rejects
            self.config_error = config_rejection(ConfigError("the AAM guardrail could not start"))
            log.error("AAM could not start (%s); every request is rejected (config.invalid)", type(exc).__name__)
            on_reject, max_segment_bytes, cache_bytes = "reply", MAX_SEGMENT_BYTES, CACHE_BYTES
            self._hybrid = None
        self.on_reject = on_reject
        self._max_segment_bytes = int(max_segment_bytes)
        self._cache_bytes = int(cache_bytes)
        self._engine = engine
        self._sessions = PipelineStore(self._new_pipeline, max_conversations=max_sessions)
        # (caller namespace, call token) -> (pipeline, restorer of what AAM emitted into that call's request)
        self._calls: OrderedDict[tuple[str, str], tuple[Pipeline, Restorer]] = OrderedDict()
        hooks = self.event_hook if isinstance(self.event_hook, list) else [self.event_hook]
        wanted = {str(getattr(h, "value", h)) for h in hooks if h is not None}
        if wanted and not {"pre_call", "post_call"} <= wanted:
            log.warning("AAM needs mode: [pre_call, post_call]; without post_call placeholders are not restored")

    # ------------------------------------------------------------------ plumbing

    def _new_pipeline(self) -> Pipeline:
        return Pipeline(self.aam_config, engine=self._engine, max_segment_bytes=self._max_segment_bytes,
                        cache_bytes=self._cache_bytes, hybrid=self._hybrid)

    @staticmethod
    def _headers(data: dict) -> dict[str, str]:
        request = data.get("proxy_server_request") or {}
        headers = request.get("headers") or {}
        return {str(k).lower(): str(v) for k, v in headers.items()}

    def _session_key(self, user_api_key_dict: Any, data: dict) -> str | None:
        """The session a request belongs to, or None for a throwaway session.

        Conversation ids come from client-chosen headers and body fields, so the namespace is the
        *authenticated* caller: the API key (one key is one trust domain — anyone holding it may join
        any of its conversations), narrowed further by the end user when one is named. An
        unauthenticated proxy (no master key, no JWT/OAuth) has no owner to namespace by, so every
        request gets its own session: nobody can join another caller's conversation by guessing its id."""
        namespace = self._namespace(user_api_key_dict, data)
        if namespace is None:
            return None
        headers = self._headers(data)
        conversation = next((headers[h] for h in _SESSION_HEADERS if headers.get(h)), None)
        conversation = conversation or get_session_id_from_request_data(data)
        if not conversation:
            return None
        return "\x00".join((namespace, str(conversation)))

    def _namespace(self, user_api_key_dict: Any, data: dict) -> str | None:
        """The authenticated caller — API key and end user — or None on a proxy without auth."""
        owner = _authenticated_owner(user_api_key_dict)
        if owner is None:
            return None
        end_user = (
            self._headers(data).get("x-openwebui-user-id")
            or getattr(user_api_key_dict, "end_user_id", None)
            or (data.get("user") if isinstance(data.get("user"), str) else None)
            or ""
        )
        return "\x00".join((owner, str(end_user)))

    @staticmethod
    def _metadata(data: dict) -> dict:
        """LiteLLM's own metadata for this request, by LiteLLM's rule (`litellm_metadata` on the newer routes, such
        as /v1/messages and /responses, where `metadata` is the client's field and goes upstream)."""
        name = get_metadata_variable_name_from_kwargs(data)
        if not isinstance(data.get(name), dict):
            data[name] = {}
        return data[name]

    def _call_key(self, user_api_key_dict: Any, data: dict) -> tuple[str, str] | None:
        """Per-call state is keyed by the caller's namespace and a token AAM generated in this call's pre-call —
        never by the client's `x-litellm-call-id`, which LiteLLM takes verbatim, so a reused or guessed id (or an
        evicted entry's id) names nothing. The token is unguessable and the pre-call overwrites whatever the
        client sent under its key, so only the request AAM judged carries it into its post-call hooks."""
        metadata = data.get(get_metadata_variable_name_from_kwargs(data))
        token = metadata.get(CALL_TOKEN_KEY) if isinstance(metadata, dict) else None
        if not isinstance(token, str) or not token:
            return None
        return (self._namespace(user_api_key_dict, data) or "", token)

    def _remember_call(self, user_api_key_dict: Any, data: dict, pipeline: Pipeline, restore: Restorer) -> None:
        token = secrets.token_urlsafe(32)  # 256 bits
        self._metadata(data)[CALL_TOKEN_KEY] = token
        self._calls[(self._namespace(user_api_key_dict, data) or "", token)] = (pipeline, restore)
        while len(self._calls) > _CALLS_MAX:
            self._calls.popitem(last=False)  # an evicted call's reply is not restored; its token names nothing

    def _call(self, user_api_key_dict: Any, data: dict, *, pop: bool = False) -> tuple[Pipeline, Restorer] | None:
        """The call's pipeline and restorer, if this caller owns one. `pop` releases it."""
        key = self._call_key(user_api_key_dict, data)
        if key is None:
            return None
        return self._calls.pop(key, None) if pop else self._calls.get(key)

    def _restorer_for_call(self, user_api_key_dict: Any, data: dict) -> Restorer | None:
        """The call's restorer (released), or None when there is nothing to restore."""
        call = self._call(user_api_key_dict, data, pop=True)
        return call[1] if call is not None and call[1] else None

    def summary(self, user_api_key_dict: Any = None, data: dict | None = None) -> str:
        """Counts only (§6). Per-call summary when `data` is given, else not available."""
        call = self._call(user_api_key_dict, data or {})
        return call[0].summary() if call else "no AAM session for this call"

    # ------------------------------------------------------------------ request

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        kind = str(call_type)
        # Whatever the client sent under AAM's key in LiteLLM's metadata names nothing: only `_remember_call` sets
        # it, for this call. (On routes where `metadata` is the client's own upstream field, it is never read.)
        metadata = data.get(get_metadata_variable_name_from_kwargs(data))
        if isinstance(metadata, dict):
            metadata.pop(CALL_TOKEN_KEY, None)
        if self.config_error is not None:
            return self._reject(data, kind, self.config_error)  # judge nothing; block every send
        if kind not in SUPPORTED_CALL_TYPES:
            log.debug("call_type=%s not judged by AAM", kind)
            return data
        key = self._session_key(user_api_key_dict, data)
        pipeline = self._sessions.get(key) if key else self._new_pipeline()

        # Behind Open WebUI, retrieved chunks arrive as <source> blocks in a RAG <context>, in the user or
        # system message: judge them as documents (archangel_aam.segment documents the residual risk).
        segmenter = split_retrieved_sources if self._headers(data).get("x-openwebui-chat-id") else None
        # Judging is CPU work (measured with gate-core: ~4 ms for a short prompt, ~125 ms per 100 KB, ~110 ms
        # for a first-seen 200 KB history): run it on a worker thread so the proxy's event loop keeps
        # serving other requests. The engine releases the GIL; the pipeline's lock serializes requests of
        # one conversation. The worker only reads `data`; changes are applied back here.
        rejection, changes, restore = await asyncio.to_thread(self._prepare, pipeline, data, kind, segmenter)
        data.update(changes)
        if rejection is not None:
            return self._reject(data, kind, rejection)
        self._scrub_logged_copies(data, kind)
        self._remember_call(user_api_key_dict, data, pipeline, restore)
        return data

    @staticmethod
    def _prepare(pipeline: Pipeline, data: dict, kind: str, segmenter: Any) -> tuple[Rejection | None, dict, Restorer]:
        """Judge, obfuscate and forward-map every prompt field of one request (docs/aam-plugin.md §5), as one request:
        in hybrid mode every new segment of it goes to the hosted gate in one call, with the request's `model` as
        `target_model` (Anthropic's endpoint names `anthropic/…`, the others `openai/…`, unless the model names its
        vendor). Returns the rejection, if any, the fields to replace, and the restorer for the reply: every field's
        prepare call adds what it emits to one set, so only what AAM put into this request is restored."""
        model = target_model("anthropic" if kind in _ANTHROPIC else "openai", data.get("model"))
        return pipeline.prepare_request(lambda: AamGuardrail._prepare_fields(pipeline, data, kind, segmenter),
                                        target_model=model)

    @staticmethod
    def _prepare_fields(pipeline: Pipeline, data: dict, kind: str, segmenter: Any) -> tuple[Rejection | None, dict,
                                                                                             Restorer]:
        changes: dict[str, Any] = {}
        rejection: Rejection | None = None
        emitted = Emitted()  # one set for the request; a rejection closes it, so later fields add nothing
        session = pipeline.session
        # Tool definitions by judge_tools (§5, §7) — first, so a rejected request's logged copy holds judged ones.
        for name in ("tools", "functions"):
            if isinstance(data.get(name), list) and kind not in _TEXT:
                changes[name] = pipeline.prepare_tools(data[name], emitted=emitted)
        if kind in _CHAT and data.get("prediction") is not None:  # OpenAI predicted outputs: user text
            changes["prediction"] = pipeline.prepare_prediction(data["prediction"], emitted=emitted)
        if kind in _RESPONSES and isinstance(data.get("prompt"), dict):  # Responses prompt.variables: user text
            changes["prompt"] = pipeline.prepare_prompt(data["prompt"], emitted=emitted)
        if kind in _CHAT or kind in _ANTHROPIC:
            if isinstance(data.get("messages"), list):
                # Anthropic Messages: a role "system" entry is a mid-conversation system message, not the prompt.
                prepared = pipeline.prepare_messages(data["messages"], anthropic=kind in _ANTHROPIC,
                                                     segmenter=segmenter, emitted=emitted)
                rejection = prepared.rejection
                if rejection is None:
                    changes["messages"] = prepared.payload
            if kind in _ANTHROPIC and data.get("system") is not None:
                changes["system"] = pipeline.prepare_system(data["system"], segmenter=segmenter, emitted=emitted)
        elif kind in _TEXT:
            prompt = data.get("prompt")
            if isinstance(prompt, str):
                prepared = pipeline.prepare_text(prompt, emitted=emitted)
                rejection = prepared.rejection
                if rejection is None:
                    changes["prompt"] = prepared.payload
            elif isinstance(prompt, list):
                outs = [pipeline.prepare_text(p, emitted=emitted) if isinstance(p, str) else None for p in prompt]
                rejection = next((o.rejection for o in outs if o and o.rejection), None)
                if rejection is None:
                    changes["prompt"] = [o.payload if o else p for o, p in zip(outs, prompt)]
        elif kind in _RESPONSES:
            if data.get("input") is not None:
                prepared = pipeline.prepare_responses_input(data["input"], segmenter=segmenter, emitted=emitted)
                rejection = prepared.rejection
                if rejection is None:
                    changes["input"] = prepared.payload
            if isinstance(data.get("instructions"), str):
                changes["instructions"] = pipeline.prepare_system(data["instructions"], segmenter=segmenter, emitted=emitted)
        return rejection, changes, session.restorer(emitted)

    def _reject(self, data: dict, kind: str, rejection: Rejection):
        """§5: answer with a synthesized assistant reply; never call upstream."""
        log.debug("rejected newest user turn signals=%s", ",".join(rejection.signals))
        # Whatever happens next, nothing downstream (spend logs, callbacks) may hold the raw prompt:
        # replace the fields first, then point every logged copy at the replacement. The 400 paths
        # raise before LiteLLM re-snapshots the body, so the scrub must not rely on that refresh.
        data[_prompt_field(kind)] = [{"role": "user", "content": WITHHELD}] if kind in _CHAT | _ANTHROPIC else WITHHELD
        self._scrub_logged_copies(data, kind)
        if kind in _CHAT and self.on_reject == "reply":
            data["mock_response"] = rejection.text  # litellm answers locally (stream or not), no upstream call
            return data
        if kind in _TEXT:
            # Text completions always get the synthesized reply. The /completions endpoint hands its own
            # *unscrubbed* copy of the body to the failure logger on any other exception
            # (proxy_server.completion, `except Exception`), so an HTTP 400 there would log the raw prompt.
            # RejectedRequestError carries our scrubbed `data` instead, is not logged as a proxy-only
            # failure, and is answered locally with a TextCompletionResponse (stream or not).
            from litellm.exceptions import RejectedRequestError

            exc = RejectedRequestError(rejection.text, data.get("model") or "", "archangel-michael", request_data=data)
            exc.message = rejection.text  # drop litellm's "litellm.RejectedRequestError: " prefix from the reply
            raise exc
        # Endpoints litellm cannot answer locally (Responses, Anthropic messages), and on_reject: error —
        # an HTTP 400 carrying the same message. These endpoints log the failure from this same `data`.
        from fastapi import HTTPException

        raise HTTPException(status_code=400, detail={"error": rejection.text})

    @staticmethod
    def _scrub_logged_copies(data: dict, kind: str) -> None:
        """LiteLLM keeps copies of the request for logging, all taken before any guardrail runs:
        `proxy_server_request.body` (spend logs, callbacks; also referenced from the logging object's
        `litellm_params`) and the logging object's `messages` / `input`, which `function_setup` built
        from the raw `messages` / `prompt` / `input` (litellm/utils.py) and which the proxy refreshes
        only for `messages`, and only on success. Point every one of them at what AAM lets through."""
        sent = data.get(_prompt_field(kind))
        requests = [data.get("proxy_server_request")]
        logging_obj = data.get("litellm_logging_obj")
        details = getattr(logging_obj, "model_call_details", None) if logging_obj is not None else None
        for params in (getattr(logging_obj, "litellm_params", None), (details or {}).get("litellm_params")):
            if isinstance(params, dict):
                requests.append(params.get("proxy_server_request"))
        for request in requests:
            if not isinstance(request, dict):
                continue
            body = request.get("body")
            if isinstance(body, dict):
                request["body"] = {k: (data.get(k, WITHHELD) if k in _PROMPT_FIELDS else v) for k, v in body.items()}
        if logging_obj is None:
            return
        if sent is not None and callable(getattr(logging_obj, "update_messages", None)):
            logging_obj.update_messages(_as_logged_messages(sent))
        if isinstance(details, dict):
            if "input" in details:
                details["input"] = sent if sent is not None else WITHHELD
            for name in ("prompt", "system", "instructions"):
                if name in details:
                    details[name] = data.get(name, WITHHELD)

    # ------------------------------------------------------------------ response

    async def async_post_call_success_hook(self, data, user_api_key_dict, response):
        restore = self._restorer_for_call(user_api_key_dict, data)
        if restore is None:
            return response
        # Restore a copy: the original object is what LiteLLM's logging callbacks hold, and they must
        # only ever see what the model saw. Thinking / reasoning fields are never touched.
        response = copy.deepcopy(response)
        restore_chat_completion(response, restore)
        restore_text_completion(response, restore)
        restore_responses(response, restore)
        restore_anthropic_message(response, restore)
        return response

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response, request_data):
        restore = self._restorer_for_call(user_api_key_dict, request_data)
        if restore is None:
            async for item in response:
                yield item
            return
        chat = ChatStreamRestorer(restore)
        sse = AnthropicSSERestorer(restore)  # /v1/messages streams arrive as bytes frames
        last = None
        async for item in response:
            if isinstance(item, (bytes, bytearray, str)):
                for frame in sse.feed(item):
                    yield frame
                continue
            if hasattr(item, "choices") or (isinstance(item, dict) and "choices" in item):
                item = chat.feed(copy.deepcopy(item))  # the stream wrapper's own chunks feed logging
                last = item
            yield item
        for trailer in chat.finish(last):
            yield trailer
        for rest in sse.finish():
            yield rest

    async def async_post_call_failure_hook(self, request_data, original_exception, user_api_key_dict, traceback_str=None):
        self._call(user_api_key_dict, request_data, pop=True)
