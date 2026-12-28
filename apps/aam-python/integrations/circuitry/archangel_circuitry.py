"""AAM wraps Circuitry's model-adapter seam — every model call passes through Archangel Michael.

AAM wraps the adapter, not the app: Circuitry funnels every prompt through one model-adapter seam,
`Adapter.generate(*, model, prompt, timeout_seconds) -> GenerateResult`. `AamAdapter` wraps any
such adapter: the prompt is judged locally first, flagged content is rejected / censored /
redacted / obfuscated, and placeholders in the reply text are restored — only the ones AAM put into
that call's prompt (docs/aam-plugin.md §4.5), so a prompt that types `SECRET_1` gets `SECRET_1` back,
even when the session knows it. Each call carries its whole prompt, so the set is per call. No edits
to Circuitry.

Three ways in, strongest first:

    from archangel_circuitry import wrap_adapter
    adapter = wrap_adapter(OpenAIAdapter(), pipeline=pipeline)      # explicit; also for RunRequest(adapter=...)

    from archangel_circuitry import install
    handle = install()          # wraps every builder in circuitry.adapters.factory.ADAPTER_REGISTRY, so
                                # build_adapter() — default adapter *and* fallbacks — returns wrapped adapters
    handle.uninstall()

    # runtime.plugins: ["archangel_circuitry:AamRuntimePlugin"]   (config.json) — convenient, NOT
    # fail-closed: any load or hook failure leaves the run unjudged (see the class docstring).

A rejected prompt raises `AamRejectedError` rather than returning the synthesized reply: in an
orchestration a made-up "answer" would flow into the next step as if the model had said it.
Circuitry records the exception message (signal names only — never values) and honours the
effect's own `on_error`.

Hybrid mode (docs/aam-plugin.md §1): with `remote.url` set in the AAM config, `Pipeline.from_config` judges locally,
then sends the locally cleaned text — never an original — to the hosted gate, with the call's `model` as
`target_model` (prefixed with the adapter's name, e.g. `openai/gpt-5.2`, unless the model names its vendor).

Privacy (docs/aam-plugin.md §6): the session maps live in this process's memory and nowhere else.
`GenerateResult.text` is restored — it is the workflow's output, and Circuitry persists that like
any other output. `GenerateResult.raw` is left exactly as the provider returned it (placeholders
intact), so what Circuitry stores of the raw exchange is only what the model saw.
"""

from __future__ import annotations

import dataclasses
import logging
import re
import threading
from collections.abc import Callable
from typing import Any

from archangel_aam import AamConfig, Pipeline, target_model

log = logging.getLogger("archangel_aam.circuitry")

_PASS_THROUGH = frozenset({"generate", "name"})
_VENDOR = re.compile(r"[a-z0-9][a-z0-9._-]*")  # an adapter name that can stand as a target model's vendor


class AamRejectedError(RuntimeError):
    """The prompt was rejected by Archangel Michael and never reached the model."""

    def __init__(self, text: str, signals: tuple[str, ...]) -> None:
        super().__init__(text)
        self.signals = signals


class AamAdapter:
    """A Circuitry `Adapter` that judges every prompt on its way to `inner`.

    `role` is how Circuitry's single prompt string is judged: "user" (default, strictest — injection
    rejects the call) or "document" (censors, never rejects — for prompts that are mostly fetched
    content). `check()`, `list_models()` and any other optional hook delegate to the inner adapter.
    """

    def __init__(self, inner: Any, *, pipeline: Pipeline | None = None, config: AamConfig | None = None, role: str = "user") -> None:
        if role not in ("user", "document"):
            raise ValueError("role must be 'user' or 'document'")
        self._inner = inner
        # An invalid config file gives a pipeline that rejects every call (config.invalid, §6).
        self.pipeline = pipeline or Pipeline.from_config(config)
        self._role = role

    @property
    def name(self) -> str:
        return self._inner.name

    @property
    def inner(self) -> Any:
        return self._inner

    def _target_model(self, model: Any) -> str | None:
        """The model this call is headed to, for hybrid mode: `model`, prefixed with the adapter's name (its vendor)
        unless it names one; None when that does not read as a model id."""
        vendor = str(getattr(self._inner, "name", "") or "").lower()
        if _VENDOR.fullmatch(vendor):
            return target_model(vendor, model)
        return target_model("", model) if isinstance(model, str) and "/" in model else None  # names its vendor

    def generate(self, *, model: str, prompt: str, timeout_seconds: int = 120) -> Any:
        prepared = self.pipeline.prepare_text(prompt, self._role, target_model=self._target_model(model))
        if prepared.rejection is not None:
            raise AamRejectedError(prepared.rejection.text, prepared.rejection.signals)
        result = self._inner.generate(model=model, prompt=prepared.payload, timeout_seconds=timeout_seconds)
        # Only what this call emitted, against the session it was obfuscated with — another thread may have
        # started a new one since.
        return self._restore(result, prepared.restore)

    @staticmethod
    def _restore(result: Any, restore: Any) -> Any:
        text = getattr(result, "text", None)
        if not isinstance(text, str) or not restore:
            return result
        restored = restore.restore_text(text)
        if dataclasses.is_dataclass(result) and not isinstance(result, type):
            return dataclasses.replace(result, text=restored)  # GenerateResult is a frozen dataclass
        result.text = restored
        return result

    def __getattr__(self, attr: str) -> Any:
        # check(), list_models(), default_model, ... — optional hooks and config of the inner adapter.
        if attr in _PASS_THROUGH or attr.startswith("__"):
            raise AttributeError(attr)
        return getattr(self._inner, attr)

    def __repr__(self) -> str:
        return f"AamAdapter({getattr(self._inner, 'name', type(self._inner).__name__)}, {self.pipeline!r})"


def wrap_adapter(adapter: Any, *, pipeline: Pipeline | None = None, config: AamConfig | None = None, role: str = "user") -> Any:
    """Wrap `adapter` (idempotent: an AamAdapter is returned as is)."""
    if isinstance(adapter, AamAdapter):
        return adapter
    return AamAdapter(adapter, pipeline=pipeline, config=config, role=role)


class _RegistryWrap:
    """One registry's wrapping, shared by every live `install()` on it (Circuitry has one global registry,
    and concurrent runs each install): the builders are unwrapped only when the last installation leaves."""

    def __init__(self, registry: dict, pipeline: Pipeline, role: str) -> None:
        self.registry = registry
        self.pipeline = pipeline
        self.users = 0
        self.originals = {name: b for name, b in registry.items() if not getattr(b, "_aam_wrapped", False)}
        for name, builder in self.originals.items():
            registry[name] = self._wrapped(builder, role)

    def _wrapped(self, builder: Callable[[dict], Any], role: str) -> Callable[[dict], Any]:
        def build(cfg: dict) -> Any:
            return wrap_adapter(builder(cfg), pipeline=self.pipeline, role=role)

        build._aam_wrapped = True  # type: ignore[attr-defined]
        return build

    def restore(self) -> None:
        for name, builder in self.originals.items():
            if getattr(self.registry.get(name), "_aam_wrapped", False):
                self.registry[name] = builder


_WRAPS: dict[int, _RegistryWrap] = {}  # id(registry) -> its live wrap
_WRAPS_LOCK = threading.Lock()


class Installation:
    """Handle returned by `install()`. `uninstall()` releases this handle once; the registry is restored
    when the last live installation on it is released."""

    def __init__(self, wrap: _RegistryWrap) -> None:
        self._wrap: _RegistryWrap | None = wrap
        self.pipeline = wrap.pipeline

    def new_session(self) -> None:
        """Start a fresh session (placeholders, judgment cache, counts), e.g. per run. Calls already in
        flight finish against the session they started with."""
        self.pipeline.reset()

    def summary(self) -> str:
        return self.pipeline.summary()

    def uninstall(self) -> None:
        with _WRAPS_LOCK:
            wrap, self._wrap = self._wrap, None
            if wrap is None:
                return
            wrap.users -= 1
            if wrap.users == 0:
                wrap.restore()
                _WRAPS.pop(id(wrap.registry), None)


def install(
    config: AamConfig | None = None,
    *,
    pipeline: Pipeline | None = None,
    registry: dict | None = None,
    role: str = "user",
) -> Installation:
    """Wrap every builder in Circuitry's `ADAPTER_REGISTRY` so `build_adapter()` returns AAM-wrapped
    adapters — including the adapters a fallback chain builds. One shared session across all of them,
    so placeholders stay stable across effects. Adapters passed in directly (`RunRequest(adapter=...)`)
    bypass the registry: wrap those with `wrap_adapter`.

    The registry is process-global, so installs are reference-counted: a second `install()` while one is
    live joins it (same pipeline) and the registry is unwrapped only when the last one uninstalls. For a
    separate session per concurrent run, pass each run's adapter through `wrap_adapter` instead."""
    if registry is None:
        from circuitry.adapters.factory import ADAPTER_REGISTRY  # type: ignore[import-not-found]
        registry = ADAPTER_REGISTRY
    with _WRAPS_LOCK:
        wrap = _WRAPS.get(id(registry))
        if wrap is None or wrap.registry is not registry:
            wrap = _RegistryWrap(registry, pipeline or Pipeline.from_config(config), role)
            _WRAPS[id(registry)] = wrap
        elif pipeline is not None and pipeline is not wrap.pipeline:
            raise ValueError("AAM is already installed on this registry with another pipeline; use wrap_adapter")
        wrap.users += 1
        return Installation(wrap)


class AamRuntimePlugin:
    """Circuitry runtime plugin: `"runtime": {"plugins": ["archangel_circuitry:AamRuntimePlugin"]}`.

    Installs the registry wrap when a run starts and logs the count-only summary when it ends.
    Convenient for `cof run`, but NOT fail-closed: any load or hook failure leaves the run unjudged.
    Circuitry's runtime-plugin loader logs a warning and runs on when the plugin
    fails to import (say, `archangel_aam` is not installed), when it is not listed in `enabled_plugins`
    (skipped without importing it), and when `on_run_start` raises (the exception is swallowed). Concurrent
    runs share Circuitry's global adapter registry; installs are reference-counted, so the first run to
    finish does not unwrap the others. Where judging must not be skipped, call `install()` or
    `wrap_adapter()` from the host program — those are the fail-closed routes.
    """

    name = "archangel-michael"

    def __init__(self) -> None:
        self._installation: Installation | None = None

    def on_run_start(self, *, state: dict, context: Any) -> None:
        if self._installation is None:
            self._installation = install()

    def on_run_success(self, *, state: dict, context: Any) -> None:
        self._finish()

    def on_run_failure(self, *, state: dict, context: Any, error: str) -> None:
        self._finish()

    def _finish(self) -> None:
        if self._installation is not None:
            log.info("AAM: %s", self._installation.summary())
            self._installation.uninstall()
            self._installation = None
