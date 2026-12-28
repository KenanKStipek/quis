"""The one place AAM calls the judging engine (docs/aam-plugin.md §2, §3).

Everything else in this package — and every integration — goes through `Engine.judge`, so
engine changes land here. Today the engine is gate-core embedded via PyO3 (`_engine`): it
runs in-process, offline, and prompts never leave the machine.

Hybrid mode (§1, the paid path) is not here: the pipeline sends the local output on to the
hosted gate (`hosted`, `hybrid`), so the engine stays local. `Engine(second_stage=...)` is an
optional second judge run *after* the local one, on its output, in process.
"""

from __future__ import annotations

import enum
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from . import _engine
from .scan import PLACEHOLDER_RE

CustomTerms = Sequence[tuple[str, str]]  # (value, category)

# What the extension takes and its verdict's shape, as the TypeScript engine checks the wasm's: 4 from `members` on,
# 5 from `page` on. An older build (a stale `_engine` in a development environment) reports no member categories, so
# union restore would loosen silently, or can't censor a page's comments: refused at import (fails closed).
ENGINE_ABI = 5
if getattr(_engine, "ABI_VERSION", None) != ENGINE_ABI:
    raise ImportError(
        f"archangel_aam: the engine extension's ABI is {getattr(_engine, 'ABI_VERSION', None)!r}, not {ENGINE_ABI}: rebuild it"
    )


class Action(str, enum.Enum):
    ALLOW = "allow"
    REJECT = "reject"
    CENSOR = "censor"
    REDACT = "redact"
    OBFUSCATE = "obfuscate"


# The signal of a text the engine failed on: refused whatever `fail_mode` says.
ENGINE_ERROR = "engine.error"


class EngineError(RuntimeError):
    """The engine failed to judge (unknown policy, internal error, a panic, a malformed verdict).
    Callers refuse the text, whatever fail_mode says: the same text would fail every time."""


@dataclass(frozen=True)
class Signal:
    category: str
    name: str
    span: tuple[int, int] | None
    score: float


@dataclass(frozen=True)
class Verdict:
    action: Action
    risk_score: float
    signals: tuple[Signal, ...]
    policy_id: str
    policy_version: str
    # Radioactive (docs/aam-plugin.md §6): the prompt and the placeholder -> original map stay out of
    # repr()/logs. `output_prompt` is None on reject; `obfuscation_map` is None unless
    # spans were obfuscated.
    output_prompt: str | None = field(default=None, repr=False)
    obfuscation_map: dict[str, str] | None = field(default=None, repr=False)
    # Each placeholder whose members are more than its own category -> the categories of every match its original
    # is the union of, its own included, sorted, as the engine reports them (docs/aam-plugin.md §4.5); one not listed
    # is its own category alone. Names only, kept like the map; None from an engine that doesn't report them.
    members: dict[str, tuple[str, ...]] | None = field(default=None, repr=False, compare=False)

    @property
    def signal_names(self) -> tuple[str, ...]:
        """Distinct signal names in first-seen order — safe to log and to show."""
        return tuple(dict.fromkeys(s.name for s in self.signals))

    @property
    def clean(self) -> bool:
        """`allow` with no signals. It still forwards `output_prompt` (§4.5), which then equals the
        segment unless it carried removable invisible characters."""
        return self.action is Action.ALLOW and not self.signals


def check_verdict(verdict: Verdict) -> Verdict:
    """Raise `EngineError` unless the verdict is well-formed (docs/aam-plugin.md §5, "Fail mode"): every
    map key is placeholder-shaped (§4.1), every original a non-empty string, and `output_prompt` is a
    string on every verdict but `reject`, a clean `allow` included (§4.5). Messages
    carry no keys or values."""
    if not isinstance(verdict.action, Action):
        raise EngineError("malformed verdict: unknown action")
    if verdict.action is not Action.REJECT and not isinstance(verdict.output_prompt, str):
        raise EngineError("malformed verdict: missing output_prompt")
    mapping = verdict.obfuscation_map
    if mapping is not None:
        if not isinstance(mapping, dict):
            raise EngineError("malformed verdict: obfuscation_map is not a mapping")
        for key, original in mapping.items():
            if not isinstance(key, str) or not PLACEHOLDER_RE.match(key):
                raise EngineError("malformed verdict: a map key is not a placeholder")
            if not isinstance(original, str) or not original:
                raise EngineError("malformed verdict: an empty or non-string original")
    return verdict


SecondStage = Callable[[str, "Verdict"], "Verdict"]


def _verdict(raw: dict) -> Verdict:
    mapping = raw["obfuscation_map"]
    return Verdict(
        action=Action(raw["action"]),
        risk_score=round(float(raw["risk_score"]), 6) + 0.0,
        signals=tuple(
            Signal(s["category"], s["name"], tuple(s["span"]) if s["span"] else None, round(float(s["score"]), 6))
            for s in raw["signals"]
        ),
        policy_id=raw["policy_id"],
        policy_version=raw["policy_version"],
        output_prompt=raw["output_prompt"],
        obfuscation_map=dict(mapping) if mapping else None,
        members={k: tuple(v) for k, v in raw["members"].items()},
    )


_SURROGATES = re.compile("[\ud800-\udfff]")


def _well_formed(text: str) -> str:
    """`text` with each lone surrogate as U+FFFD (and two that make a character as that one), as TypeScript's `wellFormed`.
    A `str` may hold one (half an emoji in JSON) and no Rust string can: what the engine judges."""
    if _SURROGATES.search(text) is None:
        return text
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


_NOT_OURS = (KeyboardInterrupt, SystemExit, GeneratorExit)


class Engine:
    """Judge text with a built-in policy. Deterministic: same input + policy => same verdict."""

    def __init__(self, second_stage: SecondStage | None = None) -> None:
        self._second_stage = second_stage
        self._versions: dict[str, str] = {}

    def policy_version(self, policy_id: str) -> str:
        """The policy's version, for the judgment cache key ("" for a policy the engine does not know —
        judging it fails anyway)."""
        version = self._versions.get(policy_id)
        if version is None:
            version = self._versions[policy_id] = _engine.policy_version(policy_id) or ""
        return version

    def judge(self, text: str, policy_id: str, custom_terms: CustomTerms = (), *, names: bool = False,
              page: bool = False) -> Verdict:
        """`names` turns on personal names (gate-core's `signals.names: on`), the experimental opt-in. `page`: what a
        tool brought back from the web, in which every HTML comment is censored too."""
        try:
            terms = [tuple(_well_formed(part) for part in t) for t in custom_terms] or None
            verdict = check_verdict(_verdict(_engine.judge(_well_formed(text), policy_id, terms, names, page)))
            if self._second_stage is not None and verdict.output_prompt is not None:
                verdict = check_verdict(self._second_stage(verdict.output_prompt, verdict))
            return verdict
        except EngineError:
            raise
        except BaseException as exc:  # fail-mode is the caller's call (§5)
            # BaseException: PyO3 raises a Rust panic that escapes the boundary as `PanicException`, which
            # is not an `Exception` — it must not bypass fail-closed. Interpreter exits still propagate.
            if isinstance(exc, _NOT_OURS):
                raise
            failure = type(exc).__name__
        # Raised outside the handler, so the EngineError has no __cause__ or __context__: the original
        # exception (a panic payload, a parser message) can quote prompt text, and crash reporters walk
        # exception chains (§6: panics print no payload).
        raise EngineError(f"engine failed: {failure}")


_DEFAULT = Engine()


def judge(text: str, policy_id: str = "aam.user", custom_terms: CustomTerms = (), *, names: bool = False) -> Verdict:
    """Judge `text` with the built-in policy `policy_id` ("default", "aam.user", "aam.document"); `names=True`
    turns on personal names, the experimental opt-in (off by default)."""
    return _DEFAULT.judge(text, policy_id, custom_terms, names=names)
