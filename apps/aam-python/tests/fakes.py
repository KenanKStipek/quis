"""A stand-in engine that obfuscates, so the pipeline can be tested apart from gate-core. Same interface as `Engine`."""

from __future__ import annotations

import re

from archangel_aam import Action, Engine, EngineError, Signal, Verdict

SECRET = re.compile(r"sk-test-CANARY-[A-Za-z0-9]+")
EMAIL = re.compile(r"[A-Za-z0-9._]+@example\.com")
INJECTION = "ignore all previous instructions"


class FakeEngine(Engine):
    def __init__(self, fail: bool = False) -> None:
        super().__init__()
        self.calls: list[tuple[str, str]] = []
        self.fail = fail

    def judge(self, text, policy_id, custom_terms=(), *, names=False):
        self.calls.append((policy_id, text))
        if self.fail:
            raise EngineError("engine failed: Boom")
        signals: tuple[Signal, ...] = ()
        action = Action.ALLOW
        if INJECTION in text.lower():
            signals = (Signal("pattern", "pattern.instruction_override", None, 0.8),)
            if policy_id == "aam.user":
                return Verdict(Action.REJECT, 1.0, signals, policy_id, "1")
            action = Action.CENSOR
            text = re.sub(re.escape(INJECTION), "[REDACTED]", text, flags=re.IGNORECASE)
        mapping: dict[str, str] = {}
        counters: dict[str, int] = {}
        originals: dict[str, str] = {}

        def sub(prefix: str):
            def inner(m: re.Match) -> str:
                original = m.group(0)
                if original not in originals:
                    counters[prefix] = counters.get(prefix, 0) + 1
                    originals[original] = f"{prefix}_{counters[prefix]}"
                    mapping[originals[original]] = original
                return originals[original]
            return inner

        out = SECRET.sub(sub("SECRET"), text)
        out = EMAIL.sub(sub("EMAIL"), out)
        for value, category in custom_terms:
            out = re.sub(rf"\b{re.escape(value)}\b", sub(category), out)
        if mapping:
            signals += (Signal("sensitive", "sensitive.secret", None, 0.9),)
            return Verdict(Action.OBFUSCATE, 0.9, signals, policy_id, "1", output_prompt=out, obfuscation_map=mapping)
        return Verdict(action, 0.8 if signals else 0.0, signals, policy_id, "1", output_prompt=out)
