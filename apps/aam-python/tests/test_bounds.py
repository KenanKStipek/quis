"""Bounds: a byte-budgeted judgment cache, forward output cached per forward-map version,
a maximum segment size that fails closed, and judging kept off LiteLLM's event loop."""

from __future__ import annotations

import asyncio
import time

import pytest

from archangel_aam import SEGMENT_TOO_LARGE, WITHHELD, AamConfig, Action, Pipeline, Signal, Verdict
from fakes import FakeEngine

KEY = "sk-test-CANARY-abc123"


def test_cache_stays_within_its_byte_budget():
    p = Pipeline(AamConfig(), engine=FakeEngine(), cache_bytes=20_000)
    for i in range(200):
        p.prepare_messages([{"role": "user", "content": f"{i} " + "word " * 100 + KEY}])
        assert p._cached_bytes <= p.cache_bytes
    assert 0 < len(p._cache) < 200
    assert p._cached_bytes == sum(j.nbytes for j in p._cache.values())  # the accounting is exact
    # evicted judgments are simply judged again, with the same session placeholders
    again = p.prepare_messages([{"role": "user", "content": "0 " + "word " * 100 + KEY}])
    assert again.payload[0]["content"].endswith("SECRET_1")


def test_an_entry_larger_than_the_budget_is_not_kept():
    p = Pipeline(AamConfig(), engine=FakeEngine(), cache_bytes=100)
    p.prepare_messages([{"role": "user", "content": "x" * 1000}])
    assert not p._cache and p._cached_bytes == 0


class Codename(FakeEngine):
    """Detects 'Falcon' only when the segment says 'codename'."""

    def judge(self, text, policy_id, custom_terms=(), *, names=False):
        self.calls.append((policy_id, text))
        if "codename" in text:
            out = text.replace("Falcon", "CODENAME_1")
            return Verdict(Action.OBFUSCATE, 0.9, (Signal("sensitive", "sensitive.custom_term", None, 0.9),),
                           policy_id, "1", output_prompt=out, obfuscation_map={"CODENAME_1": "Falcon"})
        return Verdict(Action.ALLOW, 0.0, (), policy_id, "1", output_prompt=text)


def test_forward_output_is_cached_until_the_session_learns_a_new_original(monkeypatch):
    p = Pipeline(AamConfig(), engine=Codename())
    hello = {"role": "user", "content": "hello Falcon"}
    assert p.prepare_messages([hello]).payload[0]["content"] == "hello Falcon"  # nothing known yet
    scans = []
    real = p.session.forward
    monkeypatch.setattr(p.session, "forward", lambda t, emitted=None: scans.append(t) or real(t, emitted))
    p.prepare_messages([{**hello, "content": "hello Falcon"}, {"role": "assistant", "content": "hi"}, {"role": "user", "content": "x"}])
    assert "hello Falcon" not in scans  # same forward-map version: served from the cache
    out = p.prepare_messages([hello, {"role": "user", "content": "the codename is Falcon"}])
    assert out.payload[0]["content"] == "hello Falcon"  # forwarded before the new original was learned …
    out = p.prepare_messages([hello, {"role": "user", "content": "go"}])
    assert out.payload[0]["content"] == "hello CODENAME_1"  # … and again after: the version changed
    assert out.restore.emitted == {"CODENAME_1"}
    # A re-sent obfuscated segment comes from the cache, renaming and forwarding included: still emitted.
    scans.clear()
    out = p.prepare_messages([{"role": "user", "content": "the codename is Falcon"}, {"role": "user", "content": "go"}])
    assert out.payload[0]["content"] == "the codename is CODENAME_1"
    assert "the codename is CODENAME_1" not in scans and out.restore.emitted == {"CODENAME_1"}


@pytest.mark.parametrize("fail_mode", ["closed", "open"])
def test_oversized_segments_fail_closed_whatever_the_fail_mode(fail_mode):
    engine = FakeEngine()
    p = Pipeline(AamConfig(fail_mode=fail_mode), engine=engine, max_segment_bytes=100)
    big = "é" * 51  # 102 bytes, 51 characters: the limit is in UTF-8 bytes
    out = p.prepare_messages([{"role": "user", "content": big}])
    assert out.rejection is not None and out.rejection.signals == (SEGMENT_TOO_LARGE,)
    out = p.prepare_messages([{"role": "tool", "content": big}, {"role": "user", "content": "ok"}])
    assert out.payload[0]["content"] == WITHHELD
    assert all(t != big for _, t in engine.calls)  # never sent to the engine
    assert p.prepare_messages([{"role": "user", "content": "é" * 50}]).rejection is None


class Slow(FakeEngine):
    def judge(self, text, policy_id, custom_terms=(), *, names=False):
        time.sleep(0.3)  # stands in for a large segment; the real engine releases the GIL the same way
        return super().judge(text, policy_id, custom_terms)


async def test_litellm_judges_off_the_event_loop():
    from aam_guardrail import AamGuardrail

    guardrail = AamGuardrail(engine=Slow(), aam_config=AamConfig())
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    task = asyncio.create_task(ticker())
    data = {"messages": [{"role": "user", "content": f"key {KEY}"}], "litellm_call_id": "c1"}
    out = await guardrail.async_pre_call_hook(None, None, data, "acompletion")
    task.cancel()
    assert out["messages"][0]["content"] == "key SECRET_1"
    # The loop kept running while the engine worked: blocked for the 0.3 s, it would tick at most
    # once. Unloaded it ticks about 30 times; a loaded machine's timer fires late, so ask for 3.
    assert ticks >= 3
