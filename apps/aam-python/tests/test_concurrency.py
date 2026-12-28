"""One Pipeline shared across threads (Circuitry's tree flow runs effects in parallel on one installed
pipeline): cache eviction, judging and `reset()` must not race."""

from __future__ import annotations

import sys
import threading

import pytest

from archangel_aam import ENTRY_BYTES, AamConfig, Pipeline
from fakes import FakeEngine

KEY = "sk-test-CANARY-abc123"
# Room for about two judgments: the cache evicts on almost every call.
TINY = 2 * ENTRY_BYTES + 600


@pytest.fixture
def tiny_cache():
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)  # switch threads as often as possible
    yield
    sys.setswitchinterval(old)


def hammer(p: Pipeline, n_threads: int = 8, rounds: int = 300, reset_every: int = 0) -> list[BaseException]:
    errors: list[BaseException] = []

    def work(t: int) -> None:
        try:
            for i in range(rounds):
                text = f"t{i % 5} {KEY}"
                out = p.prepare_messages([{"role": "user", "content": text}])
                assert out.rejection is None and KEY not in out.payload[0]["content"]
                assert out.restore.restore_text(out.payload[0]["content"]) == text
                if reset_every and t == 0 and i % reset_every == 0:
                    p.reset()
        except BaseException as exc:  # noqa: BLE001 — collected and re-raised by the test
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(t,)) for t in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return errors


def test_shared_pipeline_survives_concurrent_eviction(tiny_cache):
    assert hammer(Pipeline(AamConfig(), engine=FakeEngine(), cache_bytes=TINY)) == []


def test_reset_mid_run_never_breaks_an_in_flight_call(tiny_cache):
    # Each call restores against the session it was prepared with, even if a new session started since.
    assert hammer(Pipeline(AamConfig(), engine=FakeEngine(), cache_bytes=TINY), reset_every=7) == []
