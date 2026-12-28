"""The judgment cache: text already judged under the same rules is never judged again (decided
2026-11-15). A long conversation re-sent whole on every turn judges only its new texts, locally and on the hosted
gate; the least recently used judgments go first when the cache is full (never everything); every field that decides
a judgment is in its key; a hosted failure is never cached; the cache holds no text and stays within its budget."""

from __future__ import annotations

import dataclasses
import gc
import os
import random
import sys
import time
import tracemalloc

import pytest

from archangel_aam import WITHHELD, AamConfig, Action, Pipeline, Signal, Verdict
from archangel_aam.hosted import HostedError, HostedVerdict
from archangel_aam.hybrid import MAX_JUDGING_KEYS, Hybrid
from archangel_aam.pipeline import CACHE_BYTES, ENTRY_BYTES, _delta, _rebuild
from fakes import FakeEngine

MB = 1 << 20


class CountingGate:
    """Allows everything; counts calls and items; fails while `fail` is set."""

    def __init__(self) -> None:
        self.calls = 0
        self.items: list[tuple[str, str, str | None]] = []
        self.fail: HostedError | None = None

    def judge(self, items):
        self.calls += 1
        self.items.extend((i.prompt, i.policy_id, i.target_model) for i in items)
        if self.fail is not None:
            return [self.fail for _ in items]
        return [HostedVerdict(Action.ALLOW, (), i.prompt, {}, i.policy_id, "1") for i in items]

    def prompts(self) -> list[str]:
        return [p for p, _, _ in self.items]


class VersionedEngine(FakeEngine):
    """The fake engine with a policy version the test can change."""

    version = "1"

    def policy_version(self, policy_id: str) -> str:
        return self.version


def hybrid(gate: CountingGate, **kwargs) -> Pipeline:
    config = AamConfig()
    return Pipeline(config, engine=kwargs.pop("engine", None) or FakeEngine(), hybrid=Hybrid(config, gate), **kwargs)


def filler(seed: int, n: int) -> str:
    line = f"line {seed}: the quick brown fox jumps over the lazy dog; build ok in {seed % 97} ms\n"
    return (line * (n // len(line) + 1))[:n]


def conversation(size: int) -> tuple[list[dict], int]:
    """An OpenAI chat conversation holding about `size` bytes of judged text: user turns, tool calls with results of
    about 4 KB (some with a secret) and replies. Returns it and how many texts the hosted gate sees once."""
    messages: list[dict] = []
    total = judged = i = 0
    while total < size:
        prompt = f"Turn {i}: look at src/module_{i}.py and fix the failing test"
        result = filler(i, 4096)
        if i % 7 == 3:
            result += f'\nkey = "sk-test-CANARY-{i}abcdef"\n'
        messages += [
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": f"Reading module {i}.", "tool_calls": [
                {"id": f"call_{i}", "type": "function", "function": {"name": "read", "arguments": '{"path": "m"}'}}]},
            {"role": "tool", "tool_call_id": f"call_{i}", "content": result},
        ]
        total += len(prompt) + len(result)
        judged += 2
        i += 1
    return messages, judged


SECOND = [
    {"role": "assistant", "content": "Fixed."},
    {"role": "user", "content": "Now run the whole suite"},
    {"role": "tool", "tool_call_id": "call_n", "content": "all 2,412 tests passed"},
]


@pytest.mark.parametrize("size", [5 * MB, 20 * MB])
def test_a_long_conversation_is_judged_once(size):
    gate = CountingGate()
    p = hybrid(gate)
    messages, judged = conversation(size)
    started = time.monotonic()
    first = p.prepare_messages(messages, target_model="openai/gpt-5")
    first_ms = (time.monotonic() - started) * 1000
    assert first.rejection is None
    assert "sk-test-CANARY-" not in str(first.payload)
    assert (len(gate.items), gate.calls) == (judged, 1)
    started = time.monotonic()
    second = p.prepare_messages(messages + SECOND, target_model="openai/gpt-5")
    second_ms = (time.monotonic() - started) * 1000
    if os.environ.get("JCACHE_MEASURE"):
        print(f"\n{size >> 20} MB: first turn {judged} items, {first_ms:.0f} ms; second turn "
              f"{len(gate.items) - judged} items, {second_ms:.0f} ms")
    assert second.rejection is None
    assert gate.prompts()[judged:] == ["Now run the whole suite", "all 2,412 tests passed"]
    assert gate.calls == 2
    assert p._cached_bytes <= p.cache_bytes == CACHE_BYTES


def test_local_mode_judges_a_resent_conversation_once():
    engine = FakeEngine()
    p = Pipeline(AamConfig(), engine=engine)
    messages, judged = conversation(1 * MB)
    p.prepare_messages(messages)
    # The strings of its tool calls, which no reply of this session held, are read for values, once too.
    read = [t for _, t in engine.calls]
    assert len(read) >= judged and len(set(read)) == len(read)
    p.prepare_messages(messages + SECOND)
    assert [t for _, t in engine.calls[len(read):]] == ["Now run the whole suite", "all 2,412 tests passed"]


def texts(n: int) -> list[str]:
    return [f"text {i}: " + "x" * 100 for i in range(n)]


def send(p: Pipeline, batch: list[str], model: str | None = "openai/gpt-5") -> None:
    out = p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": t} for t in batch], target_model=model)
    assert out.rejection is None


def test_a_full_cache_lets_the_least_recently_used_go_never_everything():
    gate = CountingGate()
    p = hybrid(gate, cache_bytes=100 * ENTRY_BYTES + 50)
    batch = texts(150)
    send(p, batch[:100])
    send(p, batch[:1])  # text 0 is now the most recently used
    send(p, batch[100:])  # 50 new: texts 1..50 go, the least recently used
    assert len(gate.items) == 150
    assert p._cached_bytes <= p.cache_bytes
    send(p, [batch[0], *batch[51:]])  # all still there
    assert len(gate.items) == 150
    send(p, batch[1:2])  # the least recently used went
    assert len(gate.items) == 151


def test_one_request_larger_than_the_cache_judges_each_text_once():
    gate = CountingGate()
    engine = FakeEngine()
    p = hybrid(gate, engine=engine, cache_bytes=5 * ENTRY_BYTES)
    send(p, texts(100))
    assert (len(gate.items), gate.calls, len(engine.calls)) == (100, 1, 100)


def test_a_new_policy_version_terms_revision_or_target_model_judges_again():
    gate = CountingGate()
    engine = VersionedEngine()
    p = hybrid(gate, engine=engine)
    send(p, ["alpha"])
    send(p, ["alpha"])
    assert len(gate.items) == 1
    send(p, ["alpha"], "anthropic/claude-opus-5-5")
    send(p, ["alpha"], None)
    assert [m for _, _, m in gate.items] == ["openai/gpt-5", "anthropic/claude-opus-5-5", None]
    send(p, ["alpha"])
    assert len(gate.items) == 3, "the first model's judgment is still cached"
    engine.version = "2"
    send(p, ["alpha"])
    assert len(gate.items) == 4
    # A changed term list judges again; the same list under a new version does not.
    assert p.hybrid is not None
    assert p.hybrid._apply(1, (("Acme Orbital", "ORG"),)) is True
    send(p, ["alpha"])
    assert len(gate.items) == 5
    assert p.hybrid._apply(2, (("Acme Orbital", "ORG"),)) is False
    send(p, ["alpha"])
    assert len(gate.items) == 5


class VersionedGate(CountingGate):
    """Allows everything, each verdict carrying `version` (or, with `alternate`, jv1-0 and jv1-1 in turn): a gate whose
    rules change as it goes."""

    def __init__(self, version: str | None = "jv1-a") -> None:
        super().__init__()
        self.version = version
        self.alternate = False
        self.n = 0

    def judge(self, items):
        out = []
        for verdict in super().judge(items):
            version = f"jv1-{self.n % 2}" if self.alternate else self.version
            self.n += 1
            out.append(dataclasses.replace(verdict, judging_version=version))
        return out


def test_a_new_judging_version_re_judges_from_the_next_request_once():
    gate = VersionedGate()
    p = hybrid(gate)
    send(p, ["alpha"])
    gate.version = "jv1-b"  # the gate's rules change mid-process
    send(p, ["alpha", "beta"])  # alpha is keyed by jv1-a still: reused; beta says jv1-b
    assert gate.prompts() == ["alpha", "beta"]
    send(p, ["alpha", "beta", "gamma"])  # from now on the key is jv1-b
    assert gate.prompts() == ["alpha", "beta", "alpha", "gamma"]
    send(p, ["alpha", "beta", "gamma"])
    assert gate.prompts() == ["alpha", "beta", "alpha", "gamma"]
    assert gate.calls == 3


def test_a_gate_without_the_judging_version_behaves_as_before():
    gate = VersionedGate(None)
    p = hybrid(gate)
    for batch in (["alpha"], ["alpha", "beta"], ["alpha", "beta", "gamma"]):
        send(p, batch)
    assert gate.prompts() == ["alpha", "beta", "gamma"]


def test_a_gate_that_starts_sending_the_judging_version_re_judges_once():
    gate = VersionedGate(None)
    p = hybrid(gate)
    send(p, ["alpha"])
    gate.version = "jv1-a"
    send(p, ["alpha", "beta"])
    send(p, ["alpha", "beta"])
    assert gate.prompts() == ["alpha", "beta", "alpha"]


def test_the_last_judging_version_is_per_policy_and_target_model():
    gate = VersionedGate()
    p = hybrid(gate)
    send(p, ["alpha"], "anthropic/claude-opus-5-5")
    send(p, ["alpha"], None)
    gate.version = "jv1-b"
    send(p, ["beta"], "openai/gpt-5")  # another model learns jv1-b
    send(p, ["alpha"], "anthropic/claude-opus-5-5")  # still keyed by jv1-a: reused
    send(p, ["alpha"], None)
    assert gate.prompts() == ["alpha", "alpha", "beta"]
    # A user turn's policy learning jv1-b leaves the document policy's key alone.
    p.prepare_messages([{"role": "user", "content": "delta"}], target_model="anthropic/claude-opus-5-5")
    send(p, ["alpha"], "anthropic/claude-opus-5-5")
    assert gate.prompts() == ["alpha", "alpha", "beta", "delta"]
    assert p.hybrid is not None
    assert p.hybrid.judging_versions()[("aam.user", "anthropic/claude-opus-5-5")] == "jv1-b"
    assert p.hybrid.judging_versions()[("aam.document", "anthropic/claude-opus-5-5")] == "jv1-a"


def test_a_text_whose_pieces_carry_different_judging_versions_is_not_kept():
    gate = VersionedGate()
    gate.alternate = True
    p = hybrid(gate)
    long = "word " * 12_000 + "end"  # more than one piece
    send(p, [long])
    first = len(gate.items)
    assert first > 1
    send(p, [long])
    assert len(gate.items) == 2 * first


def test_a_verdict_without_a_version_from_a_gate_that_sends_them_is_not_kept_and_resets_nothing():
    gate = VersionedGate()
    p = hybrid(gate)
    send(p, ["alpha"])  # jv1-a: the gate sends versions
    gate.version = None  # an answer never judged under its rules (a fail-mode answer)
    send(p, ["alpha", "beta"])  # beta has none: not kept
    send(p, ["alpha", "beta"])  # alpha still keyed by jv1-a; beta asked again
    assert gate.prompts() == ["alpha", "beta", "beta"]
    assert p.hybrid is not None and p.hybrid.judging_versions()[("aam.document", "openai/gpt-5")] == "jv1-a"


def test_the_cache_stores_nothing_for_a_verdict_without_a_version_once_one_has_been_seen():
    class FirstVersioned(CountingGate):
        def judge(self, items):  # the call's first verdict carries a version, the others none
            out = super().judge(items)
            return [dataclasses.replace(v, judging_version="jv1-a" if v.output_prompt == "alpha" else None) for v in out]

    gate = FirstVersioned()
    p = hybrid(gate)
    send(p, ["alpha", "beta"])
    assert len(p._cache) == 1  # alpha's judgment only
    send(p, ["alpha", "beta"])
    assert len(p._cache) == 1
    assert gate.prompts() == ["alpha", "beta", "beta"]
    # In any order: the version-less answer first.
    gate2 = FirstVersioned()
    p2 = hybrid(gate2)
    send(p2, ["beta", "alpha"])
    assert len(p2._cache) == 1
    send(p2, ["beta", "alpha"])
    assert gate2.prompts() == ["beta", "alpha", "beta"]


def test_what_was_kept_before_the_gate_sent_versions_is_not_reused_once_it_does():
    gate = VersionedGate(None)
    p = hybrid(gate)
    send(p, ["alpha"], "anthropic/claude-opus-5-5")  # a gate without the field: kept under none
    gate.version = "jv1-a"
    send(p, ["beta"], "openai/gpt-5")  # the gate now sends versions (another pair)
    send(p, ["alpha"], "anthropic/claude-opus-5-5")  # no version for this pair yet: not the entry kept under none
    assert gate.prompts() == ["alpha", "beta", "alpha"]


def test_at_most_max_judging_keys_pairs_the_one_noted_longest_ago_first_out():
    h = Hybrid(AamConfig(), CountingGate())
    assert h.note_judging_version("aam.user", "model-0", "jv1-first")
    assert h.note_judging_version("aam.user", "model-1", "jv1-second")
    for i in range(2, MAX_JUDGING_KEYS):
        h.note_judging_version("aam.user", f"model-{i}", "jv1-x")
    h.note_judging_version("aam.user", "model-0", "jv1-first")  # noted again: now the newest
    h.note_judging_version("aam.user", "model-new", "jv1-y")  # one past the bound
    seen = h.judging_versions()
    assert len(seen) == MAX_JUDGING_KEYS
    assert ("aam.user", "model-1") not in seen  # the one noted longest ago
    assert (seen[("aam.user", "model-0")], seen[("aam.user", "model-2")], seen[("aam.user", "model-new")]) == (
        "jv1-first", "jv1-x", "jv1-y")
    assert not h.note_judging_version("aam.user", "model-0", None)  # a version-less verdict on a versioned gate
    assert h.judging_versions()[("aam.user", "model-0")] == "jv1-first"


def test_the_role_is_in_the_key():
    gate = CountingGate()
    p = hybrid(gate)
    p.prepare_messages([{"role": "user", "content": "alpha"}, {"role": "tool", "tool_call_id": "c", "content": "alpha"}],
                       target_model="openai/gpt-5")
    assert [policy for _, policy, _ in gate.items] == ["aam.user", "aam.document"]


def test_a_hosted_failure_is_never_cached():
    gate = CountingGate()
    p = hybrid(gate)
    gate.fail = HostedError.UNAVAILABLE
    out = p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": "alpha"}], target_model="m")
    assert out.payload[0]["content"] == WITHHELD
    gate.fail = None
    send(p, ["alpha"], "m")
    send(p, ["alpha"], "m")
    assert gate.calls == 2


def test_an_unchanged_text_keeps_nothing_and_a_changed_one_its_middle():
    p = Pipeline(AamConfig(), engine=FakeEngine())
    p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": "u" * 10_000}])
    assert p._cached_bytes == ENTRY_BYTES
    p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": "h" * 10_000 + " sk-test-CANARY-77 " + "t" * 10_000}])
    assert ENTRY_BYTES < p._cached_bytes - ENTRY_BYTES < ENTRY_BYTES + 600


def test_the_cache_holds_what_it_counts_and_no_text():
    budget = 4 * MB
    engine = FakeEngine()
    gate = CountingGate()
    # Hybrid mode, so the pipeline's record of its own outputs (`_produced`, bounded apart) stays out of it.
    p = hybrid(gate, engine=engine, cache_bytes=budget)
    p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": "warm up"}], target_model="m")
    gc.collect()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        # 20,000 texts of 1 KiB: 20 MiB of text through a 4 MiB cache.
        for i in range(20_000):
            p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": f"{i} " + "z" * 1024}], target_model="m")
        engine.calls.clear()  # the fakes' own records of what they judged
        gate.items.clear()
        gc.collect()
        retained = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    assert p._cached_bytes <= budget
    assert len(p._cache) == budget // ENTRY_BYTES
    assert not p._produced
    assert 0 < retained < p._cached_bytes, (retained, p._cached_bytes)


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_a_resent_text_with_a_secret_comes_back_the_same_from_the_cache(mode):
    gate = CountingGate()
    engine = FakeEngine()
    p = hybrid(gate, engine=engine) if mode == "hybrid" else Pipeline(AamConfig(), engine=engine)
    text = "deploy with sk-test-CANARY-5f1e today"
    message = [{"role": "tool", "tool_call_id": "c", "content": text}]
    first = p.prepare_messages(message, target_model="m")
    again = p.prepare_messages(message, target_model="m")
    assert first.payload[0]["content"] == again.payload[0]["content"] == "deploy with SECRET_1 today"
    assert len(engine.calls) == 1


class ContextEngine(FakeEngine):
    """Finds 'hunter2zz9' only after 'password='; elsewhere it misses it, and only the forward map catches it."""

    def judge(self, text, policy_id, custom_terms=(), *, names=False):
        self.calls.append((policy_id, text))
        if "password=hunter2zz9" in text:
            return Verdict(Action.OBFUSCATE, 0.9, (Signal("sensitive", "sensitive.secret", None, 0.9),), policy_id,
                           "1", output_prompt=text.replace("hunter2zz9", "SECRET_1"),
                           obfuscation_map={"SECRET_1": "hunter2zz9"})
        return Verdict(Action.ALLOW, 0.0, (), policy_id, "1", output_prompt=text)


@pytest.mark.parametrize("cache_bytes", [0, CACHE_BYTES])
def test_a_cached_forward_mapping_never_sends_an_original(cache_bytes):
    # The probe: an original found in one text and mentioned bare in another; the second text's forward
    # mapping comes from the cache on re-sends.
    p = Pipeline(AamConfig(), engine=ContextEngine(), cache_bytes=cache_bytes)
    a = {"role": "user", "content": "password=hunter2zz9"}
    c = {"role": "tool", "tool_call_id": "c", "content": "the value hunter2zz9 appeared in the log"}
    runs = [[m["content"] for m in p.prepare_messages([a, c]).payload] for _ in range(3)]
    assert runs == [["password=SECRET_1", "the value SECRET_1 appeared in the log"]] * 3


def test_the_least_recently_used_goes_first():
    # Local mode, texts the engine changes (so each re-send is judged from the cache, not recognised as output), all
    # with one secret (so the forward map stays the same and a hit is served as cached, not stored again).
    engine = FakeEngine()
    one = Pipeline(AamConfig(), engine=FakeEngine())
    one.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": "t0 sk-test-CANARY-x"}])
    entry = one._cached_bytes
    p = Pipeline(AamConfig(), engine=engine, cache_bytes=3 * entry)

    def send(i: int) -> None:
        p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": f"t{i} sk-test-CANARY-x"}])

    for i in range(3):
        send(i)
    send(0)  # now the most recently used
    send(3)  # past the budget: t1 goes
    calls = len(engine.calls)
    send(0)
    send(2)
    assert len(engine.calls) == calls, "the refreshed oldest and the newer stayed"
    send(1)
    assert len(engine.calls) == calls + 1, "the least recently used went"


def test_past_the_budget_a_resent_conversation_re_judges_only_its_overflow():
    room = 50
    gate = CountingGate()
    engine = FakeEngine()
    p = hybrid(gate, engine=engine, cache_bytes=room * ENTRY_BYTES)
    conversation = [{"role": "tool", "tool_call_id": "c", "content": f"output {i}: all good"} for i in range(100)]
    p.prepare_messages(conversation, target_model="m")
    assert len(gate.items) == 100
    for turn in (2, 3):
        items, local = len(gate.items), len(engine.calls)
        p.prepare_messages(conversation, target_model="m")
        assert len(gate.items) - items == 100 - room, f"turn {turn}: hosted"
        assert len(engine.calls) - local == 100 - room, f"turn {turn}: local"


DELTAS = [
    ("same", "same"),
    ("use sk-test-CANARY-1 now", "use SECRET_1 now"),
    ("abc", ""),
    ("", "abc"),
    ("aaaa", "aa"),
    ("aa", "aaaa"),
    ("😀x😀", "😀y😀"),
    ("\ud83dx", "�x"),
    ("sk-test-CANARY-1 middle sk-test-CANARY-1", "SECRET_1 middle SECRET_1"),
]


@pytest.mark.parametrize(("text", "output"), DELTAS)
def test_a_delta_rebuilds_its_output(text, output):
    assert _rebuild(text, _delta(text, output)) == output


def test_a_delta_keeps_nothing_for_an_unchanged_text_and_the_middle_otherwise():
    assert _delta("same", "same") is None
    assert _delta("a long head sk-test-CANARY-1 and a long tail", "a long head SECRET_1 and a long tail") == (
        12, 17, "SECRET_")


def test_deltas_round_trip_at_random():
    rng = random.Random(20261115)
    alphabet = "ab😀\ud800 "
    for _ in range(2000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(12)))
        output = "".join(rng.choice(alphabet) for _ in range(rng.randrange(12)))
        assert _rebuild(text, _delta(text, output)) == output, (text, output)


def test_a_cached_record_shows_no_text():
    p = Pipeline(AamConfig(), engine=FakeEngine())
    p.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": "head sk-test-CANARY-5 tail"}])
    shown = repr(list(p._cache.values()))
    assert "SECRET" not in shown and "CANARY" not in shown and "head" not in shown, shown


def test_past_the_budget_a_resent_conversation_re_judges_only_its_overflow_in_local_mode():
    # Texts the engine changes, so a re-send is judged (from the cache), not recognised as this pipeline's output.
    def text(i: int) -> str:
        return f"output {i:03}: key sk-test-CANARY-{i:03}"

    one = Pipeline(AamConfig(), engine=FakeEngine())
    one.prepare_messages([{"role": "tool", "tool_call_id": "c", "content": text(0)}])
    room = 50
    engine = FakeEngine()
    p = Pipeline(AamConfig(), engine=engine, cache_bytes=room * one._cached_bytes)
    conversation = [{"role": "tool", "tool_call_id": "c", "content": text(i)} for i in range(100)]
    p.prepare_messages(conversation)
    assert len(engine.calls) == 100
    kept = len(p._cache)  # about `room`: the session's placeholder numbers grow, and so do the entries
    assert room - 5 <= kept <= room
    for turn in (2, 3):
        before = len(engine.calls)
        out = p.prepare_messages(conversation)
        assert "sk-test-CANARY-" not in str(out.payload)
        assert len(engine.calls) - before == 100 - kept, f"turn {turn}"


def test_a_store_keeps_its_conversations_judgments_within_one_budget():
    from archangel_aam.pipeline import STORE_CACHE_BYTES, PipelineStore

    assert STORE_CACHE_BYTES == 1 << 30
    assert PipelineStore(lambda: Pipeline(AamConfig())).cache_bytes_total == STORE_CACHE_BYTES
    gate = CountingGate()
    budget = 200 * ENTRY_BYTES
    store = PipelineStore(lambda: hybrid(gate), max_conversations=300, cache_bytes_total=budget)
    gc.collect()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        for c in range(300):
            batch = [{"role": "tool", "tool_call_id": "t", "content": f"conversation {c} text {i}"} for i in range(10)]
            store.get(f"c{c}").prepare_messages(batch, target_model="m")
        gate.items.clear()
        gc.collect()
        retained = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    caches = [store.get(f"c{c}")._cached_bytes for c in range(300)]
    assert sum(caches) == store.cache_bytes_used <= budget
    assert caches[-1] == 10 * ENTRY_BYTES, "the most recent conversation keeps its own"
    assert sum(1 for b in caches if b) <= 20
    # 300 conversations' pipelines and sessions are retained too; their judgments stay within the budget.
    assert retained < budget + 300 * 20_000, retained


def test_a_conversation_the_store_lets_go_gives_its_share_back():
    from archangel_aam.pipeline import PipelineStore

    store = PipelineStore(lambda: hybrid(CountingGate()), max_conversations=2)
    for c in range(3):
        store.get(f"c{c}").prepare_messages([{"role": "tool", "tool_call_id": "t", "content": f"text {c}"}],
                                            target_model="m")
    assert len(store) == 2
    assert store.cache_bytes_used == 2 * ENTRY_BYTES
    store.drop("c1")
    assert store.cache_bytes_used == ENTRY_BYTES


def test_a_binding_store_budget_still_never_evicts_what_the_current_request_used():
    from archangel_aam.pipeline import PipelineStore

    gate = CountingGate()
    store = PipelineStore(lambda: hybrid(gate), cache_bytes_total=50 * ENTRY_BYTES)
    conversation = [{"role": "tool", "tool_call_id": "c", "content": f"output {i}: all good"} for i in range(100)]
    per_turn = []
    for _ in range(3):
        before = len(gate.items)
        store.get("c").prepare_messages(conversation, target_model="m")
        per_turn.append(len(gate.items) - before)
    assert per_turn == [100, 50, 50]


def _tool(texts_: list[str]) -> list[dict]:
    return [{"role": "tool", "tool_call_id": "c", "content": t} for t in texts_]


def test_trimming_for_the_store_skips_a_busy_conversation():
    import threading

    from archangel_aam.pipeline import PipelineStore

    gate = CountingGate()
    store = PipelineStore(lambda: hybrid(gate), cache_bytes_total=30 * ENTRY_BYTES)
    b = store.get("b")
    b.prepare_messages(_tool([f"b {i}" for i in range(20)]), target_model="m")
    held, done = threading.Event(), threading.Event()

    def busy() -> None:  # conversation b's request, in progress on another thread
        with b._lock:
            held.set()
            done.wait(10)

    thread = threading.Thread(target=busy)
    thread.start()
    try:
        assert held.wait(10)
        a = store.get("a")
        a.prepare_messages(_tool([f"a {i}" for i in range(40)]), target_model="m")
        assert (len(b._cache), b._cached_bytes) == (20, 20 * ENTRY_BYTES), "the busy conversation was not touched"
        assert store.cache_bytes_used == a._cached_bytes + b._cached_bytes <= store.cache_bytes_total
    finally:
        done.set()
        thread.join()


def test_the_store_budget_holds_while_requests_run_concurrently():
    import threading

    from archangel_aam.pipeline import PipelineStore

    class PeakStore(PipelineStore):
        peak = 0

        @property
        def _used(self) -> int:
            return self._u

        @_used.setter
        def _used(self, value: int) -> None:
            self._u = value
            self.peak = max(self.peak, value)

    gate = CountingGate()
    store = PeakStore(lambda: hybrid(gate), cache_bytes_total=3000)
    errors: list[BaseException] = []

    def work(t: int) -> None:
        try:
            p = store.get(f"c{t}")
            for i in range(40):
                p.prepare_messages(_tool([f"thread {t} text {i}"]), target_model="m")
        except BaseException as exc:  # noqa: BLE001 -- re-raised by the test
            errors.append(exc)

    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=work, args=(t,)) for t in range(16)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
    finally:
        sys.setswitchinterval(old)
    assert not errors
    assert store.peak <= store.cache_bytes_total, store.peak
    assert store.cache_bytes_used == sum(store.get(f"c{t}")._cached_bytes for t in range(16))


def test_what_the_gather_pass_found_is_protected_for_the_rest_of_the_request():
    gate = CountingGate()
    p = hybrid(gate, cache_bytes=100 * ENTRY_BYTES)
    a, b, c = ([f"{tag} {i}" for i in range(n)] for n, tag in ((50, "a"), (50, "b"), (75, "c")))
    send(p, a)
    send(p, b)
    send(p, b + c)  # b found by the gather pass: only a's entries make room for c
    before = len(gate.items)
    send(p, b)
    assert len(gate.items) == before, "b stayed"


def test_a_binding_store_budget_in_local_mode_re_judges_only_the_overflow():
    # Local mode inserts while the pass goes on: only the scan resistance keeps the first half of the conversation.
    from archangel_aam.pipeline import PipelineStore

    one = Pipeline(AamConfig(), engine=FakeEngine())
    one.prepare_messages(_tool(["output 000: key sk-test-CANARY-x"]))
    engine = FakeEngine()
    store = PipelineStore(lambda: Pipeline(AamConfig(), engine=engine), cache_bytes_total=50 * one._cached_bytes)
    conversation = _tool([f"output {i:03}: key sk-test-CANARY-x" for i in range(100)])
    per_turn = []
    for _ in range(3):
        before = len(engine.calls)
        store.get("c").prepare_messages(conversation)
        per_turn.append(len(engine.calls) - before)
    assert per_turn == [100, 50, 50]
