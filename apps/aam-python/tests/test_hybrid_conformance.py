"""conformance/aam/hybrid.json (docs/aam-plugin.md §1): hybrid mode, every section, as the Rust harness runs it."""

from __future__ import annotations

import json
import threading

import pytest

from archangel_aam import WITHHELD, AamConfig, Action, ConfigError, Emitted, Pipeline, Rejection, load_config
from archangel_aam.hosted import (
    HOSTED_CHUNK_CHARS,
    HOSTED_PROBE_CHARS,
    HostedError,
    HostedItem,
    HostedSignal,
    HostedVerdict,
    Judgment,
    Probe,
    TermsFetch,
    boundary_probes,
    chunks,
    merge,
    merge_terms,
    parse_result,
    synced_terms_ok,
    target_model,
)
from archangel_aam.hybrid import SYNC_FAILED, Hybrid
from conftest import CONFORMANCE
from test_conformance import VectorEngine, _messages, _sent, all_splits

HYBRID = json.loads((CONFORMANCE / "hybrid.json").read_text(encoding="utf-8"))
# hybrid.json's merge cases continue in the ones reference.py makes, in a file of their own.
MERGE_CASES = [*HYBRID["merge_cases"],
               *json.loads((CONFORMANCE / "hybrid_generated.json").read_text(encoding="utf-8"))["merge_cases"]]


def test_python_runs_the_hybrid_vectors():
    """Wave 2: Python is no longer pending; the legacy cases it skips are exactly the ones listed."""
    assert "python" not in HYBRID.get("pending", {})
    legacy = {
        "config_env.json": json.loads((CONFORMANCE / "config_env.json").read_text(encoding="utf-8")),
        "config_file.json": json.loads((CONFORMANCE / "config_file.json").read_text(encoding="utf-8")),
    }
    for ref in HYBRID["supersedes"]:
        file, _, rest = ref.partition("#")
        section, _, name = rest.partition("/")
        assert any(c["name"] == name for c in legacy[file][section]), ref
    assert HYBRID["hosted_chunk_chars"] == HOSTED_CHUNK_CHARS


# ---------------------------------------------------------------- config_cases


def _value(cfg: AamConfig, key: str):
    return {"remote.url": cfg.remote.url, "remote.api_key_env": cfg.remote.api_key_env,
            "remote.timeout_ms": cfg.remote.timeout_ms, "remote.sync": cfg.remote.sync,
            "policies.user": cfg.policy_user}[key]


@pytest.mark.parametrize("case", HYBRID["config_cases"], ids=lambda c: c["name"])
def test_config_cases(tmp_path, case):
    """Resolve as config_env.json does: `file` as the config file (null for none), exactly `env`."""
    env = dict(case["env"])
    env["HOME"] = str(tmp_path)
    if case["file"] is not None:
        (tmp_path / "c.yaml").write_text(case["file"], encoding="utf-8")
        env["QUIS_CONFIG"] = str(tmp_path / "c.yaml")
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as info:
            load_config(env=env)
        problems = info.value.problems
        assert len(problems) == 1, problems
        if case["problem"] is not None:
            assert problems == (case["problem"],)
        url = case["env"].get("QUIS_REMOTE_URL") or ""
        assert not url or url not in problems[0], problems  # never the value
    else:
        cfg = load_config(env=env)
        for key, want in case["expected"].items():
            assert _value(cfg, key) == want, key


# ---------------------------------------------------------------- the pure steps


@pytest.mark.parametrize("case", HYBRID["target_model_cases"], ids=lambda c: f"{c['provider']}:{c['model'][:20]!r}")
def test_target_model_cases(case):
    assert target_model(case["provider"], case["model"]) == case["expected"]


@pytest.mark.parametrize("case", HYBRID["chunk_cases"], ids=lambda c: repr(c["text"][:12]))
def test_chunk_cases(case):
    assert chunks(case["text"], case["max"]) == case["expected"]


@pytest.mark.parametrize("case", HYBRID["probe_cases"], ids=lambda c: repr(c["text"][:12]))
def test_probe_cases(case):
    assert HYBRID["hosted_probe_chars"] == HOSTED_PROBE_CHARS
    assert boundary_probes(case["text"], case["max"], case["overlap"]) == [
        Probe(text, cut) for text, cut in zip(case["expected"], case["cuts"], strict=True)]


def _hosted(v: dict) -> HostedVerdict:
    signals = tuple(HostedSignal(s["name"], None if s["span"] is None else (s["span"][0], s["span"][1]))
                    for s in v["signals"])
    # The judging version as the result parser reads it from the wire.
    wire = {"action": v["action"], "output_prompt": v["output_prompt"], "policy_id": "aam.user", "policy_version": "1"}
    if "judging_version" in v:
        wire["judging_version"] = v["judging_version"]
    parsed = parse_result(json.dumps(wire))
    assert isinstance(parsed, HostedVerdict)
    return HostedVerdict(Action(v["action"]), signals, v["output_prompt"], dict(v["map"]), "aam.user", "1",
                         judging_version=parsed.judging_version)


def _local(v: dict) -> Judgment:
    return Judgment(Action(v["action"]), tuple(v["signals"]), v["output"], dict(v["map"]))


@pytest.mark.parametrize("case", MERGE_CASES, ids=lambda c: c["name"])
def test_merge_cases(case):
    got = merge(_local(case["local"]), [(p["text"], _hosted(p["hosted"])) for p in case["pieces"]],
                [(Probe(p["text"], p["cut"]), _hosted(p["hosted"])) for p in case["probes"]])
    if case["expected"] == "invalid":
        assert got is HostedError.INVALID
    else:
        assert isinstance(got, Judgment)
        want = case["expected"]
        assert (got.action.value, got.output, dict(got.map), list(got.signals)) == (
            want["action"], want["output"], want["map"], want["signals"])


@pytest.mark.parametrize("case", HYBRID["rejection_cases"], ids=lambda c: ", ".join(c["signals"]) or "none")
def test_rejection_cases(case):
    assert Rejection(tuple(case["signals"])).text == case["expected"]


@pytest.mark.parametrize("case", HYBRID["classify_cases"], ids=lambda c: c["name"])
def test_classify_cases(case):
    """A refused call's signal by its status and its body (402 plan_required, an edge's 403)."""
    from archangel_aam.hosted import classify_response
    assert classify_response(case["status"], case["sync"], case["body"]).value == case["expected"]


def _generated(v: str | dict) -> str:
    """A vector string, or a {"repeat": s, "times": n} generator for s repeated n times."""
    return v if isinstance(v, str) else v["repeat"] * v["times"]


@pytest.mark.parametrize("case", HYBRID["terms_cases"], ids=lambda c: c["name"])
def test_terms_cases(case):
    file = [(_generated(t["value"]), _generated(t["category"])) for t in case["file"]]
    synced = tuple((_generated(t["value"]), _generated(t["category"])) for t in case["synced"])
    hybrid = Hybrid(AamConfig(), VectorGate())
    applied = hybrid._apply(1, synced)
    if case["expected"] == "invalid":
        # Nothing of it applies.
        assert not synced_terms_ok(synced)
        assert applied is HostedError.INVALID
        assert hybrid.terms().rev == 0
        return
    assert applied is True
    pairs = merge_terms(file, synced)
    assert [{"value": v, "category": c} for v, c in pairs] == [
        {"value": _generated(t["value"]), "category": _generated(t["category"])} for t in case["expected"]]


class _SyncClient:
    """A policy-sync client whose terms read answers `answer` (hosted.invalid: a list over the hosted API's limits)."""

    def __init__(self, answer: HostedError) -> None:
        self.answer = answer

    def fetch_terms(self, etag):
        if self.answer is HostedError.INVALID:
            return TermsFetch(terms_version=2, terms=(("Acme", "lower case"),))
        return self.answer

    def fetch_policies(self):
        return []


def test_has_the_sync_cases():
    assert len(HYBRID["sync_cases"]) >= 22


@pytest.mark.parametrize("case", HYBRID["sync_cases"], ids=lambda c: c["name"])
def test_sync_cases(case):
    """The problem a failed policy-sync read leaves (a first sync lost to a 429 names it), through the
    sync itself."""
    hybrid = Hybrid(AamConfig(), VectorGate(), sync_client=_SyncClient(HostedError(case["answer"])))
    if case["state"] == "synced":
        assert hybrid._apply(1, ()) is True
    hybrid.sync_once()
    problem = hybrid.terms().sync_problem
    assert (problem.value if problem is not None else None) == case["expected"]


@pytest.mark.parametrize("case", HYBRID["judging_version_cases"], ids=lambda c: c["name"])
def test_judging_version_cases(case):
    """The judging version a result carries, as the result parser reads it: the contract's form, else None; never an
    invalid result."""
    got = parse_result(json.dumps(case["result"]))
    assert isinstance(got, HostedVerdict), case["name"]
    assert (got.judging_version, got.action) == (case["expected"], Action.ALLOW)


# ---------------------------------------------------------------- request_cases


class VectorGate:
    """The hosted gate of a request case: its answers by (policy, prompt); records every call."""

    def __init__(self) -> None:
        self.answers: dict[tuple[str, str], dict] = {}
        self.calls: list[list[HostedItem]] = []
        self.lock = threading.Lock()

    def judge(self, items):
        with self.lock:
            self.calls.append(list(items))
        out = []
        for item in items:
            answer = self.answers[(item.policy_id, item.prompt)]
            out.append(_hosted(answer["verdict"]) if "verdict" in answer else HostedError(answer["error"]))
        return out


def _segments_engine(case: dict) -> VectorEngine:
    return VectorEngine({"requests": case["requests"]})


def _expanded(v):
    """A vector value with each `_generated` generator in it replaced by its string, and `{"concat": [...]}` by its
    strings joined."""
    if isinstance(v, dict) and set(v) == {"concat"}:
        return "".join(_expanded(x) for x in v["concat"])
    if isinstance(v, dict):
        return _generated(v) if set(v) == {"repeat", "times"} else {k: _expanded(x) for k, x in v.items()}
    return [_expanded(x) for x in v] if isinstance(v, list) else v


@pytest.mark.parametrize("case", _expanded(HYBRID["request_cases"]), ids=lambda c: c["name"])
def test_request_cases(case):
    """Each request goes through the real pipeline in hybrid mode (an Anthropic Messages body, its `model` giving the
    target model), the hosted gate answering from the case; the reply is restored with that request's restorer."""
    gate = VectorGate()
    config = AamConfig(fail_mode=case["fail_mode"])
    hybrid = Hybrid(config, gate)
    if case["sync_problem"] is not None:
        with hybrid._lock:
            hybrid._set(SYNC_FAILED, HostedError(case["sync_problem"]))
    pipeline = Pipeline(config, engine=_segments_engine(case), hybrid=hybrid)
    model = target_model("anthropic", case["model"])
    assert model == case["target_model"]
    for i, request in enumerate(case["requests"]):
        gate.answers = {(h["policy"], h["prompt"]): h for h in request["hosted"]}
        gate.calls.clear()
        segments = request["segments"]
        messages, owners = _messages(segments)

        def build(messages=messages):
            emitted = Emitted()
            return pipeline.prepare_messages(messages, anthropic=True, emitted=emitted)

        prepared = pipeline.prepare_request(build, target_model=model)
        rejection = None if prepared.rejection is None else list(prepared.rejection.signals)
        assert rejection == request["expected_rejection"], i
        # Everything new in the request went to the hosted gate in one call, with the target model.
        assert len(gate.calls) == (1 if request["expected_hosted"] else 0), (i, gate.calls)
        items = [item for call in gate.calls for item in call]
        assert [{"prompt": it.prompt, "policy": it.policy_id} for it in items] == request["expected_hosted"], i
        assert all(it.target_model == case["target_model"] for it in items), i
        originals = {o for seg in segments for o in seg.get("map", {}).values()}
        assert not any(o in it.prompt for it in items for o in originals), i
        sent = [] if prepared.payload is None else [
            _sent(s, prepared.payload[m], block) for s, (m, block) in zip(segments, owners)]
        assert sent == request["expected_sent"], i
        assert sorted(prepared.restore.emitted) == request["expected_emitted"], i
        assert pipeline.session.tainted == request["expected_tainted"], i
        restore = prepared.restore
        reply, expected = request["reply"], request["expected_reply"]
        assert restore.restore_text(reply["text"]) == expected["text"], i
        for split in all_splits(reply["text"]):
            r = restore.stream_restorer()
            assert "".join(r.push(c) for c in split) + r.finish() == expected["text"], (i, split)
        assert [restore.restore_json(t) for t in reply["tool_calls"]] == expected["tool_calls"], i


def test_open_cases():
    """What `fail_mode: open` sends the local verdict through: every signal is there, each once."""
    assert [{"signal": e.value, "passes": e.open_passes} for e in sorted(HostedError, key=str)] == \
        sorted(HYBRID["open_cases"], key=lambda c: c["signal"])


def test_request_cases_cover_both_fail_modes_and_withholding():
    cases = HYBRID["request_cases"]
    assert {c["fail_mode"] for c in cases} == {"closed", "open"}
    assert any(WITHHELD in r["expected_sent"] for c in cases for r in c["requests"])


# ---------------------------------------------------------------- retries (decided 2026-11-14)


class _VectorClock:
    """Time passes only by the attempts' took_ms and the waits; the jitter is the case's."""

    def __init__(self, jitter: list[int]) -> None:
        self.now = 0.0
        self.jitter_values = jitter
        self.waits: list[int] = []

    def elapsed_ms(self) -> float:
        return self.now

    def sleep_ms(self, ms: int) -> None:
        self.waits.append(ms)
        self.now += ms

    def jitter(self, retry: int) -> int:
        return self.jitter_values[retry] if retry < len(self.jitter_values) else 0


def test_hosted_retry_constants():
    from archangel_aam import hosted as h
    assert HYBRID["hosted_retry"] == {
        "retry_after_cap_ms": h.RETRY_AFTER_CAP_MS, "retry_after_floor_ms": h.RETRY_AFTER_FLOOR_MS,
        "backoff_ms": h.RETRY_BACKOFF_MS, "total_ms": h.RETRY_TOTAL_MS, "room_ms": h.RETRY_ROOM_MS,
        "max_retries": h.MAX_RETRIES, "max_streams": h.MAX_CONCURRENT_STREAMS, "batch_items": h.BATCH_ITEMS,
        "batch_bytes": h.BATCH_BYTES, "allowance_bytes_per_s": h.ALLOWANCE_BYTES_PER_S}
    assert len(HYBRID["retry_cases"]) >= 20
    assert len(HYBRID["request_retry_cases"]) >= 6


@pytest.mark.parametrize("case", HYBRID["retry_after_cases"], ids=lambda c: repr(c["value"]))
def test_retry_after_cases(case):
    from archangel_aam.hosted import retry_after_ms
    assert retry_after_ms(case["value"]) == case["expected"]


def _vector_attempt(a: dict, pending: int, sync: bool, deadline: float, clock: _VectorClock):
    """One attempt's answer from a vector, classified as the transport classifies it; one that would come after
    `deadline` is cut there, a timeout, as the transports cut it."""
    from archangel_aam.hosted import (
        Attempt,
        Failed,
        classify_response,
        error_for_code,
        retry_after_ms,
        transient_code,
        transient_status,
    )
    if a.get("took_ms", 0) > deadline - clock.now:
        clock.now = deadline
        return Attempt([Failed(HostedError.TIMEOUT)] * pending)
    clock.now += a.get("took_ms", 0)
    if "transport" in a:
        kind = HostedError.TIMEOUT if a["transport"] == "timeout" else HostedError.UNREACHABLE
        return Attempt([Failed(kind, a["transport"] == "reset")] * pending)
    if a["status"] != 200:
        failed = Failed(classify_response(a["status"], sync, a.get("body")), transient_status(a["status"]))
        return Attempt([failed] * pending, retry_after_ms(a.get("retry_after")))
    items = a.get("items", ["verdict"] * pending)
    return Attempt(["verdict" if i == "verdict" else Failed(error_for_code(i["code"]), transient_code(i["code"]))
                    for i in items])


def _shown(r) -> str:
    return r if r == "verdict" else r.value


@pytest.mark.parametrize("case", HYBRID["retry_cases"], ids=lambda c: c["name"])
def test_retry_cases(case):
    from archangel_aam.hosted import with_retries
    clock = _VectorClock(case["jitter"])
    answers = iter(case["answers"])
    sent: list[list[int]] = []

    def attempt(pending: list[int]):
        sent.append(list(pending))
        return _vector_attempt(next(answers), len(pending), case["sync"], case["deadline_ms"], clock)

    results, retries = with_retries(case["items"], case["deadline_ms"], clock, attempt)
    want = case["expected"]
    assert [_shown(r) for r in results] == want["results"]
    assert sent == want["sent"]
    assert clock.waits == want["waits"]
    assert retries == want["retries"]
    assert next(answers, None) is None, "every answer is an attempt"


@pytest.mark.parametrize("case", HYBRID["request_retry_cases"], ids=lambda c: c["name"])
def test_request_retry_cases(case):
    """One deadline per batch, one retry count per request (fixed 2026-11-14 and 2026-11-15)."""
    from archangel_aam.hosted import BatchSpec, retry_request
    clock = _VectorClock(case["jitter"])
    answers = iter(case["answers"])
    sent: list[list] = []

    def attempt(batch: int, pending: list[int], deadline: float):
        sent.append([batch, list(pending)])
        return _vector_attempt(next(answers), len(pending), False, deadline, clock)

    batches = [BatchSpec(n, size) for n, size in zip(case["batches"], case["batch_bytes"])]
    results, retries = retry_request(batches, case["timeout_ms"], case["outer_deadline_ms"], clock, attempt)
    want = case["expected"]
    assert [[_shown(r) for r in b] for b in results] == want["results"]
    assert sent == want["sent"]
    assert clock.waits == want["waits"]
    assert retries == want["retries"]
    assert next(answers, None) is None, "every answer is an attempt"
