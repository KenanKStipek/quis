"""docs/aam-plugin.md §5 parity rules: every verdict but reject forwards the engine's `output_prompt`
(§4.5), which keeps a clean prompt byte for byte (2a); a malformed
or inconsistent verdict, or a Rust panic, is an engine error, and its text is refused whatever
`fail_mode` says (2b)."""

from __future__ import annotations

import pytest

from archangel_aam import (
    WITHHELD,
    AamConfig,
    Action,
    Engine,
    EngineError,
    Pipeline,
    Session,
    Signal,
    Verdict,
    _engine,
)
from fakes import FakeEngine

KEY = "sk-test-CANARY-abc123"
SIG = (Signal("sensitive", "sensitive.secret", None, 0.9),)


# ---------------------------------------------------------------- 2(a) always forward output_prompt (§4.5)


@pytest.mark.parametrize("text", [
    "Ｈｅｌｌｏ ｗｏｒｌｄ",            # full-width: NFKC would rewrite it
    "the ﬁnal oﬃce",                # ligatures
    "a\u00a0b\u202fc",              # non-breaking spaces
    "café vs cafe\u0301",           # composed and decomposed
    # x², µ (micro sign), a ZWJ emoji and Persian with a ZWNJ
    "x\u00b2 in \u00b5s \U0001f469\u200d\U0001f4bb \u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
])
def test_clean_prompt_reaches_the_model_byte_identical(text):
    v = Engine().judge(text, "aam.user")
    assert v.clean and v.output_prompt == text  # the output is the prompt as sent
    p = Pipeline(AamConfig())
    out = p.prepare_messages([{"role": "user", "content": text}])
    assert out.payload[0]["content"].encode() == text.encode()
    again = p.prepare_messages([{"role": "user", "content": text}, {"role": "user", "content": "next"}])
    assert again.payload[0]["content"] == text and p.stats.judged == 2  # judged once; "next" is the other


def test_a_clean_prompt_loses_a_lone_removable_invisible():
    text = "list the files\u200b please"
    v = Engine().judge(text, "aam.user")
    assert v.clean  # no signal, but the engine removes it from its output
    out = Pipeline(AamConfig()).prepare_messages([{"role": "user", "content": text}])
    assert out.payload[0]["content"] == "list the files please"


# The byte channels: invisibles that raise no signal must not reach the model raw.
@pytest.mark.parametrize("text", [
    "h\U000e0168e\U000e0165l\U000e016cl\U000e016co",  # an ideographic selector after each ASCII letter
    "hel\ufe0flo",                                        # a lone VS16 after a letter
    "hel\U000e01f0lo",                                    # a lone unassigned default-ignorable
])
def test_a_signal_free_allow_never_forwards_a_byte_channel(text):
    v = Engine().judge(text, "aam.user")
    assert v.action is Action.ALLOW
    out = Pipeline(AamConfig()).prepare_messages([{"role": "user", "content": text}])
    assert out.payload[0]["content"] == "hello"


def test_flagged_hidden_characters_are_still_stripped():
    text = "hel\u200blo there"
    v = Engine().judge(text, "aam.user")
    assert not v.clean and "structural.zero_width" in v.signal_names
    out = Pipeline(AamConfig()).prepare_messages([{"role": "user", "content": text}])
    assert out.payload[0]["content"] == "hello there"


def test_a_clean_engine_output_is_forward_mapped():
    class Clean(FakeEngine):
        def judge(self, text, policy_id, custom_terms=(), *, names=False):
            if KEY in text:
                return super().judge(text, policy_id, custom_terms)
            return Verdict(Action.ALLOW, 0.0, (), policy_id, "1", output_prompt=text.replace("\u200b", ""))

    p = Pipeline(AamConfig(), engine=Clean())
    p.prepare_messages([{"role": "user", "content": f"key {KEY}"}])
    out = p.prepare_messages([{"role": "user", "content": f"again {KEY} ok"}, {"role": "user", "content": f"x {KEY}"}])
    assert out.payload[1]["content"] == "x SECRET_1"
    # a clean segment containing a known original: the engine's output (not the raw bytes), forward-mapped
    p2 = Pipeline(AamConfig(), engine=Clean())
    p2.prepare_messages([{"role": "user", "content": f"{KEY}"}])
    p2.session.forward_map["Falcon"] = "CODENAME_1"
    p2.session._reverse_map["CODENAME_1"] = "Falcon"
    assert p2.prepare_text("about Fal\u200bcon").payload == "about CODENAME_1"


# ---------------------------------------------------------------- 2(b) malformed verdicts are engine errors


class Scripted(Engine):
    """Returns one scripted verdict for every segment."""

    def __init__(self, verdict: Verdict) -> None:
        super().__init__()
        self.verdict = verdict

    def judge(self, text, policy_id, custom_terms=(), *, names=False):
        return Verdict(**{**self.verdict.__dict__, "policy_id": policy_id})


def V(action, out="ENGINE OUTPUT SECRET_1", mapping=None, signals=SIG):
    return Verdict(action, 0.9, signals, "aam.user", "1", output_prompt=out, obfuscation_map=mapping)


MALFORMED = {
    "key-not-placeholder": V(Action.OBFUSCATE, mapping={"secret_1": KEY}),
    "key-no-number": V(Action.OBFUSCATE, mapping={"SECRET": KEY}),
    "key-zero": V(Action.OBFUSCATE, mapping={"SECRET_0": KEY}),
    "second-key-bad": V(Action.OBFUSCATE, mapping={"SECRET_1": KEY, "bad key": "x"}),
    "empty-original": V(Action.OBFUSCATE, mapping={"SECRET_1": ""}),
    "non-string-original": V(Action.OBFUSCATE, mapping={"SECRET_1": 42}),
    "censor-without-output": V(Action.CENSOR, out=None),
    "redact-without-output": V(Action.REDACT, out=None),
    "obfuscate-without-output": V(Action.OBFUSCATE, out=None, mapping={"SECRET_1": KEY}),
    "flagged-allow-without-output": V(Action.ALLOW, out=None),
    "clean-allow-without-output": V(Action.ALLOW, out=None, signals=()),
}


@pytest.mark.parametrize("fail_mode", ["closed", "open"])
@pytest.mark.parametrize("verdict", MALFORMED.values(), ids=MALFORMED.keys())
def test_malformed_verdict_is_refused_without_touching_the_session(verdict, fail_mode):
    p = Pipeline(AamConfig(fail_mode=fail_mode), engine=Scripted(verdict))
    out = p.prepare_messages([{"role": "tool", "content": f"doc {KEY}"}, {"role": "user", "content": f"hi {KEY}"}])
    assert out.payload is None and out.rejection.signals == ("engine.error",)
    assert out.rejection.text.startswith("Archangel Michael blocked this prompt.")
    assert len(p.session) == 0 and not p.session.forward_map and not p.session.counters
    # an empty newest turn is not judged, so only the older turn and the document hit the engine
    older = p.prepare_messages([{"role": "user", "content": f"old {KEY}"}, {"role": "assistant", "content": "ok"},
                                {"role": "user", "content": ""}])
    assert older.payload[0]["content"] == WITHHELD  # an older turn is withheld, not rejected
    assert p.stats.engine_errors == 3 and p.stats.withheld == 2


def test_well_formed_verdicts_pass_validation():
    ok = [
        V(Action.REJECT, out=None),
        V(Action.ALLOW, signals=()),
        V(Action.OBFUSCATE, mapping={"API_KEY_12": KEY}),
        V(Action.CENSOR),
    ]
    for verdict in ok:
        Pipeline(AamConfig(), engine=Scripted(verdict)).prepare_messages([{"role": "user", "content": "x"}])


def test_session_absorb_is_all_or_nothing():
    s = Session()
    s.absorb("EMAIL_1", {"EMAIL_1": "jane@example.com"})
    with pytest.raises(ValueError):
        s.absorb("SECRET_1 x", {"SECRET_1": KEY, "not-a-key": "v"})
    with pytest.raises(ValueError):
        s.absorb("SECRET_1", {"SECRET_1": ""})
    assert s.reverse_map == {"EMAIL_1": "jane@example.com"} and s.counters == {"EMAIL": 1}


def test_second_stage_verdicts_are_validated_too():
    def bad_second(output_prompt, verdict):
        return Verdict(Action.CENSOR, 1.0, SIG, verdict.policy_id, verdict.policy_version, output_prompt=None)

    with pytest.raises(EngineError):
        Engine(second_stage=bad_second).judge("hello", "aam.user")


# ---------------------------------------------------------------- Rust panics


def test_panics_cross_the_boundary_as_ordinary_exceptions():
    with pytest.raises(RuntimeError, match="^engine panicked$"):
        _engine._panic_for_tests(True)
    with pytest.raises(BaseException) as info:  # unguarded, PyO3 raises PanicException: not an Exception
        _engine._panic_for_tests(False)
    assert not isinstance(info.value, Exception)


@pytest.mark.parametrize("fail_mode", ["closed", "open"])
@pytest.mark.parametrize("caught", [True, False], ids=["guarded", "bare-PanicException"])
def test_engine_panic_gets_the_engine_error_reply(monkeypatch, capfd, caught, fail_mode):
    monkeypatch.setattr("archangel_aam.engine._engine.judge", lambda *a: _engine._panic_for_tests(caught))
    p = Pipeline(AamConfig(fail_mode=fail_mode))
    out = p.prepare_messages([{"role": "user", "content": f"hi {KEY}"}])
    assert out.rejection is not None and out.rejection.signals == ("engine.error",)
    assert out.rejection.text == (
        "Archangel Michael blocked this prompt. It never reached the model.\n"
        "Signals: engine.error\n"
        "Edit the prompt and try again."
    )
    err = capfd.readouterr().err
    assert "forced panic" not in err and KEY not in err  # the panic message never reaches stderr
