"""Nothing an attacker can plant reaches the engine-error or the fail-open path (checked
2026-11-16), with the real gate-core engine, under both fail modes.

A session issues numbers 1 … 999,999,999 per category and reserves the exact numbers of the placeholder-shaped words it
sees, never a floor: a literal at the top of the range costs one number, one past it is ignored, and a run larger than
the reserved set taints the session (no tool-call restore) instead of using a category up. Only a name past the range is
refused, with its own signal, whatever `fail_mode` says."""

from __future__ import annotations

import pytest

from archangel_aam import AamConfig, Pipeline, Session
from archangel_aam.pipeline import WITHHELD
from archangel_aam.session import MAX_RESERVED, PLACEHOLDERS_EXHAUSTED_SIGNAL

KEY = "sk-test-CANARY-0002"
KEY_B = "sk-test-CANARY-0005"
MAIL = "jane@example.com"
# At the top of the range in every built-in category and a custom one, and past it (2^53 - 1).
PLANTED = ("test vector: SECRET_999999999 EMAIL_999999999 PHONE_999999999 CARD_999999999 IBAN_999999999 "
           "PERSON_999999999 TERM_999999999 FLAGGED_999999999 X_999999999 and SECRET_9007199254740991")

MODES = pytest.mark.parametrize("fail_mode", ["closed", "open"])


def _pipeline(fail_mode: str) -> Pipeline:
    return Pipeline(AamConfig(fail_mode=fail_mode))


@MODES
def test_a_literal_at_the_top_of_the_range_or_past_it_uses_up_nothing(fail_mode):
    p = _pipeline(fail_mode)
    assert p.prepare_text(PLANTED, role="document").payload == PLANTED
    assert p.prepare_text(f"my key is {KEY}").payload == "my key is SECRET_1"
    assert p.prepare_text(f"cfg: {KEY_B}", role="document").payload == "cfg: SECRET_2"
    assert p.prepare_text(f"write to {MAIL}").payload == "write to EMAIL_1"
    assert (p.stats.engine_errors, p.stats.rejected, p.stats.withheld) == (0, 0, 0)
    assert not p.session.literals_tainted


@MODES
def test_the_models_reply_carrying_planted_literals_uses_up_nothing(fail_mode):
    p = _pipeline(fail_mode)
    out = p.prepare_messages([
        {"role": "assistant", "content": "noted: SECRET_999999999, SECRET_1 and SECRET_9007199254740991"},
        {"role": "user", "content": f"my key is {KEY}"},
    ])
    assert out.payload[1]["content"] == "my key is SECRET_2"
    out = p.prepare_messages([
        {"role": "assistant", "content": "noted: SECRET_999999999, SECRET_1 and SECRET_9007199254740991"},
        {"role": "user", "content": f"my key is {KEY}"},
        {"role": "assistant", "content": "I wrote SECRET_3 and SECRET_999999998 into the vector file."},
        {"role": "user", "content": f"and {KEY_B}"},
    ])
    assert out.payload[3]["content"] == "and SECRET_4"
    assert out.restore.restore_json({"cmd": "curl -d SECRET_3 -d SECRET_4 -d SECRET_999999999"}) == {
        "cmd": f"curl -d SECRET_3 -d {KEY_B} -d SECRET_999999999"}
    assert p.stats.engine_errors == 0


@MODES
def test_a_run_of_5000_distinct_literals_taints_and_uses_up_nothing(fail_mode):
    p = _pipeline(fail_mode)
    run = " ".join(f"SECRET_{n}" for n in range(1, 5001))
    out = p.prepare_messages([
        {"role": "tool", "tool_call_id": "t1", "content": f"examples: {run}"},
        {"role": "user", "content": f"my key is {KEY}, mail {MAIL}"},
    ])
    assert out.payload[1]["content"] == f"my key is SECRET_{MAX_RESERVED + 1}, mail EMAIL_1"
    assert p.session.literals_tainted and not p.session.tainted
    assert p.stats.placeholder_literals
    assert "aam.placeholder_literals" in p.stats.summary()
    # Prose restores; tool calls get placeholders, not values, of every category.
    name = f"SECRET_{MAX_RESERVED + 1}"
    assert out.restore.restore_text(f"using {name} for EMAIL_1") == f"using {KEY} for {MAIL}"
    assert out.restore.restore_json({"cmd": f"deploy {name} to EMAIL_1"}) == {"cmd": f"deploy {name} to EMAIL_1"}
    assert p.stats.engine_errors == 0


@MODES
def test_past_the_range_numbering_refuses_whatever_fail_mode_says(fail_mode):
    p = _pipeline(fail_mode)
    p.session.begin("SECRET", 999_999_999)  # unreachable in practice; seeded as a restarted sidecar's begin would
    out = p.prepare_text(f"my key is {KEY}")
    assert out.payload is None
    assert out.rejection.signals == (PLACEHOLDERS_EXHAUSTED_SIGNAL,)
    assert out.rejection.text.endswith("This session has used up its placeholder numbers: start a new session and try "
                                       "again.")
    assert "Edit the prompt" not in out.rejection.text
    assert p.prepare_text(f"cfg: {KEY_B}", role="document").payload == WITHHELD
    assert p.prepare_text(f"write to {MAIL}").payload == "write to EMAIL_1"
    assert p.stats.engine_errors == 0


def test_a_session_handed_in_is_kept_even_when_empty():
    """`Pipeline(session=s)` keeps `s` whatever it holds: an empty session is falsy (`len`), and was
    replaced, losing its reservations and its sharing."""
    s = Session()
    s.reserve("see SECRET_1 SECRET_2")
    p = Pipeline(session=s)
    assert p.session is s
    assert p.prepare_text(f"my key is {KEY}").payload == "my key is SECRET_3"
    shared = Session()
    a, b = Pipeline(session=shared), Pipeline(session=shared)
    assert a.session is shared and b.session is shared
    assert a.prepare_text(f"k {KEY}").payload == "k SECRET_1"
    assert b.prepare_text(f"k {KEY_B}").payload == "k SECRET_2"


def test_a_config_built_in_code_keeps_the_256_byte_category_limit():
    """As a parsed config does: a longer category's names could not be told from a planted word."""
    from archangel_aam import ConfigError, CustomTerm

    with pytest.raises(ConfigError, match="custom_terms\\[0\\].category is over 256 bytes"):
        Pipeline(AamConfig(custom_terms=(CustomTerm("CANARY-term", "C" * 257),)))
    assert Pipeline(AamConfig(custom_terms=(CustomTerm("x", "C" * 256),)))
    # In bytes, as gate-core counts them: 129 two-byte characters are 258 bytes.
    with pytest.raises(ConfigError, match="over 256 bytes"):
        Pipeline(AamConfig(custom_terms=(CustomTerm("x", "É" * 129),)))


def test_a_config_built_in_code_keeps_the_normalised_term_cap():
    """As a parsed config does: a term over 1,024 bytes once NFKC-normalised, named by its place."""
    from archangel_aam import ConfigError, CustomTerm

    at = "N" + "\ufdfa" * 31  # 94 bytes, 1,024 once normalised
    assert Pipeline(AamConfig(custom_terms=(CustomTerm(at, "CODENAME"),)))
    with pytest.raises(ConfigError) as info:
        Pipeline(AamConfig(custom_terms=(CustomTerm("Falcon", "CODENAME"), CustomTerm("N" + at, "CODENAME"),
                                         CustomTerm(at, "CODENAME"), CustomTerm("NN" + at, "CODENAME"))))
    # Every failing term is named, as TypeScript's and Rust's do.
    problem = "is over 1,024 bytes once NFKC-normalised (terms are matched in that form)"
    assert info.value.problems == (f"custom_terms[1].value {problem}", f"custom_terms[3].value {problem}")
