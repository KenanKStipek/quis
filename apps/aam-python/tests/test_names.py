"""The `names` setting (docs/aam-plugin.md §7): personal names are an experimental opt-in, off by default.
Off changes nothing; on gives gate-core's measured behaviour (`signals.names: on`): PERSON placeholders
under `aam.user` and `aam.document`, restored in the reply."""

from __future__ import annotations

import pytest

from archangel_aam import AamConfig, Action, ConfigError, Pipeline, judge, load_config
from conftest import load_vectors

PROMPT = "Can you email Jennifer about the launch?"


def test_names_are_off_by_default(tmp_path):
    assert AamConfig().names is False
    assert load_config(env={"HOME": str(tmp_path)}).names is False
    for policy in ("aam.user", "aam.document"):
        v = judge(PROMPT, policy)
        assert v.output_prompt == PROMPT and v.obfuscation_map is None
        assert "sensitive.person" not in v.signal_names


def test_names_on_gives_person_placeholders():
    for policy in ("aam.user", "aam.document"):
        v = judge(PROMPT, policy, names=True)
        assert v.action is Action.OBFUSCATE
        assert v.output_prompt == "Can you email PERSON_1 about the launch?"
        assert v.obfuscation_map == {"PERSON_1": "Jennifer"}
        assert "sensitive.person" in v.signal_names


def test_names_round_trip_through_a_pipeline():
    off = Pipeline().prepare_text(PROMPT)
    assert off.payload == PROMPT
    on = Pipeline(AamConfig(names=True))
    sent = on.prepare_text(PROMPT)
    assert sent.payload == "Can you email PERSON_1 about the launch?"
    assert sent.restore.restore_text("Drafted a note to PERSON_1.") == "Drafted a note to Jennifer."
    assert on.stats.obfuscated["PERSON"] == 1


def test_names_from_file_env_and_flags(tmp_path):
    f = tmp_path / "config.yaml"
    f.write_text("names: true\n")
    assert load_config(f, env={}).names is True
    assert load_config(f, env={"QUIS_NAMES": "false"}).names is False
    assert load_config(f, env={"QUIS_NAMES": "false"}, overrides={"names": True}).names is True
    assert load_config(env={"HOME": str(tmp_path), "QUIS_NAMES": "yes"}).names is True
    f.write_text("names: sk-test-CANARY-names\n")
    with pytest.raises(ConfigError) as err:
        load_config(f, env={})
    assert "names" in str(err.value) and "CANARY" not in str(err.value)


@pytest.mark.parametrize("case", load_vectors("config_env.json"), ids=lambda c: c["name"])
def test_quis_names_parses_as_the_shared_vectors_say(tmp_path, case):
    """conformance/aam/config_env.json: QUIS_NAMES parses the same in every implementation."""
    env = {"HOME": str(tmp_path)}
    if case["file_names"] is not None:
        f = tmp_path / ".config" / "quis" / "config.yaml"
        f.parent.mkdir(parents=True)
        f.write_text(f"names: {'true' if case['file_names'] else 'false'}\n")
    if case["QUIS_NAMES"] is not None:
        env["QUIS_NAMES"] = case["QUIS_NAMES"]
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as err:
            load_config(env=env)
        assert len(err.value.problems) == 1 and "QUIS_NAMES" in err.value.problems[0], err.value.problems
        assert "CANARY" not in err.value.problems[0]  # the value is never quoted
    else:
        assert load_config(env=env).names is case["expected"]
