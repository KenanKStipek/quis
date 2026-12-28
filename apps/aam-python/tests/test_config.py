from __future__ import annotations

import dataclasses
import json
import os
import pickle

import pytest

import archangel_aam.config as config_module
from archangel_aam import ConfigError, load_config
from conftest import CONFORMANCE, load_vectors

YAML = """
policies: { user: default, document: aam.document }
judge_system: true
fail_mode: open
custom_terms:
  - { value: "Project Falcon", category: CODENAME }
  - { value: "Acme Corp", category: ORG }
remote: { url: null, api_key_env: QUIS_API_KEY }
"""


def test_defaults_when_no_file(tmp_path):
    cfg = load_config(env={"HOME": str(tmp_path), "QUIS_CONFIG": ""}, path=None)
    assert (cfg.policy_user, cfg.policy_document, cfg.fail_mode) == ("aam.user", "aam.document", "closed")
    assert cfg.judge_system is False and cfg.custom_terms == () and cfg.remote.url is None


def test_file_env_and_flags_precedence(tmp_path):
    f = tmp_path / "config.yaml"
    f.write_text(YAML)
    cfg = load_config(f, env={})
    assert cfg.policy_user == "default" and cfg.fail_mode == "open" and cfg.judge_system is True
    assert cfg.terms == (("Project Falcon", "CODENAME"), ("Acme Corp", "ORG"))
    env = load_config(f, env={"QUIS_FAIL_MODE": "closed", "QUIS_POLICY_USER": "aam.user", "QUIS_JUDGE_SYSTEM": "false"})
    assert env.fail_mode == "closed" and env.policy_user == "aam.user" and env.judge_system is False
    flags = load_config(f, env={"QUIS_FAIL_MODE": "closed"}, overrides={"fail_mode": "open"})
    assert flags.fail_mode == "open"


def test_remote_is_off_unless_url_set(tmp_path):
    assert load_config(env={"HOME": str(tmp_path)}).remote.url is None
    # An empty QUIS_REMOTE_URL is unset, as in Rust and TS.
    assert load_config(env={"HOME": str(tmp_path), "QUIS_REMOTE_URL": ""}).remote.url is None


REMOTE_RULE = ("must be an https:// URL (http:// only to this machine) with a host and no user name, password, query "
               "or fragment")


def test_a_set_remote_url_turns_hybrid_mode_on_wherever_it_comes_from(tmp_path):
    """Hybrid mode (§1): remote.url from the file, QUIS_REMOTE_URL or the flags layer, with the defaults of the other
    remote keys; the key comes from the variable remote.api_key_env names, in the environment the loader is given."""
    f = tmp_path / "c.yaml"
    f.write_text("remote:\n  url: https://CANARY.example\n")
    for kwargs in [
        {"path": f, "env": {"QUIS_API_KEY": "qk-canary-key"}},
        {"env": {"HOME": str(tmp_path), "QUIS_REMOTE_URL": "https://CANARY.example", "QUIS_API_KEY": "qk-canary-key"}},
        {"env": {"HOME": str(tmp_path), "QUIS_API_KEY": " qk-canary-key "},
         "overrides": {"remote": {"url": "https://CANARY.example"}}},
    ]:
        cfg = load_config(**kwargs)
        assert (cfg.remote.url, cfg.remote.timeout_ms, cfg.remote.sync) == ("https://CANARY.example", 5000, True)
        assert cfg.remote.api_key is not None and cfg.remote.api_key.reveal() == "qk-canary-key"
        assert "qk-canary-key" not in repr(cfg)  # never shown
    named = load_config(f, env={"QUIS_REMOTE_API_KEY_ENV": "MY_GATE_KEY", "MY_GATE_KEY": "qk-other",
                                "QUIS_API_KEY": "qk-canary-key"})
    assert named.remote.api_key_env == "MY_GATE_KEY"
    assert named.remote.api_key is not None and named.remote.api_key.reveal() == "qk-other"
    # The key is never data a config dump returns: not in asdict, not pickled.
    assert "qk-other" not in repr(dataclasses.asdict(named))
    with pytest.raises(TypeError):
        pickle.dumps(named)
    assert load_config(f, env={}).remote.api_key is None  # hybrid.attach refuses to start without one
    # Without a URL the key is not read at all.
    assert load_config(env={"HOME": str(tmp_path), "QUIS_API_KEY": "qk-canary-key"}).remote.api_key is None


def test_a_bad_remote_url_is_a_problem_that_names_where_it_was_set_never_the_url(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("remote:\n  url: http://CANARY.example\n")
    for kwargs, where in [
        ({"path": f, "env": {}}, "remote.url"),
        ({"env": {"HOME": str(tmp_path), "QUIS_REMOTE_URL": "http://CANARY.example"}}, "QUIS_REMOTE_URL"),
        ({"env": {"HOME": str(tmp_path)}, "overrides": {"remote": {"url": "http://CANARY.example"}}}, "remote.url"),
    ]:
        with pytest.raises(ConfigError) as info:
            load_config(**kwargs)
        assert info.value.problems == (f"{where} {REMOTE_RULE}",), info.value.problems


@pytest.mark.parametrize(
    "body",
    ["fail_mode: maybe", "nope: 1", "custom_terms: [{value: x}]", "custom_terms: [{value: x, category: lower}]", "policies: 3"],
)
def test_invalid_config_is_rejected(tmp_path, body):
    f = tmp_path / "c.yaml"
    f.write_text(body)
    with pytest.raises(ConfigError):
        load_config(f, env={})


def test_missing_explicit_path_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.yaml", env={})


def _unreadable(path, how: str) -> None:
    """Make `path` a config file that exists but cannot be read: mode 000, or a directory standing at the path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if how == "directory":
        path.mkdir()
    else:
        path.write_text("custom_terms:\n  - { value: Acme, category: ORG }\n")
        path.chmod(0)


unreadable = pytest.mark.parametrize("how", [
    pytest.param("mode_000", marks=pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")),
    "directory",
])


@unreadable
def test_an_unreadable_explicit_file_is_a_config_problem(tmp_path, how):
    """As in Rust and TypeScript: a file that cannot be read is a ConfigError (so every caller's config.invalid
    path runs), never a raw OSError, and the problem names neither the path nor the user."""
    f = tmp_path / "c.yaml"
    _unreadable(f, how)
    for kwargs in ({"path": f, "env": {}}, {"env": {"QUIS_CONFIG": str(f)}}):
        with pytest.raises(ConfigError) as info:
            load_config(**kwargs)
        assert info.value.problems[0].startswith("the config file cannot be read ("), info.value.problems
        assert str(tmp_path) not in str(info.value) and info.value.__cause__ is None


@unreadable
def test_an_unreadable_default_file_is_a_config_problem_not_defaults(tmp_path, how):
    """§7: a missing default file means defaults; an unreadable one is a problem (it would drop the custom terms)."""
    _unreadable(tmp_path / ".config" / "quis" / "config.yaml", how)
    with pytest.raises(ConfigError) as info:
        load_config(env={"HOME": str(tmp_path)})
    assert info.value.problems[0].startswith("the config file cannot be read ("), info.value.problems
    assert str(tmp_path) not in str(info.value)


def test_a_default_location_that_cannot_be_checked_is_a_config_problem(tmp_path):
    """Only "no such file" means missing: a default path under a regular file (ENOTDIR) is a problem, as in Rust."""
    (tmp_path / ".config").write_text("")
    with pytest.raises(ConfigError) as info:
        load_config(env={"HOME": str(tmp_path)})
    assert str(tmp_path) not in str(info.value)


def test_a_config_file_that_is_not_utf8_is_a_config_problem(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_bytes(b"custom_terms:\n  - { value: \xff\xfeCANARY, category: ORG }\n")
    with pytest.raises(ConfigError) as info:
        load_config(f, env={})
    assert "CANARY" not in str(info.value) and str(tmp_path) not in str(info.value)


@pytest.mark.parametrize("body", ["custom_terms: [ {value: x, \n", "- just a list\n", None])
def test_file_problems_never_name_the_path(tmp_path, body):
    """A config.invalid reply can reach every API caller (LiteLLM), and the path can carry the server's user name:
    no file problem names it (None: an explicit path that does not exist)."""
    f = tmp_path / "CANARY-user" / "c.yaml"
    f.parent.mkdir()
    if body is not None:
        f.write_text(body)
    with pytest.raises(ConfigError) as info:
        load_config(f, env={})
    assert "CANARY" not in str(info.value) and "c.yaml" not in str(info.value), info.value.problems


def test_yaml_errors_do_not_quote_the_file(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("custom_terms: [ {value: sk-test-CANARY-xyz, \n")
    with pytest.raises(ConfigError) as info:
        load_config(f, env={})
    assert "CANARY" not in str(info.value) and info.value.__cause__ is None


def test_repr_hides_custom_term_values(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text(YAML)
    assert "Falcon" not in repr(load_config(f, env={}))


@pytest.mark.parametrize("category", ["ÉCOLE", "CODE-NAME", "codename", "1ABC", "_X", "A B", "Ａ", "X\nY"])
def test_custom_term_categories_must_make_valid_placeholders(category):
    """A category becomes the placeholder prefix (§4.1: ^[A-Z][A-Z0-9_]*_[1-9][0-9]*$)."""
    with pytest.raises(ConfigError):
        load_config(env={}, overrides={"custom_terms": [{"value": "Project Falcon", "category": category}]})


@pytest.mark.parametrize("terms", [
    [{"value": "CANARY-term", "category": "C" * 257}],
    {"default": [{"value": "CANARY-term", "category": "C" * 257}]},
    {"s": [{"value": "CANARY-term", "category": "C" * 257}]},
])
def test_custom_term_categories_are_at_most_256_bytes_in_every_form(terms):
    """gate-core's limit (MAX_CUSTOM_TERM_BYTES): a longer category's names could not be told from a planted word,
    which the session ignores past it."""
    with pytest.raises(ConfigError) as caught:
        load_config(env={}, overrides={"custom_terms": terms})
    assert "is over 256 bytes" in str(caught.value) and "CANARY-term" not in str(caught.value)
    assert load_config(env={}, overrides={"custom_terms": [{"value": "x", "category": "C" * 256}]}).custom_terms


@pytest.mark.parametrize("category", ["CODENAME", "API_KEY", "ORG2", "A"])
def test_custom_term_categories_accepted(category):
    cfg = load_config(env={}, overrides={"custom_terms": [{"value": "Project Falcon", "category": category}]})
    assert cfg.custom_terms[0].category == category


def test_all_problems_are_listed_and_no_value_or_key_is_echoed(tmp_path):
    """§6 config.invalid: list the problems, never echo a custom-term value or a key the user wrote."""
    path = tmp_path / "config.yaml"
    path.write_text(
        "Project Falcon: CODENAME\n"          # a custom term written as a key by mistake
        "fail_mode: sometimes\n"
        "judge_system: maybe\n"
        "custom_terms:\n"
        "  - { value: 'Acme Corp', category: org }\n"
        "  - { value: '', category: ORG }\n"
        "  - 'Initech'\n"
    )
    with pytest.raises(ConfigError) as info:
        load_config(path, env={"QUIS_FAIL_MODE": "never"})
    problems = info.value.problems
    text = str(info.value)
    assert len(problems) >= 6, problems
    for leaked in ("Project Falcon", "Acme Corp", "Initech", "sometimes", "maybe", "never", "org"):
        assert leaked not in text, leaked
    assert "unknown config keys (1)" in text and "custom_terms[0].category" in text and "fail_mode" in text


@pytest.mark.parametrize("case", load_vectors("config_file.json"), ids=lambda c: c["name"])
def test_file_booleans_follow_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json: a boolean in the config file is a YAML boolean, for every boolean key."""
    f = tmp_path / "c.yaml"
    f.write_text(f"judge_system: {case['yaml']}\nnames: {case['yaml']}\nrestore:\n  taint: {case['yaml']}\n")
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as err:
            load_config(f, env={})
        assert len(err.value.problems) == 3, err.value.problems  # every boolean key is reported
        assert not any("CANARY" in p for p in err.value.problems)
    else:
        cfg = load_config(f, env={})
        assert (cfg.judge_system, cfg.names, cfg.restore_taint) == (case["expected"],) * 3


def test_yaml_1_2_a_custom_term_written_no_stays_the_string_no(tmp_path):
    """YAML 1.2, as Rust and TypeScript read it: unquoted no/yes/on/off are strings, so `value: no` is the term "no"
    (PyYAML's YAML 1.1 resolver made it False). Only true/false are booleans."""
    f = tmp_path / "c.yaml"
    f.write_text("custom_terms:\n  - { value: no, category: CODENAME }\n  - { value: On, category: CODENAME }\n")
    cfg = load_config(f, env={})
    assert [t.value for t in cfg.custom_terms] == ["no", "On"]


def _config_vectors(section: str) -> list[dict]:
    return json.loads((CONFORMANCE / "config_file.json").read_text(encoding="utf-8"))[section]


# The legacy vectors that pin the refusal of a set remote URL: hybrid.json supersedes them (hybrid mode is built), so
# they are skipped, as the Rust harness does.
SUPERSEDED = frozenset(json.loads((CONFORMANCE / "hybrid.json").read_text(encoding="utf-8"))["supersedes"])


def _unless_superseded(file: str, section: str, cases: list[dict]) -> list:
    return [pytest.param(c, marks=pytest.mark.skip(reason="superseded by hybrid.json"))
            if f"{file}#{section}/{c['name']}" in SUPERSEDED else c for c in cases]


def test_the_top_level_keys_are_the_shared_vectors():
    """config_file.json `top_level_keys`: this port reads exactly the shared keys (quis's own are unknown here), so the
    readers, the menu-bar app's included, can't drift (2026-11-16)."""
    from archangel_aam.config import FILE_KEYS
    assert sorted(FILE_KEYS) == sorted(json.loads((CONFORMANCE / "config_file.json").read_text())["top_level_keys"]["shared"])


@pytest.mark.parametrize("case", _config_vectors("string_cases"), ids=lambda c: c["name"])
def test_file_strings_follow_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json string_cases: YAML 1.2 core semantics for a string key."""
    f = tmp_path / "c.yaml"
    f.write_text(f"custom_terms:\n  - value: {case['yaml']}\n    category: CODENAME\n")
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as err:
            load_config(f, env={})
        assert any("custom_terms[0].value" in p for p in err.value.problems), err.value.problems
    else:
        assert [t.value for t in load_config(f, env={}).custom_terms] == [case["expected"]]


@pytest.mark.parametrize("case", _unless_superseded("config_file.json", "file_cases", _config_vectors("file_cases")),
                         ids=lambda c: c["name"])
def test_file_shapes_follow_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json file_cases: whole files, ok or error."""
    f = tmp_path / "c.yaml"
    f.write_text(case["file"])
    if case["expected"] == "error":
        with pytest.raises(ConfigError):
            load_config(f, env={})
    else:
        load_config(f, env={})


@pytest.mark.parametrize("case", _config_vectors("judgment_memory_cases"), ids=lambda c: c["name"])
def test_judgment_memory_settings_follow_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json judgment_memory_cases: parsed and refused as in quis and TypeScript, before
    this package's store exists."""
    f = tmp_path / "c.yaml"
    f.write_text(case["file"])
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as info:
            load_config(f, env={})
        assert "CANARY" not in str(info.value)
    else:
        m = load_config(f, env={}).judgment_memory
        assert {"enabled": m.enabled, "dir": m.dir, "ttl_days": m.ttl_days, "max_bytes": m.max_bytes} == case["expected"]


@pytest.mark.parametrize("case", _config_vectors("activity_cases"), ids=lambda c: c["name"])
def test_activity_follows_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json activity_cases: parsed and refused as in quis and TypeScript."""
    f = tmp_path / "c.yaml"
    f.write_text(case["file"])
    if case["expected"] == "error":
        with pytest.raises(ConfigError):
            load_config(f, env={})
    else:
        assert {"local": load_config(f, env={}).activity_local} == case["expected"]


@pytest.mark.parametrize("case", _config_vectors("egress_guard_cases"), ids=lambda c: c["name"])
def test_egress_guard_follows_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json egress_guard_cases: parsed and refused as in quis and TypeScript."""
    f = tmp_path / "c.yaml"
    f.write_text(case["file"])
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as info:
            load_config(f, env={})
        assert len(info.value.problems) == 1 and "CANARY" not in info.value.problems[0], info.value.problems
        assert case["name"] == "a_key_appears_once" or "egress_guard" in info.value.problems[0]
    else:
        assert load_config(f, env={}).egress_guard == case["expected"]


@pytest.mark.parametrize("case", _config_vectors("term_set_cases"), ids=lambda c: c["name"])
def test_named_term_sets_follow_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json term_set_cases: named sets parsed and checked, `default` applied, the warning."""
    f = tmp_path / "c.yaml"
    f.write_text(case["file"])
    if case["expected"] == "error":
        with pytest.raises(ConfigError):
            load_config(f, env={})
        return
    cfg = load_config(f, env={})
    want = case["expected"]
    assert [[t.value, t.category] for t in cfg.custom_terms] == want["custom_terms"]
    assert len(cfg.named_term_sets) == want["named_sets"]
    assert sum(len(terms) for _, terms in cfg.named_term_sets) == want["named_terms"]
    assert list(cfg.warnings) == want["warnings"]


@pytest.mark.parametrize("case", _config_vectors("term_length_cases"), ids=lambda c: c["name"])
def test_term_lengths_follow_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_file.json term_length_cases: a term over 1,024 bytes once NFKC-normalised is refused with
    the problem every port gives, word for word."""
    f = tmp_path / "c.yaml"
    f.write_text(case["file"], encoding="utf-8")
    if case["expected"] == "ok":
        load_config(f, env={})
        return
    with pytest.raises(ConfigError) as info:
        load_config(f, env={})
    assert info.value.problems == (case["expected"]["problem"],)


def test_has_the_term_length_cases():
    assert len(_config_vectors("term_length_cases")) >= 9


def _env_vectors(section: str) -> list[dict]:
    return json.loads((CONFORMANCE / "config_env.json").read_text(encoding="utf-8"))[section]


@pytest.mark.parametrize("case", _env_vectors("path_cases"), ids=lambda c: c["name"])
def test_config_path_follows_the_shared_vectors(tmp_path, monkeypatch, case):
    """conformance/aam/config_env.json path_cases: which config file is read, as in Rust and TypeScript. The
    user-database lookup is stubbed (no case reads the real home)."""
    system_home = case.get("system_home")
    monkeypatch.setattr(config_module, "_system_home",
                        lambda: None if system_home is None else system_home.replace("{T}", str(tmp_path)))
    body = json.loads((CONFORMANCE / "config_env.json").read_text(encoding="utf-8"))
    for rel, label in body["path_files"].items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(f"custom_terms:\n  - {{ value: Acme, category: {label} }}\n")
    for rel in body["path_dirs"]:
        (tmp_path / rel).mkdir()
    for rel, target in body["path_links"].items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).symlink_to(target)
    env = {k: v.replace("{T}", str(tmp_path)) for k, v in case["env"].items()}
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as info:
            load_config(env=env)
        if "problem" in case:
            assert info.value.problems == (case["problem"],)
    else:
        categories = [t.category for t in load_config(env=env).custom_terms]
        assert categories == ([] if case["expected"] == "none" else [case["expected"]])


def test_quis_config_is_used_as_written_without_tilde_expansion(tmp_path, monkeypatch):
    """As in Rust and TypeScript, QUIS_CONFIG=~/c.yaml names the relative path `~/c.yaml`, not the home file."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)  # the relative `~/c.yaml` names nothing here
    (tmp_path / "c.yaml").write_text("custom_terms:\n  - { value: Acme, category: ORG }\n")
    with pytest.raises(ConfigError):
        load_config(env={"HOME": str(tmp_path), "QUIS_CONFIG": "~/c.yaml"})


@pytest.mark.parametrize(
    ("body", "problem"),
    [
        ("policies:\n  CANARY_documnet: aam.document\n", "unknown policies keys (1); allowed: user, document"),
        ("remote:\n  CANARY_urll: null\n", "unknown remote keys (1); allowed: url, api_key_env, timeout_ms, sync"),
        ("custom_terms:\n  - { value: Acme, category: ORG, CANARY_extra: 1 }\n",
         "unknown custom_terms[0] keys (1); allowed: value, category"),
    ],
)
def test_unknown_nested_keys_are_problems_that_never_name_the_key(tmp_path, body, problem):
    """As in Rust and TypeScript, an unknown key at any level is a problem — a misspelt key never falls back to its
    default — named by count, never by the key the user wrote (it may be a custom term)."""
    f = tmp_path / "c.yaml"
    f.write_text(body)
    with pytest.raises(ConfigError) as info:
        load_config(f, env={})
    assert problem in info.value.problems and "CANARY" not in str(info.value)


def _setting(cfg, key: str):
    """A §7 key, dotted, of a resolved config."""
    return {
        "policies.user": cfg.policy_user, "policies.document": cfg.policy_document, "judge_system": cfg.judge_system,
        "judge_tools": cfg.judge_tools, "fail_mode": cfg.fail_mode, "names": cfg.names,
        "restore.tool_calls": cfg.restore_tool_calls, "restore.taint": cfg.restore_taint, "egress_guard": cfg.egress_guard,
        "remote.url": cfg.remote.url,
        "remote.api_key_env": cfg.remote.api_key_env, "remote.timeout_ms": cfg.remote.timeout_ms,
        "remote.sync": cfg.remote.sync, "judgment_memory.enabled": cfg.judgment_memory.enabled,
        "judgment_memory.dir": cfg.judgment_memory.dir, "judgment_memory.ttl_days": cfg.judgment_memory.ttl_days,
        "judgment_memory.max_bytes": cfg.judgment_memory.max_bytes,
    }[key]


@pytest.mark.parametrize("case", _unless_superseded("config_env.json", "variable_cases", _env_vectors("variable_cases")),
                         ids=lambda c: c["name"])
def test_env_variables_follow_the_shared_vectors(tmp_path, case):
    """conformance/aam/config_env.json variable_cases: the environment layer, one schema in every implementation."""
    env = {"HOME": str(tmp_path), **case["env"]}
    if case["file"] is not None:
        (tmp_path / "c.yaml").write_text(json.dumps(case["file"]))
        env["QUIS_CONFIG"] = str(tmp_path / "c.yaml")
    if case["expected"] == "error":
        with pytest.raises(ConfigError) as info:
            load_config(env=env)
        if case["problem"] is None:  # a problem in the file, worded as this implementation words them
            assert len(info.value.problems) == 1 and "CANARY" not in info.value.problems[0], info.value.problems
        else:
            assert info.value.problems == (case["problem"],)
    else:
        cfg = load_config(env=env)
        assert {key: _setting(cfg, key) for key in case["expected"]} == case["expected"]


@pytest.mark.parametrize("old", ["QUIS_POLICIES_USER", "QUIS_POLICIES_DOCUMENT"])
def test_the_old_policy_variables_are_problems_that_name_the_new_ones(tmp_path, old):
    """Renamed to QUIS_POLICY_* (as in Rust and TS): a set old name is never silently ignored."""
    new = old.replace("POLICIES", "POLICY")
    with pytest.raises(ConfigError) as info:
        load_config(env={"HOME": str(tmp_path), old: "CANARY-policy"})
    assert info.value.problems == (f"{old} is no longer read; use {new}",)
    assert load_config(env={"HOME": str(tmp_path), old: ""}).policy_user == "aam.user"  # empty is unset


@pytest.mark.real_system_home
def test_the_system_home_is_the_passwd_entry_of_the_effective_user():
    import os
    import pwd

    assert config_module._system_home() == pwd.getpwuid(os.geteuid()).pw_dir


def test_no_default_location_is_said_once(tmp_path, monkeypatch, caplog):
    """HOME empty or unset and no user-database entry: no default file (defaults), said once at the start."""
    monkeypatch.setattr(config_module, "_system_home", lambda: None)
    monkeypatch.setattr(config_module, "_no_home_said", False)
    with caplog.at_level("WARNING", logger="archangel_aam"):
        assert load_config(env={}).custom_terms == ()
        assert load_config(env={"HOME": ""}).custom_terms == ()
    assert [r.getMessage() for r in caplog.records] == [
        ("no home directory (HOME is empty or unset, and the user database has none for this user), so no default "
         "config file is read; set QUIS_CONFIG or XDG_CONFIG_HOME")
    ]
