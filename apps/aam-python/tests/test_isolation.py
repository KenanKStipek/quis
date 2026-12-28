"""The tests never read the user's own configuration (2026-11-14): the LiteLLM and Open WebUI tests load
the default config file, and a user's may name a hosted gate, so with QUIS_API_KEY in the shell they could
send test prompts to it. conftest.py gives the session a scratch HOME and XDG_CONFIG_HOME, removes every QUIS_*
variable, points the user-database home at the scratch one, and refuses (and records) any open of the user's real
config directory; the session fails if one was attempted."""

from __future__ import annotations

import os
import pwd

import pytest

import conftest
from archangel_aam import config as config_module
from archangel_aam.config import default_config_path

# Paths as strings only: nothing here stats or opens the user's real directories.
REAL_HOME = os.path.abspath(pwd.getpwuid(os.geteuid()).pw_dir)
REAL_CONFIG = os.path.join(REAL_HOME, ".config", "quis")


def _under(path: str, root: str) -> bool:
    path, root = os.path.abspath(path), os.path.abspath(root)
    return path == root or path.startswith(root + os.sep)


def test_the_session_home_is_a_scratch_one():
    assert os.path.abspath(os.environ["HOME"]) != REAL_HOME
    assert not _under(os.environ["HOME"], os.path.join(REAL_HOME, ".config"))
    assert _under(os.environ.get("XDG_CONFIG_HOME", "/nowhere"), os.environ["HOME"])
    assert not [k for k in os.environ if k.startswith("QUIS_")]


def test_the_default_config_path_is_never_the_users():
    for env in (os.environ, {}, {"HOME": ""}):
        path = default_config_path(env)
        assert path is not None
        assert not _under(str(path), REAL_CONFIG), (env, path)
    assert os.path.abspath(config_module._system_home() or "/") != REAL_HOME


def test_the_users_config_directory_is_guarded():
    assert REAL_CONFIG in conftest.FORBIDDEN


def test_opening_a_guarded_path_is_refused_and_recorded(tmp_path, monkeypatch):
    """The guard itself, on a stand-in directory (never the real one)."""
    guarded = tmp_path / "guarded"
    guarded.mkdir()
    (guarded / "config.yaml").write_text("x: 1\n", encoding="utf-8")
    monkeypatch.setattr(conftest, "FORBIDDEN", [*conftest.FORBIDDEN, os.path.abspath(guarded)])
    before = len(conftest.VIOLATIONS)
    with pytest.raises(PermissionError):
        (guarded / "config.yaml").read_text(encoding="utf-8")
    assert len(conftest.VIOLATIONS) == before + 1
    del conftest.VIOLATIONS[before:]  # this one was on purpose
    assert (tmp_path / "other.txt").write_text("fine", encoding="utf-8") == 4
