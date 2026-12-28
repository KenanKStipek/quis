from __future__ import annotations

import json
import os
import pwd
import sys
import tempfile
from pathlib import Path

import pytest

# ---------------------------------------------------------------- isolation from the user's own configuration
#
# 2026-11-14: the LiteLLM and Open WebUI tests load the default config file, which was the user's own
# (~/.config/quis/config.yaml); a user's may name a hosted gate, so with QUIS_API_KEY exported they could
# send test prompts to it. Before anything is imported or collected, the session gets a scratch HOME and
# XDG_CONFIG_HOME and loses every QUIS_* variable, and an audit hook refuses (PermissionError) and records any open of
# the user's real config directory; the session fails if one was attempted. Paths are compared as strings, so the
# real directory is never even looked at.

_REAL_HOME = os.path.abspath(pwd.getpwuid(os.geteuid()).pw_dir)
FORBIDDEN: list[str] = sorted({
    os.path.join(_REAL_HOME, ".config", "quis"),
    *([os.path.join(os.path.abspath(os.environ["HOME"]), ".config", "quis")] if os.environ.get("HOME") else []),
    *([os.path.join(os.path.abspath(os.environ["XDG_CONFIG_HOME"]), "quis")] if os.environ.get("XDG_CONFIG_HOME")
      else []),
})
VIOLATIONS: list[str] = []
SCRATCH_HOME = tempfile.mkdtemp(prefix="aam-tests-home-")
os.environ["HOME"] = SCRATCH_HOME
os.environ["XDG_CONFIG_HOME"] = os.path.join(SCRATCH_HOME, ".config")
for _name in [k for k in os.environ if k.startswith("QUIS_")]:
    del os.environ[_name]


def _guarded(path: object) -> bool:
    if isinstance(path, int):
        return False
    try:
        text = os.path.abspath(os.fsdecode(path))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    return any(text == root or text.startswith(root + os.sep) for root in FORBIDDEN)


def _audit(event: str, args: tuple) -> None:
    if event == "open" and args and _guarded(args[0]):
        VIOLATIONS.append(os.fsdecode(args[0]))
        raise PermissionError("a test tried to open the user's own quis configuration")


sys.addaudithook(_audit)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if VIOLATIONS:
        print(f"\nthe user's own quis configuration was opened (refused): {sorted(set(VIOLATIONS))}", file=sys.stderr)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "real_system_home: the user-database home is not replaced by the scratch one")


@pytest.fixture(autouse=True)
def _scratch_system_home(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty HOME falls back to the user database's home: the scratch one in tests (unless marked)."""
    if request.node.get_closest_marker("real_system_home") is None:
        from archangel_aam import config as config_module

        monkeypatch.setattr(config_module, "_system_home", lambda: SCRATCH_HOME)


from archangel_aam import Session


def _reverse_map(session: Session) -> dict[str, str]:
    """Test-only, read-only accessor: a copy of the session's private reverse map. The shipped `Session` has no
    `reverse_map`; tests that compare maps (conformance, differential, pipeline) read it here."""
    return dict(session._reverse_map)


Session.reverse_map = property(_reverse_map)  # type: ignore[attr-defined]

CONFORMANCE = Path(__file__).resolve().parents[3] / "conformance" / "aam"


def load_vectors(name: str) -> list[dict]:
    return json.loads((CONFORMANCE / name).read_text(encoding="utf-8"))["cases"]


@pytest.fixture
def vectors():
    return load_vectors
