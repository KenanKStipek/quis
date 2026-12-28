"""The guardrail runs with one LiteLLM, the version its hooks were verified against. LiteLLM 1.115.1 gives its logging
callbacks (Langfuse and the like) the answer after the guardrail has put the real values back into it: with it, three tests
of `test_litellm_e2e.py` fail (`test_canary_reaches_no_log_line_and_no_logging_callback` and both
`test_anthropic_messages_route`). Raise the version only with those green."""

from __future__ import annotations

import re
from importlib.metadata import version
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def test_only_the_verified_litellm_may_be_installed():
    pyproject = (HERE / "pyproject.toml").read_text(encoding="utf-8")
    asked = re.findall(r'"litellm(?:\[proxy\])?([=<>~!][^"]*)"', pyproject)
    assert len(asked) == 2, "the extra a user installs, and the version tested here"
    assert asked == ["==" + version("litellm")] * 2, "the end-to-end tests ran with another version"
    # The image of a container deployment has the same.
    dockerfile = (HERE / "integrations" / "litellm" / "Dockerfile").read_text(encoding="utf-8")
    assert f"litellm:v{version('litellm')}@sha256:" in dockerfile
