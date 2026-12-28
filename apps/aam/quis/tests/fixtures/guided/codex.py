"""A stand-in for Codex 0.148: `codex exec` sends its question to the `openai_base_url` of $CODEX_HOME/config.toml, as the real one
does, and a real quis proxy answers there. Without one it goes to FAKE_DIR/openai, where nobody checks it. `--version` writes into
CODEX_HOME, as the real one does."""

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

home = Path(os.environ.get("CODEX_HOME") or Path(os.environ["HOME"]) / ".codex")
(home / "tmp").mkdir(parents=True, exist_ok=True)
(home / "tmp/lock").write_text("")
# `-c key=value` before a command, as the real one takes it.
while sys.argv[1:2] == ["-c"]:
    del sys.argv[1:3]
version = Path(os.environ["FAKE_DIR"]) / "codex-version"
if sys.argv[1:] == ["--version"]:
    print("codex-cli " + (version.read_text().strip() if version.exists() else "0.148.0-alpha.21"))
elif sys.argv[1:2] == ["exec"]:
    config = (home / "config.toml").read_text() if (home / "config.toml").exists() else ""
    assert "[mcp_servers" not in config, "it would start a program"
    json.loads((home / "auth.json").read_text())["auth_mode"]
    (home / "sessions").mkdir(exist_ok=True)
    (home / "sessions/rollout.jsonl").write_text(sys.argv[-1])
    provider = re.search(r'^model_provider = "([^"]+)"', config, re.M)
    address = provider and re.search(r'^\[model_providers\.' + provider[1] + r'\]\n(?:.*\n)*?base_url = "([^"]+)"', config, re.M)
    if provider and provider[1] != "openai":
        (Path(os.environ["FAKE_DIR"]) / "their-model").write_text(sys.argv[-1])
        sys.exit(f"ERROR: it went to {address and address[1]}")
    found = re.search(r'^openai_base_url = "([^"]+)"', config, re.M)
    if not found:
        (Path(os.environ["FAKE_DIR"]) / "openai").write_text(sys.argv[-1])
        sys.exit("ERROR: it went to the model")
    body = json.dumps({"model": "m", "input": sys.argv[-1]}).encode()
    request = urllib.request.Request(found[1] + "/responses", body, {"content-type": "application/json", "session-id": "a-session"})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as answer:
            print(json.loads(answer.read())["output"][0]["content"][0]["text"])
    except (urllib.error.URLError, OSError) as e:
        sys.exit(f"ERROR: {e}")
else:
    sys.exit("unknown command")
