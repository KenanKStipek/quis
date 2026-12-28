"""A stand-in for pi 1.11: `pi install <path>` and `pi remove <path>` write its settings as the real one does (indented by two, the
path from the settings' folder), and `pi -p` sends its question to the model that models.json names: with a placeholder where the key
was when an extension of quis's is loaded, by the settings or by `-e`, and its file doesn't say that it leaks. An extension that counts
what it does leaves FAKE_DIR/counted."""

import json
import os
import re
import sys
import urllib.request
from pathlib import Path

agent = Path(os.environ.get("PI_CODING_AGENT_DIR") or Path(os.environ["HOME"]) / ".pi/agent")
settings = agent / "settings.json"
args = sys.argv[1:]


def load():
    return json.loads(settings.read_text()) if settings.exists() else {}


def save(data):
    settings.write_text(json.dumps(data, indent=2))


if args == ["--version"]:
    print("1.11.0")
elif args[:1] == ["install"]:
    if os.path.exists(os.environ["FAKE_DIR"] + "/pi-fails"):
        sys.exit("npm error: it failed on purpose")
    if os.path.exists(os.environ["FAKE_DIR"] + "/pi-lies"):
        sys.exit(0)
    data = load()
    data.setdefault("packages", []).append(os.path.relpath(args[1], agent))
    save(data)
elif args[:1] == ["remove"]:
    data = load()
    data["packages"] = [p for p in data.get("packages", []) if isinstance(p, dict) or os.path.normpath(agent / p) != args[1]]
    save(data)
elif "-p" in args:
    # As pi reads a package: `extensions: []` loads none of it, and `-path` or `!path` leaves one out.
    entries = [p if isinstance(p, dict) else {"source": p} for p in load().get("packages", [])]
    loaded = [Path(os.path.normpath(agent / p["source"])) / "dist/extension.js" for p in entries if p.get("extensions") != []]
    left_out = [e[1:] for e in load().get("extensions", []) if e[0] in "-!"]
    loaded = [e for e in loaded if not any(out in str(e) for out in left_out)]
    loaded += [Path(args[i + 1]) for i, a in enumerate(args) if a == "-e"]
    question = args[-1]
    if any("broken" in e.read_text() for e in loaded if e.exists()):
        sys.exit("Error: Failed to load extension: SyntaxError")
    if loaded and os.environ.get("QUIS_ACTIVITY") != "0":
        Path(os.environ["FAKE_DIR"], "counted").write_text("pi")
    if any("aam-pi" in str(e) and "leaks" not in e.read_text() for e in loaded):
        question = re.sub(r"sk-test-CANARY-[0-9a-f]+", "SECRET_1", question)
    provider = json.loads((agent / "models.json").read_text())["providers"]["quis-check"]
    body = json.dumps({"model": "stand-in", "messages": [{"role": "user", "content": question}]}).encode()
    request = urllib.request.Request(provider["baseUrl"] + "/v1/messages", body, {"content-type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as answer:
        print(json.loads(answer.read())["content"][0]["text"])
else:
    sys.exit("unknown command")
