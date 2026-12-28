"""A stand-in for Claude Code 2.1.356 as setup meets it: `claude plugin …`, which keeps its state in the login's own files as
the real one does (settings.json rewritten with `env` first, installed_plugins.json, known_marketplaces.json, a copy of the plugin
in plugins/cache, `declinedPlugins` in .claude.json after an uninstall), and `claude -p`, which sends its question to
ANTHROPIC_BASE_URL: with a placeholder where the key was when the login has the plugin on and the plugin finds a quis.

FAKE_DIR holds switches: `version`; `fail` (a plugin command that fails); `hang` (one that waits; `asked`: a question that was sent, and nothing ends); `leaks` (a plugin version that
replaces nothing); `mute` (it ends before it asks); `breaks` (it does so when it loads the plugin); `refuses` (quis's hook stops every question). The plugin's hook for a prompt runs
the real quis, which counts what it does unless it is told not to, and the one for the session's start, which says whether it stands
aside: then nothing is replaced. `pauses`: quis is paused as the session starts. `early`: it asks this address for something else, and ends."""

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path

FAKE = Path(os.environ["FAKE_DIR"])
PLUGIN, MARKET = "quis@archangel-michael", "archangel-michael"
home = Path(os.environ["HOME"])
config = Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude")
state = config / ".claude.json" if os.environ.get("CLAUDE_CONFIG_DIR") else home / ".claude.json"
args = sys.argv[1:]
# Without its plugins and hooks, as the real one's --bare and CLAUDE_CODE_SIMPLE.
bare = "--bare" in args
args = [a for a in args if a != "--bare"]
# Options may stand before it.
args = ["-p", *(a for a in args if a != "-p")] if "-p" in args else args


def switch(name):
    f = FAKE / name
    return f.read_text().strip() if f.exists() else ""


def load(path, empty):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return empty
    except ValueError:
        sys.exit(f"Invalid JSON syntax in settings file at {path}")


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else None
    if mode is not None and not mode & 0o200:
        path.chmod(mode | 0o200)
    path.write_text(json.dumps(data, indent=2))
    if mode is not None:
        path.chmod(mode)


SETTINGS, INSTALLED, KNOWN = config / "settings.json", config / "plugins/installed_plugins.json", config / "plugins/known_marketplaces.json"


def settings_edit(edit):
    data = load(SETTINGS, {})
    edit(data)
    save(SETTINGS, {k: data[k] for k in sorted(data, key=lambda k: k != "env")})


def done():
    print(json.dumps({"outcome": "ok"}))
    sys.exit(0)


def plugin():
    entries = load(INSTALLED, {"plugins": {}})["plugins"].get(PLUGIN)
    return entries[0] if entries else None


if args == ["--version"]:
    if switch("hang") == "version":
        (FAKE / "hanging").write_text(str(os.getpid()))
        time.sleep(60)
    print((switch("version") or "2.1.356") + " (Claude Code)")
elif args[:1] == ["plugin"]:
    config.mkdir(parents=True, exist_ok=True)
    load(SETTINGS, {})
    verb = " ".join(a for a in args[1:3] if not a.startswith("-") and "/" not in a and "@" not in a)
    if switch("fail") == verb:
        sys.exit(f"{verb} failed on purpose")
    if switch("hang") == verb:
        (FAKE / "hanging").write_text(str(os.getpid()))
        time.sleep(60)
    if verb == "marketplace list":
        print(json.dumps([{"name": n, "source": m["source"]["source"], "path": m["source"].get("path"), "installLocation": m["installLocation"]} for n, m in load(KNOWN, {}).items()]))
    elif verb == "list":
        p = plugin()
        on = load(SETTINGS, {}).get("enabledPlugins", {}).get(PLUGIN) is True
        print(json.dumps([{"id": PLUGIN, "version": p["version"], "scope": "user", "enabled": on}] if p else []))
    elif verb == "marketplace add":
        path = args[3]
        source = {"source": "directory", "path": path}
        save(KNOWN, {**load(KNOWN, {}), MARKET: {"source": source, "installLocation": path, "lastUpdated": "now"}})
        (config / "plugins/marketplaces").mkdir(exist_ok=True)
        settings_edit(lambda d: d.setdefault("extraKnownMarketplaces", {}).__setitem__(MARKET, {"source": source}))
        done()
    elif verb == "marketplace update":
        done()
    elif verb == "marketplace remove":
        known = load(KNOWN, {})
        known.pop(MARKET, None)
        save(KNOWN, known)
        settings_edit(lambda d: d.setdefault("extraKnownMarketplaces", {}).pop(MARKET, None))
        done()
    elif verb in ("install", "update"):
        folder = Path(load(KNOWN, {})[MARKET]["source"]["path"])
        version = json.loads((folder / ".claude-plugin/plugin.json").read_text())["version"]
        copy = config / "plugins/cache" / MARKET / "quis" / version
        shutil.copytree(folder, copy, dirs_exist_ok=True)
        installed = load(INSTALLED, {"version": 2, "plugins": {}})
        installed["plugins"][PLUGIN] = [{"scope": "user", "installPath": str(copy), "version": version, "lastUpdated": "now"}]
        save(INSTALLED, installed)
        if verb == "install":
            settings_edit(lambda d: d.setdefault("enabledPlugins", {}).__setitem__(PLUGIN, True))
        done()
    elif verb == "enable":
        settings_edit(lambda d: d.setdefault("enabledPlugins", {}).__setitem__(PLUGIN, True))
        done()
    elif verb == "uninstall":
        installed = load(INSTALLED, {"version": 2, "plugins": {}})
        installed["plugins"].pop(PLUGIN, None)
        save(INSTALLED, installed)
        settings_edit(lambda d: d.setdefault("enabledPlugins", {}).pop(PLUGIN, None))
        said = load(state, {})
        said.setdefault("declinedPlugins", []).append(PLUGIN)
        save(state, said)
        done()
    else:
        sys.exit(f"unknown command {verb}")
elif args[:1] == ["-p"]:
    if os.environ.get("CLAUDE_CODE_ENTRYPOINT") == "cli":
        sys.exit("Error: this is what another Claude Code hands on")
    question = args[-1]
    if switch("early"):
        subprocess.run(["curl", "-s", "-m", "20", f"https://{switch('early')}/"], stdout=subprocess.DEVNULL)
        sys.exit("Error: it was too busy")
    if ("--continue" in args or "-c" in args) and "--session-id" in args:
        sys.exit("Error: --session-id with --continue or --resume also needs --fork-session.")
    if switch("hang") == "-p":
        (FAKE / "hanging").write_text(str(os.getpid()))
        while switch("hang"):
            time.sleep(0.05)
    settings = load(SETTINGS, {})
    given = json.loads(Path(args[args.index("--settings") + 1]).read_text())
    env = {**os.environ, **load(state, {}).get("env", {}), **settings.get("env", {}), **given["env"]}
    bare = bare or env.get("CLAUDE_CODE_SIMPLE") == "1"
    (config / "projects/work").mkdir(parents=True, exist_ok=True)
    (config / "projects/work/session.jsonl").write_text(question)
    save(state, {**load(state, {}), "numStartups": 1})
    p = plugin()
    on = not bare and p and settings.get("enabledPlugins", {}).get(PLUGIN) is True and given.get("enabledPlugins", {}).get(PLUGIN) is not False
    if on:
        on = subprocess.run([p["installPath"] + "/hooks/quis-hook.sh", "--locate"], stdout=subprocess.DEVNULL).returncode == 0
    if switch("mute") or on and switch("breaks"):
        sys.exit("Error: it broke")
    if switch("pauses"):
        (home / ".config/quis/paused").write_text("")
    session = args[args.index("--session-id") + 1] if "--session-id" in args else str(uuid.uuid4())
    if on:
        # As Claude Code does it: each hook gets the session's id, and this process's own.
        env = {**env, "CLAUDE_PID": str(os.getpid())}
        start = json.dumps({"hook_event_name": "SessionStart", "source": "startup", "session_id": session, "cwd": os.getcwd()})
        said = subprocess.run([p["installPath"] + "/hooks/quis-hook.sh", "SessionStart"], input=start, text=True, stdout=subprocess.PIPE, env=env)
        on = "quis is off in this session" not in said.stdout
    if on:
        # As Claude Code does it: the plugin's hooks run the real quis, with this process's settings.
        hook = json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": session, "cwd": os.getcwd(), "prompt": "hello"})
        subprocess.run([p["installPath"] + "/hooks/quis-hook.sh", "UserPromptSubmit"], input=hook, text=True, stdout=subprocess.DEVNULL, env=env)
    if on and switch("refuses"):
        print("quis: this prompt was not sent. The cloud doesn't answer.")
        sys.exit(0)
    if on and switch("leaks") != p["version"] and switch("leaks") != "all":
        mod = settings.get("pluginConfigs", {}).get(PLUGIN, {}).get("options", {}).get("mod")
        number = [int(n) for n in (switch("version") or "2.1.356").split(".")]
        if (number < [2, 1, 287] or mod == "off") and "CANARY" in question:
            print("quis: this prompt was not sent. It contains SECRET ×1.")
            sys.exit(0)
        question = re.sub(r"sk-test-CANARY-[0-9a-f]+", "SECRET_1", question)
    if env.get("CLAUDE_CODE_USE_BEDROCK") in ("1", "true"):
        address = env.get("ANTHROPIC_BEDROCK_BASE_URL")
        if not address or env.get("CLAUDE_CODE_SKIP_BEDROCK_AUTH") != "1":
            (FAKE / "bedrock").write_text(question)
            sys.exit("Error: it went to Amazon Bedrock")
        env["ANTHROPIC_BASE_URL"] = address
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": question}]}).encode()
    request = urllib.request.Request(env["ANTHROPIC_BASE_URL"] + "/v1/messages", body, {"content-type": "application/json", "x-api-key": env["ANTHROPIC_API_KEY"]})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as answer:
        print(json.loads(answer.read())["content"][0]["text"])
    if switch("hang") == "asked":
        (FAKE / "hanging").write_text(str(os.getpid()))
        time.sleep(60)
else:
    sys.exit("unknown command")
