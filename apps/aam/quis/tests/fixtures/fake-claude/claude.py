"""A stand-in for Claude Code's `claude plugin` CLI (2.1.293's --json answers), for
`quis setup claude-code-plugin`'s tests. Its state (marketplaces, plugins, every call) is a JSON
file named by FAKE_CLAUDE_STATE; FAKE_CLAUDE_FAIL names a command that fails (e.g. "install");
FAKE_CLAUDE_STUCK_DISABLED keeps an installed plugin disabled. Like Claude Code, it records marketplaces
and enabled plugins in the user's settings.json (`$CLAUDE_CONFIG_DIR` or ~/.claude, rewritten with a
two-space indent, keys it emptied left behind as {}) and keeps a copy of an installed plugin in
plugins/cache/<marketplace>/<plugin>/<version>, which uninstalling leaves behind."""

import json
import os
import sys
from pathlib import Path

state_path = Path(os.environ["FAKE_CLAUDE_STATE"])
state = json.loads(state_path.read_text()) if state_path.exists() else {"markets": [], "plugins": [], "calls": []}
args = sys.argv[1:]
state["calls"].append(args)


CONFIG = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path(os.environ["HOME"]) / ".claude")


def settings_edit(edit):
    path = CONFIG / "settings.json"
    data = json.loads(path.read_text()) if path.exists() else {}
    edit(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


def save():
    state_path.write_text(json.dumps(state, indent=2))


def ok(command, **fields):
    save()
    print(json.dumps({"command": command, "outcome": "ok", "message": "ok", **fields}))
    sys.exit(0)


def fail(command, message):
    save()
    print(json.dumps({"command": command, "outcome": "error", "message": message}))
    sys.exit(1)


def folder_version(market):
    manifest = json.loads((Path(market["path"]) / ".claude-plugin/plugin.json").read_text())
    return manifest["version"]


def market_of(plugin_id):
    name = plugin_id.split("@", 1)[1]
    return next((m for m in state["markets"] if m["name"] == name), None)


if args == ["--version"]:
    save()
    print("2.1.293 (Claude Code)")
    sys.exit(0)
if args[:1] != ["plugin"]:
    fail("?", "unknown command")
rest = args[1:]
command = rest[0] if rest[0] != "marketplace" else "marketplace-" + rest[1]
if os.environ.get("FAKE_CLAUDE_FAIL") == command:
    fail(command, f"{command} failed on purpose")
if rest[:3] == ["marketplace", "list", "--json"]:
    save()
    print(json.dumps(state["markets"], indent=2))
elif rest[:2] == ["marketplace", "add"]:
    path = rest[2]
    name = json.loads((Path(path) / ".claude-plugin/marketplace.json").read_text())["name"]
    if any(m["name"] == name for m in state["markets"]):
        fail(command, f"marketplace {name} exists")
    state["markets"].append({"name": name, "source": "directory", "path": path, "installLocation": path})
    settings_edit(lambda d: d.setdefault("extraKnownMarketplaces", {}).__setitem__(name, {"source": {"source": "directory", "path": path}}))
    ok("marketplace-add", marketplace=name)
elif rest[:2] == ["marketplace", "update"]:
    ok("marketplace-update", marketplace=rest[2])
elif rest[:2] == ["marketplace", "remove"]:
    state["markets"] = [m for m in state["markets"] if m["name"] != rest[2]]
    settings_edit(lambda d: d.setdefault("extraKnownMarketplaces", {}).pop(rest[2], None))
    ok("marketplace-remove", marketplace=rest[2])
elif rest[:2] == ["list", "--json"]:
    save()
    print(json.dumps(state["plugins"], indent=2))
elif rest[0] == "install":
    market = market_of(rest[1])
    if market is None:
        fail(command, "no such marketplace")
    stuck = bool(os.environ.get("FAKE_CLAUDE_STUCK_DISABLED"))
    version = folder_version(market)
    state["plugins"].append({"id": rest[1], "version": version, "scope": "user", "enabled": not stuck})
    settings_edit(lambda d: d.setdefault("enabledPlugins", {}).__setitem__(rest[1], not stuck))
    plugin, name = rest[1].split("@", 1)
    (CONFIG / "plugins/cache" / name / plugin / version).mkdir(parents=True, exist_ok=True)
    ok("install", plugin=rest[1])
elif rest[0] == "update":
    for p in state["plugins"]:
        if p["id"] == rest[1]:
            p["version"] = folder_version(market_of(rest[1]))
    ok("update", plugin=rest[1], updateOutcome="updated")
elif rest[0] == "enable":
    if not os.environ.get("FAKE_CLAUDE_STUCK_DISABLED"):
        for p in state["plugins"]:
            if p["id"] == rest[1]:
                p["enabled"] = True
    ok("enable", plugin=rest[1])
elif rest[0] == "uninstall":
    state["plugins"] = [p for p in state["plugins"] if p["id"] != rest[1]]
    settings_edit(lambda d: d.setdefault("enabledPlugins", {}).pop(rest[1], None))
    settings_edit(lambda d: d.setdefault("pluginConfigs", {}).pop(rest[1], None))
    ok("uninstall", plugin=rest[1])
else:
    fail(command, "unknown command")
