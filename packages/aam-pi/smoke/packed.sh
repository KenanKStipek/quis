#!/bin/sh
# Smoke for the packed extension, offline: the tarballs packages/aam/scripts/npm-pack.mjs made,
# unpacked into a node_modules outside pi's tree as an install would lay them out, against the
# installed pi with a loopback mock model (OS-assigned port), an isolated pi agent dir, HOME and
# XDG_CONFIG_HOME. Never touches ~/.pi beyond reading the installed pi release.
#   node packages/aam/scripts/npm-pack.mjs --out <dir> --license <file>
#   sh smoke/packed.sh <dir> [pi-release-dir]
# 1. pi's CLI in RPC mode compacts a session (the extension finds pi's summarizers through the
#    process's entry point); then again with a second extension that overrides AAM's result (AAM
#    must warn);
# 2. pi's SDK runs /tree and compaction with PI_MANAGED_INSTALL_ROOT pointing at a scratch install
#    root whose current-version names the release (a link to the installed one);
# 3. judgment memory (on for pi's own load): pi's CLI prints twice in one saved session (the second
#    run `--continue`s it), and the scratch HOME's store gets a pi conversation that holds no text.
#    QUIS_JUDGMENT_MEMORY_KEYCHAIN=0, so no quis is run (the key is pi's own 0600 pi.key).
# The mock server is the only background process; it is stopped by its recorded PID only.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
packs=$(cd "$1" && pwd)
if [ $# -ge 2 ]; then
  release=$(cd "$2" && pwd)
else
  release=$HOME/.pi/agent/install/releases/$(head -n 1 "$HOME/.pi/agent/install/current-version")
fi
pi_bin=$release/node_modules/.bin/pi
pi_pkg=$release/node_modules/@earendil-works/pi-coding-agent
version=$(node -p 'require(process.argv[1]).version' "$pi_pkg/package.json")
tmp=$(mktemp -d)
pidfile=$tmp/server.pid
stop() {
  pid=$(cat "$pidfile" 2>/dev/null || true)
  if [ -n "$pid" ] && ps -o command= -p "$pid" | grep -q "mock-openai-server.mjs"; then kill "$pid"; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap stop EXIT
mkdir -p "$tmp/agent" "$tmp/work" "$tmp/home" "$tmp/xdg" "$tmp/install/releases"
nm=$tmp/ext/node_modules
aam_version=$(node -p 'require(process.argv[1]).version' "$here/../package.json")
for name in aam aam-pi; do
  mkdir -p "$nm/@archangelmichael/$name"
  tar -xzf "$packs/archangelmichael-$name-$aam_version.tgz" -C "$nm/@archangelmichael/$name" --strip-components 1
done
# @archangelmichael/aam's one runtime dependency, from the workspace.
yaml=$(cd "$here/../../aam/node_modules/yaml" && pwd -P)
cp -R "$yaml" "$nm/yaml"
ext=$nm/@archangelmichael/aam-pi/dist/extension.js

node "$here/mock-openai-server.mjs" "$tmp/requests.log" "$tmp/port" >"$tmp/server.out" 2>&1 &
echo $! >"$pidfile"
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$tmp/port" ] && break; sleep 0.3; done
port=$(cat "$tmp/port")
cat >"$tmp/agent/models.json" <<JSON
{ "providers": { "mock": { "baseUrl": "http://127.0.0.1:$port/v1", "api": "openai-completions", "apiKey": "mock-not-a-key", "models": [ { "id": "mock-1" } ] } } }
JSON
echo '{ "compaction": { "keepRecentTokens": 1 }, "retry": { "maxRetries": 1, "baseDelayMs": 10 } }' >"$tmp/agent/settings.json"
export PI_CODING_AGENT_DIR="$tmp/agent" PI_OFFLINE=1 PI_SKIP_VERSION_CHECK=1 PI_TELEMETRY=0
export HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/xdg" QUIS_JUDGMENT_MEMORY_KEYCHAIN=0
unset PI_MANAGED_INSTALL_ROOT QUIS_CONFIG || true

echo "--- pi $version CLI (RPC): compaction with the packed extension"
: >"$tmp/requests.log"
node "$here/cli-compact.mjs" "$pi_bin" "$ext" "$tmp/requests.log" "$tmp/work"

echo "--- pi $version CLI (RPC): a second extension, loaded after AAM, answers compaction with {}"
printf '%s\n' 'export default (pi) => { pi.on("session_before_compact", () => ({})); };' >"$tmp/second-ext.mjs"
: >"$tmp/requests.log"
node "$here/cli-compact.mjs" "$pi_bin" "$ext" "$tmp/requests.log" "$tmp/work" "$tmp/second-ext.mjs"

echo "--- pi $version SDK: /tree and compaction, pi found through PI_MANAGED_INSTALL_ROOT"
ln -s "$release" "$tmp/install/releases/$version"
echo "$version" >"$tmp/install/current-version"
: >"$tmp/requests.log"
PI_MANAGED_INSTALL_ROOT="$tmp/install" node "$here/summaries.mjs" "$pi_pkg" "$ext" "$tmp/requests.log" "$tmp/work"

echo "--- pi $version CLI (print): judgment memory across a continued session"
store=$HOME/.cache/quis/judgments
[ "$(uname)" = Darwin ] && store=$HOME/Library/Caches/app.archangelmichael/judgments
mkdir -p "$tmp/sessions"
: >"$tmp/requests.log"
# Prompts on stdin (pi prepends piped stdin to the prompt), never argv.
# No secret in either: a text whose judgment needs its map is never stored (the unit tests cover that).
printf '%s' 'please refactor the parser module' |
  (cd "$tmp/work" && "$pi_bin" --print --offline -ne -e "$ext" --model mock/mock-1 --session-dir "$tmp/sessions" >/dev/null 2>&1) || true
first=$(cat "$store"/pi-*.jm 2>/dev/null | wc -c | tr -d ' ')
printf '%s' 'now run the whole test suite' |
  (cd "$tmp/work" && "$pi_bin" --print --offline -ne -e "$ext" --model mock/mock-1 --session-dir "$tmp/sessions" --continue >/dev/null 2>&1) || true
node -e '
const fs = require("fs"), path = require("path");
const [store, sessions, first] = process.argv.slice(1);
const files = fs.existsSync(store) ? fs.readdirSync(store) : [];
const pi = files.filter((n) => /^pi-[0-9a-f]{64}\.jm$/.test(n));
const bytes = pi.reduce((n, f) => n + fs.statSync(path.join(store, f)).size, 0);
const all = files.filter((f) => fs.lstatSync(path.join(store, f)).isFile()).map((f) => fs.readFileSync(path.join(store, f)));
const leaks = ["refactor the parser", "token=NONE", "whole test suite"].filter((t) => all.some((b) => b.includes(Buffer.from(t))));
const key = fs.existsSync(path.join(store, "pi.key")) ? (fs.statSync(path.join(store, "pi.key")).mode & 0o777).toString(8) : "none";
const saved = fs.readdirSync(sessions, { recursive: true }).filter((f) => String(f).endsWith(".jsonl")).length;
console.log(`pi sessions saved: ${saved}; pi conversations in the store: ${pi.length} (${first} bytes after the first run, ${bytes} after the second); pi.key mode ${key}; texts found in the store: ${leaks.length === 0 ? "none" : leaks.join(", ")}`);
if (pi.length !== 1 || leaks.length > 0 || key !== "600" || !(bytes > Number(first) && Number(first) > 0)) process.exit(1);
' "$store" "$tmp/sessions" "$first"

