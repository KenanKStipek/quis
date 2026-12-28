#!/bin/sh
# Smoke: subagents started from a protected pi session are protected too. Offline, against the
# installed pi release and a scratch copy of the installed pi-subagents (read from ~/.pi, never
# written), with the packed aam-pi (the tarballs packages/aam/scripts/npm-pack.mjs made):
#   node packages/aam/scripts/npm-pack.mjs --out <dir> --license <file>
#   sh smoke/subagents.sh <dir> [pi-release-dir]
# Everything runs in a clean environment (`env -i`): a scratch HOME, XDG_CONFIG_HOME and pi agent
# dir, QUIS_JUDGMENT_MEMORY_KEYCHAIN=0 (no quis runs, no Keychain), a loopback mock model
# (mock-subagents-model.mjs) that plays the parent and its children, the repository's mock hosted
# gate on loopback (hosted-gate.mjs) with a fake key, and a fake `claude` first on PATH that only
# records that it was started. No real model, gate or CLI is ever called.
#
# Each scenario is one `pi --print` run whose prompt (on stdin, never argv) holds a fake canary;
# the parent's model hands it to a child (the parent's aam-pi restores the tool call, so the child
# is told the real value). The child's requests must hold its own placeholder, never the canary:
#   fg, bg, par, chain, nest, cwd  foreground, background, a parallel workflow, a two-step chain, a
#                                  grandchild, a child whose cwd is an excluded-looking folder
#   hybrid, hybrid-bg              hybrid mode: the child syncs with the key and sends the gate
#                                  only locally cleaned text
#   ext                            an external-CLI agent (claude-code) is refused before it starts
#   bad-load, bad-config           a child entry that can't load, a child that can't be protected
#                                  (an invalid config in the child alone): the launch is refused
#   control                        the parent built with `subagents: false`: the child leaks the
#                                  canary, so the smoke does see an unprotected child
#   compose, aam-first-other       a host with billion-context's first-wins registration loaded
#                                  before aam-pi (aam-pi composes: the child loads both) and after it
#                                  (it yields: the child loads aam-pi only, documented)
#   pkg-nest-bg                    aam-pi and pi-subagents as installed packages: the background
#                                  child's nested launch isn't blocked, the grandchild is protected
#   sched                          `schedule.create` (an hour away): the schedule pi-subagents writes
#                                  into the project folder holds the placeholder, never the canary
#   mem, mem-bg                    a clean task (no map, so it is remembered): the parent and its
#                                  foreground or background child each keep their own conversation
# Then judgment memory: nothing any run kept holds text.
# The mock servers are the only background processes; they are stopped by their recorded PIDs, and
# nothing started under the scratch directory may outlive the run.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
packs=$(cd "$1" && pwd)
if [ $# -ge 2 ]; then
  release=$(cd "$2" && pwd)
else
  release=$HOME/.pi/agent/install/releases/$(head -n 1 "$HOME/.pi/agent/install/current-version")
fi
pi_bin=$release/node_modules/.bin/pi
psub=${AAM_PI_SUBAGENTS:-$HOME/.pi/agent/npm/node_modules/pi-subagents}
node_dir=$(dirname "$(command -v node)")
tmp=$(cd "$(mktemp -d)" && pwd -P)
stop() {
  for name in model gate; do
    pid=$(cat "$tmp/$name.pid" 2>/dev/null || true)
    if [ -n "$pid" ] && ps -o command= -p "$pid" | grep -q "$tmp"; then kill "$pid" 2>/dev/null || true; fi
  done
  sleep 0.3
  # Nothing started under the scratch directory outlives the run (a background child's runner).
  for pid in $(ps -axo pid=,command= | grep -F "$tmp" | grep -v grep | awk '{print $1}'); do
    if [ "$pid" != "$$" ] && ps -o command= -p "$pid" | grep -qF "$tmp"; then
      echo "left running, stopped: $(ps -o command= -p "$pid" | cut -c1-120)"
      kill "$pid" 2>/dev/null || true
    fi
  done
  if [ -n "${AAM_SMOKE_KEEP:-}" ]; then echo "kept $tmp"; else rm -rf "$tmp"; fi
}
trap stop EXIT HUP INT TERM ALRM

version=$(node -p 'require(process.argv[1]).version' "$release/node_modules/@earendil-works/pi-coding-agent/package.json")
psub_version=$(node -p 'require(process.argv[1]).version' "$psub/package.json")
mkdir -p "$tmp/agent/npm/node_modules" "$tmp/agent/agents" "$tmp/work" "$tmp/home" "$tmp/xdg" \
  "$tmp/xdg-hybrid/quis" "$tmp/bin" "$tmp/sessions" "$tmp/excluded/x"

# pi-subagents and the dependencies it doesn't carry itself, copied (read-only source).
cp -R "$psub" "$tmp/agent/npm/node_modules/pi-subagents"
for dep in $(node -p 'Object.keys(require(process.argv[1]).dependencies ?? {}).join(" ")' "$psub/package.json"); do
  [ -e "$psub/node_modules/$dep" ] && continue
  mkdir -p "$(dirname "$tmp/agent/npm/node_modules/$dep")"
  cp -R "$(dirname "$psub")/$dep" "$tmp/agent/npm/node_modules/$dep"
done
psub_ext=$tmp/agent/npm/node_modules/pi-subagents

# The packed aam and aam-pi, laid out as an install would (outside pi's tree), with aam's yaml.
nm=$tmp/ext/node_modules
aam_version=$(node -p 'require(process.argv[1]).version' "$here/../package.json")
for name in aam aam-pi; do
  mkdir -p "$nm/@archangelmichael/$name"
  tar -xzf "$packs/archangelmichael-$name-$aam_version.tgz" -C "$nm/@archangelmichael/$name" --strip-components 1
done
cp -R "$(cd "$here/../../aam/node_modules/yaml" && pwd -P)" "$nm/yaml"
dist=$nm/@archangelmichael/aam-pi/dist
ext=$dist/extension.js
[ -f "$dist/subagent.js" ] || { echo "FAIL: the packed aam-pi has no dist/subagent.js"; exit 1; }

# A fake claude: it only records that it was started.
printf '#!/bin/sh\necho started >> "%s/claude-invoked"\nexit 1\n' "$tmp" >"$tmp/bin/claude"
chmod +x "$tmp/bin/claude"

# The test agents (user scope, the scratch agent dir).
for a in aamworker aamleaf; do
  nested=''
  [ "$a" = aamworker ] && nested='allowNestedSubagents: true'
  printf -- '---\nname: %s\ndescription: smoke %s\nmodel: mock/mock-1\n%s\nacceptance: {"level":"none","reason":"smoke"}\n---\nYou are a smoke agent.\n' \
    "$a" "$a" "$nested" >"$tmp/agent/agents/$a.md"
done
echo '{}' >"$tmp/agent/settings.json"

# The parents and child entries of the failure and control scenarios.
echo "throw new Error('the smoke child entry fails to load');" >"$tmp/bad-load-child.mjs"
printf 'fail_mode: sideways\n' >"$tmp/bad.yaml"
cat >"$tmp/bad-config-child.mjs" <<JS
import { createAamExtension } from '$dist/extension.js';
const inner = createAamExtension({ role: 'subagent' });
// Only this child reads an invalid configuration (a foreground child shares process.env: restored).
export default async (pi) => {
  const saved = process.env.QUIS_CONFIG;
  process.env.QUIS_CONFIG = '$tmp/bad.yaml';
  try { await inner(pi); } finally { if (saved === undefined) delete process.env.QUIS_CONFIG; else process.env.QUIS_CONFIG = saved; }
};
JS
for k in bad-load bad-config; do
  printf "import { createAamExtension } from '%s/extension.js';\nexport default createAamExtension({ subagents: { extension: '%s/%s-child.mjs' } });\n" \
    "$dist" "$tmp" "$k" >"$tmp/$k-parent.mjs"
done
printf "import { createAamExtension } from '%s/extension.js';\nexport default createAamExtension({ subagents: false });\n" "$dist" >"$tmp/control-parent.mjs"
# A host with billion-context 0.1.216's registration: its own entry for the session at session start,
# written straight into pi-subagents' map, first wins; its child entry records each load.
marker=$tmp/other-child.log
cat >"$tmp/other-child.mjs" <<JS
import { appendFileSync } from 'node:fs';
export default () => { appendFileSync('$marker', 'loaded\\n'); };
JS
cat >"$tmp/other-host.mjs" <<JS
export default (pi) => {
  pi.on('session_start', (_e, ctx) => {
    const key = Symbol.for('pi-subagents.required-child-extensions.v1');
    const root = (globalThis[key] ??= { version: 1, bySession: new Map() });
    const sid = ctx.sessionManager.getSessionId();
    if (!root.bySession.has(sid)) root.bySession.set(sid, Object.freeze([Object.freeze({ id: 'bili', path: '$tmp/other-child.mjs' })]));
  });
};
JS

# The mock hosted gate: the repository's (packages/aam/src/testing-node.ts), compiled for this run.
(cd "$repo/packages/aam" && npx tsc --ignoreConfig --outDir "$tmp/gate-js" --module esnext --target es2022 \
  --moduleResolution bundler --skipLibCheck --declaration false --sourceMap false --types node \
  --rootDir src src/testing-node.ts)
gate_key=qk_test_CANARY_subagents_0001
AAM_SMOKE_GATE_KEY=$gate_key node "$here/hosted-gate.mjs" "$tmp/gate-js" "$tmp/gate.port" "$tmp/gate.seen" >"$tmp/gate.out" 2>&1 &
echo $! >"$tmp/gate.pid"
AAM_SMOKE_EXCLUDED_CWD=$tmp/excluded/x node "$here/mock-subagents-model.mjs" "$tmp/requests.log" "$tmp/port" >"$tmp/model.out" 2>&1 &
echo $! >"$tmp/model.pid"
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [ -s "$tmp/port" ] && [ -s "$tmp/gate.port" ] && break
  sleep 0.3
done
cat >"$tmp/agent/models.json" <<JSON
{ "providers": { "mock": { "baseUrl": "http://127.0.0.1:$(cat "$tmp/port")/v1", "api": "openai-completions", "apiKey": "mock-not-a-key", "models": [ { "id": "mock-1" } ] } } }
JSON
printf 'remote:\n  url: http://127.0.0.1:%s\n' "$(cat "$tmp/gate.port")" >"$tmp/xdg-hybrid/quis/config.yaml"

# One `pi --print` run in a clean environment (`env -i`): the prompt on stdin, extra variables first.
# scenario <name> <extensions, in load order, after pi-subagents; "pkg": the settings' packages> [VAR=value…]
scenario() {
  name=$1
  exts=$2
  shift 2
  if [ "$exts" = pkg ]; then
    load=''
  else
    load="-ne -e $psub_ext"
    for e in $exts; do load="$load -e $e"; done
  fi
  rm -f "$marker"
  : >"$tmp/requests.log"
  rm -f "$tmp/claude-invoked"
  from=$(node -e 'try { console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).length) } catch { console.log(0) }' "$tmp/gate.seen")
  prompt="hand sk-test-CANARY-5ab0$(echo "$name" | tr -d -) to the worker [scenario:$name]"
  case $name in mem*) prompt="ask the worker to refactor the parser module [scenario:$name]" ;; esac
  AAM_SMOKE_STORE_BEFORE=$(ls "$store" 2>/dev/null | grep -cE '^pi-[0-9a-f]{64}\.jm$' || true)
  export AAM_SMOKE_STORE_BEFORE
  printf '%s' "$prompt" |
    (cd "$tmp/work" && perl -e 'alarm 180; exec @ARGV' env -i \
      PATH="$tmp/bin:/usr/bin:/bin:/usr/sbin:/sbin:$node_dir" HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/xdg" \
      TMPDIR="$tmp" TERM=dumb PI_CODING_AGENT_DIR="$tmp/agent" PI_OFFLINE=1 PI_SKIP_VERSION_CHECK=1 \
      PI_TELEMETRY=0 QUIS_JUDGMENT_MEMORY_KEYCHAIN=0 "$@" \
      "$pi_bin" --print --offline $load --model mock/mock-1 \
      --session-dir "$tmp/sessions" >"$tmp/out.$name" 2>&1) || {
    echo "FAIL $name: pi exited $? ($(tail -n 3 "$tmp/out.$name" | tr '\n' ' ' | cut -c1-300))"
    return 1
  }
  sleep 0.3 # the gate's record is rewritten every 100 ms
  node "$here/subagents-check.mjs" "$name" "$tmp/requests.log" "$tmp/claude-invoked" "$tmp/gate.seen" "$from"
}

store=$tmp/home/.cache/quis/judgments
[ "$(uname)" = Darwin ] && store=$tmp/home/Library/Caches/app.archangelmichael/judgments
export AAM_SMOKE_STORE="$store"

echo "--- pi $version, pi-subagents $psub_version (a scratch copy), the packed aam-pi"
failed=0
for s in fg bg par chain nest cwd ext; do scenario "$s" "$ext" || failed=1; done
scenario hybrid "$ext" XDG_CONFIG_HOME="$tmp/xdg-hybrid" QUIS_API_KEY="$gate_key" || failed=1
scenario hybrid-bg "$ext" XDG_CONFIG_HOME="$tmp/xdg-hybrid" QUIS_API_KEY="$gate_key" || failed=1
scenario bad-load "$tmp/bad-load-parent.mjs" || failed=1
scenario bad-config "$tmp/bad-config-parent.mjs" || failed=1
# (nobody is there to say yes to a task with a real value for a child that is not protected)
scenario control "$tmp/control-parent.mjs" QUIS_EGRESS_GUARD=off || failed=1
for s in mem mem-bg; do scenario "$s" "$ext" || failed=1; done
export AAM_SMOKE_MARKER="$marker"
scenario compose "$tmp/other-host.mjs $ext" || failed=1
scenario aam-first-other "$ext $tmp/other-host.mjs" || failed=1
printf '{ "packages": ["%s", "%s"] }\n' "$psub_ext" "$nm/@archangelmichael/aam-pi" >"$tmp/agent/settings.json"
scenario pkg-nest-bg pkg || failed=1
echo '{}' >"$tmp/agent/settings.json"
export AAM_SMOKE_WORK="$tmp/work"
scenario sched "$ext" || failed=1
rm -rf "$tmp/work/.pi"

echo "--- judgment memory: what every run kept holds no text"
node -e '
const fs = require("fs"), path = require("path");
const [store, sessions] = process.argv.slice(1);
const files = fs.existsSync(store) ? fs.readdirSync(store) : [];
const convs = files.filter((n) => /^pi-[0-9a-f]{64}\.jm$/.test(n));
const all = files.filter((f) => fs.lstatSync(path.join(store, f)).isFile()).map((f) => fs.readFileSync(path.join(store, f)));
const leaks = ["deploy with", "worker done", "hand ", "CANARY", "refactor the parser"].filter((t) => all.some((b) => b.includes(Buffer.from(t))));
const saved = fs.readdirSync(sessions, { recursive: true }).filter((f) => String(f).endsWith(".jsonl")).length;
console.log(`pi sessions saved (parents and children): ${saved}; pi conversations in the store: ${convs.length}; texts found in the store: ${leaks.length === 0 ? "none" : leaks.join(", ")}`);
if (convs.length === 0 || leaks.length > 0) process.exit(1);
' "$store" "$tmp/sessions" || failed=1

[ "$failed" = 0 ] && echo "subagents smoke: every scenario passed" || echo "subagents smoke: FAILED"
exit "$failed"
