#!/bin/sh
# The honest-gate corpus: real gate-core verdicts on locally cleaned text, cut into pieces
# and probes as the clients cut them, must pass every client's checks — 0 invalid answers, 0 probe-only withholdings —
# and TypeScript and Python must give exactly Rust's result on every case.
#
#   sh apps/aam/scripts/honest-gate-corpus.sh [replay-file]
#
# Rust runs aam-core's ignored `honest_gate_corpus` in an optimised build and writes every case to the replay file
# (default: a fresh temporary file, deleted at the end; it holds only the corpus's fake data); then the TypeScript
# and Python replays read it. Set CARGO_PROFILE to use a cargo profile of your own (default: release),
# AAM_HONEST_ATOMIC=off to measure a hosted gate without atomic placeholders (it then reports, and does not fail), and
# AAM_HONEST_SEED=<n> to judge other documents and user turns (another shuffle, so other cuts; default 0). Run several
# seeds: one composition can hide a case (a vector's new strings once moved a cut next to a base64 image). Set
# AAM_HONEST_CORPUS=markers for the marker-dense corpus (`marker_dense_corpus`: texts already redacted once, runs of
# literal [REDACTED] markers beside local placeholders, names and terms) in place of the honest-gate one, or
# AAM_HONEST_CORPUS=probes for the probe-rule corpus (`probe_rule_corpus`: a rule pack's phrase across every cut, the
# probe rule checked against gate-core's own enforcement of it).
set -eu

root=$(cd "$(dirname "$0")/../../.." && pwd)
profile=${CARGO_PROFILE:-release}
case ${AAM_HONEST_CORPUS:-honest} in
  honest) test=honest_gate_corpus ;;
  markers) test=marker_dense_corpus ;;
  probes) test=probe_rule_corpus ;;
  *) echo "AAM_HONEST_CORPUS: honest, markers or probes" >&2; exit 2 ;;
esac
if [ "$#" -gt 0 ]; then
  replay=$1
  keep=1
else
  replay=$(mktemp "${TMPDIR:-/tmp}/aam-honest-gate.XXXXXX")
  keep=0
fi
cleanup() { [ "$keep" = 1 ] || rm -f "$replay"; }
trap cleanup EXIT

profile_args="--release"
if [ "$profile" != release ]; then
  profile_args="--config profile.$profile.inherits=\"release\" --profile $profile"
fi

echo "== Rust (aam-core $test, profile $profile)"
# shellcheck disable=SC2086 # profile_args is a list of words
(cd "$root/apps/aam" && AAM_HONEST_REPLAY_OUT="$replay" cargo test $profile_args -p aam-core --test honest_gate \
  -- --ignored --nocapture --exact "$test")

echo "== TypeScript replay"
(cd "$root" && AAM_HONEST_REPLAY="$replay" npx vitest run --root . packages/aam/test/honest-gate-replay.test.ts)

echo "== Python replay"
python=${PYTHON:-$root/apps/aam-python/.venv/bin/python}
(cd "$root/apps/aam-python" && AAM_HONEST_REPLAY="$replay" "$python" -m pytest -q -s -p no:cacheprovider \
  tests/test_honest_gate_replay.py)
