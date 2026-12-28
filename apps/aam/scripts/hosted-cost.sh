#!/bin/sh
# What checking a hosted answer costs (the coverage of spans, the renumbering of keys, the censoring alignment, the keys'
# member categories), in Rust, TypeScript and Python: 50,000 unit spans on a 50,000-byte piece, 64 pieces of 4,000 new
# keys, 8 pieces of 50,000 unit spans holding every alignment open (the old bound's worst case), 8 pieces of 50,000 bytes
# with the censoring search at its work bound (nested parts; and one-character parts, then every prefix of a stream of
# markers, so that each output marker is read deep), 25,000 originals each looked for far into a 50,000-byte piece
# (refused), 21,550 short originals each read past 25,000 false starts (refused) and 8 pieces of 5,000 such (merged),
# 63 probes each read by the probe rule's search at its work bound (merged; and 63 of astral characters, each verdict
# with every sensitive span it may carry), and an honest names document of four pieces (gate-core's real answers). Each
# merge must end within its budget, at least ten times the quiet-machine time (Rust 0.5 s / 5 s / 2 s each for the rest;
# TypeScript 1 s / 6 s / 3 s each; Python 5 s / 15 s / 20 s each), the honest document's tighter, so that comparing
# every key with every signal fails it (Rust 150 ms, TypeScript 150 ms, Python 0.25 s); each case runs in a
# child process killed at its budget, so a slow check fails fast and never runs on beside the next. The scaling tests (N
# against 4N, the members' with one signal per key and a run of literal markers under an honest censor span among them)
# run in each language's default suite; TypeScript's and Python's run here too. The scan's cost runs here too: forward mapping with a long periodic session original (a 20 KB
# email or word over 40 KB of its prefix), and with 5,000 keys sharing a 60-letter prefix over 40 KB of it, within
# 250 ms in each language (aam-core `scan_cost.rs`, `packages/aam/test/scan-cost.test.ts`,
# `apps/aam-python/tests/test_scan_cost.py`).
#
#   sh apps/aam/scripts/hosted-cost.sh
#
# Rust runs aam-core's ignored `cost_*` tests in an optimised build, one at a time, and writes the honest document's
# case (the corpus's fake data only) to a temporary file, deleted at the end; TypeScript and Python read it. Set
# CARGO_PROFILE to use a cargo profile of your own (default: release).
set -eu

root=$(cd "$(dirname "$0")/../../.." && pwd)
profile=${CARGO_PROFILE:-release}
case_file=$(mktemp "${TMPDIR:-/tmp}/aam-hosted-cost.XXXXXX")
trap 'rm -f "$case_file"' EXIT

profile_args="--release"
if [ "$profile" != release ]; then
  profile_args="--config profile.$profile.inherits=\"release\" --profile $profile"
fi

echo "== Rust (aam-core hosted_cost, profile $profile)"
# shellcheck disable=SC2086 # profile_args is a list of words
(cd "$root/apps/aam" && AAM_HOSTED_COST_OUT="$case_file" cargo test $profile_args -p aam-core --test hosted_cost \
  -- --ignored --nocapture --test-threads=1 cost_)
# shellcheck disable=SC2086 # profile_args is a list of words
(cd "$root/apps/aam" && cargo test $profile_args -p aam-core --test scan_cost \
  -- --ignored --nocapture --test-threads=1 cost_)

echo "== TypeScript"
(cd "$root" && AAM_HOSTED_COST=1 AAM_HOSTED_COST_CASE="$case_file" npx vitest run --root . \
  --reporter verbose packages/aam/test/hosted-cost.test.ts packages/aam/test/scan-cost.test.ts)

echo "== Python"
python=${PYTHON:-$root/apps/aam-python/.venv/bin/python}
(cd "$root/apps/aam-python" && AAM_HOSTED_COST=1 AAM_HOSTED_COST_CASE="$case_file" "$python" -m pytest -q -s \
  -p no:cacheprovider tests/test_hosted_cost.py tests/test_scan_cost.py)
