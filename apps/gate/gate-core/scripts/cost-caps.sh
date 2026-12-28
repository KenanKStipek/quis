#!/bin/sh
# What the output bounds cost (gate-core `tests/cost_caps.rs`): term sets whose overlapping matches flood (a run of
# prefix terms, rejected at the bound), dense honest terms, and rule packs whose rules match everywhere (a pack of
# `[a-z]` rules at 10, 100, 300 and 1,000 rules, refused at load past the calibration bound, and a pack flooded at
# judging time, capped), long originals with a periodic prefix that the stray pass looks for again in the output
# (a 40 KB email or URI, chains of overlapping term matches), and unions beside the plugin's placeholders (four times
# as many cost at most eight times as much), and the stray pass's rounds at their most (four rounds on 40 KB, and a
# fifth that rejects). Each case runs in a child process killed at its budget, and its peak memory is checked too.
#
#   sh apps/gate/gate-core/scripts/cost-caps.sh
#
# Runs gate-core's ignored `cost_*` tests in an optimised build, one at a time. Set CARGO_PROFILE to use a cargo
# profile of your own (default: release).
set -eu

gate=$(cd "$(dirname "$0")/../.." && pwd)
profile=${CARGO_PROFILE:-release}

profile_args="--release"
if [ "$profile" != release ]; then
  profile_args="--config profile.$profile.inherits=\"release\" --profile $profile"
fi

# shellcheck disable=SC2086 # profile_args is a list of words
(cd "$gate" && cargo test $profile_args -p gate-core --test cost_caps \
  -- --ignored --nocapture --test-threads=1 cost_)
