#!/bin/sh
# The circuit stage's CI jobs (circuit.mode, docs/aam-plugin.md §5 and §7), in a release build:
#
#   equality  the conformance vectors, every provider request shape and a corpus of real prompts
#             judged with circuit.mode on and off, which must not differ by one byte, for the one-step
#             circuit (segment.v1) and the step-by-step default (segment.v2); the circuit's own
#             guarantees (profile, caps, deadline, privacy, failing closed under fail_mode: open);
#             the step-by-step lint, steps and specialiser (am-circuit's own tests); quis's circuit
#             commands and modes, and the dry run's latency gate.
#   floor     no circuit the lint accepts judges weaker than the fixed pipeline: the example
#             on every path, and circuits generated from v2 with random optional steps under random
#             conditions, each verdict against the floor's on (a) its action, (b) its signals, (c) the
#             bytes the floor replaces and (d) member categories; each path equal to the example
#             compiled whole. STEPS_CASES scales the generated runs.
#   lint      the generative lint: v2 and the example mutated at random, each mutant refused by the
#             lint or keeping the floor.
#   cost      what a circuit document can cost: aliases, merge keys and the node cap refused before
#             anything is built (under a memory watchdog), the probes that cost seconds to hours refused,
#             the costliest one-step circuits the lint accepts at most 70 times the built-in circuit's
#             one step on a worst-case state, and the worst step-by-step shapes (eight flooding packs,
#             eight busy sets, sixteen paths) at most 16 times v2's own judgment, each under a watchdog
#             that fails it at its budget; the one-step estimate (what quis refuses to start over)
#             against what it estimates, measured.
#   estimate  the step-by-step estimate against what it estimates, measured: every unit (the zoo's packs,
#             sets, a stricter policy, the single-occurrence units) and every path of the example,
#             class by class, against exactly its charge (a tenth and the run's own dispersion allowed;
#             the units a constant is fitted on, v2 and the single-occurrence units, measured 180 rounds
#             and gated at the 5 % quantile); the set and a pack with 10 and 30 occurrences per 10 KB, by
#             their path's decision; a failing run is run twice more and gated on the three pooled, and
#             one that saw a 1-minute load of 12 or more reports unmeasured (exit 3) instead of failing.
#   latency   what the circuit adds per segment and per request, against the latency budget
#             (p50 < 5 ms, p99 < 25 ms) and the limits: the one-step circuit 50 µs of CPU per segment
#             at p50, scaled by the machine's speed; v2 and the example's paths 0.5 ms per 10 KB
#             segment (v2 66 µs on a short one); am_names its names line. A failing run is run twice
#             more and gated on the median of three. quis circuit check gates on the same limits.
#
# cost, estimate and latency count only at a 1-minute load below 16 (timings at high load mean nothing).
#
# Usage: sh apps/aam/scripts/circuit-checks.sh [equality] [floor] [lint] [cost] [estimate] [latency]
#        (all by default)
# CIRCUIT_CHECKS_PROFILE names another release-like cargo profile (default: release).
# electricity is a git dependency (github.com/KenanKStipek/circuitry, pinned in Cargo.lock):
# cargo fetches it like any other crate.
set -eu
cd "$(dirname "$0")/.."
jobs="${*:-equality floor lint cost estimate latency}"
profile="${CIRCUIT_CHECKS_PROFILE:-release}"
for job in $jobs; do
  case "$job" in
    equality)
      cargo test --profile "$profile" --locked -p am-circuit
      cargo test --profile "$profile" --locked -p aam-core --features circuit --lib circuit::
      cargo test --profile "$profile" --locked -p aam-core --features circuit --test circuit_equality --test conformance --test judgment_cache --test circuit_fail_closed
      cargo test --profile "$profile" --locked -p quis --test circuit --test logging_canary
      # The dry run's own gate (its backstop behind the estimate): timed, so optimised builds only.
      cargo test --profile "$profile" --locked -p quis --lib commands::circuit::
      ;;
    floor)
      cargo test --profile "$profile" --locked -p aam-core --features circuit --test circuit_steps -- \
        the_floor_check the_example generated_circuits each_path
      ;;
    lint)
      cargo test --profile "$profile" --locked -p aam-core --features circuit --test circuit_steps -- every_mutant
      ;;
    cost)
      cargo test --profile "$profile" --locked -p aam-core --features circuit --test circuit_document_bombs --test circuit_condition_cost --test circuit_estimate --test circuit_steps_cost -- --test-threads 1
      ;;
    estimate)
      cargo run --profile "$profile" --locked -p aam-core --features circuit --example circuit_steps_latency -- --estimate
      ;;
    latency)
      cargo run --profile "$profile" --locked -p aam-core --features circuit --example circuit_latency -- --check
      cargo run --profile "$profile" --locked -p aam-core --features circuit --example circuit_steps_latency -- --check
      ;;
    *)
      echo "circuit-checks.sh: unknown job '$job' (equality, floor, lint, cost, estimate, latency)" >&2
      exit 2
      ;;
  esac
done
