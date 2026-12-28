"""What checking a hosted answer costs: the coverage of the spans, the renumbering of new keys and the censoring
alignment stay linear, the alignment's work bounded on a hostile answer. Each case of `hosted_cost_case.py` runs in a
process of its own, killed at its budget, so a slow check never runs on.

- Scaling (always on, so a regression fails the suite): the coverage, renumbering, members and marker-run cases at
  sizes N and 4N, each
  merged once to warm up, then five times each, interleaved, by the process's CPU clock; the ratio of the best
  of each must stay at most 8 (linear and `n log n` give about 4, quadratic about 16). A ratio doesn't drift with load the way
  an absolute time does.
- Absolute budgets (only with `AAM_HOSTED_COST=1`, `apps/aam/scripts/hosted-cost.sh`): each at least ten times the
  quiet-machine time, so load doesn't fail them (the honest names document's about three times, so that comparing every
  key with every signal, 0.49 s, fails it); a case passes when one of three attempts ends within it. The honest
  names document's case needs `AAM_HOSTED_COST_CASE`, the file aam-core's cost test wrote."""

from __future__ import annotations

import json
import os
import selectors
import subprocess
import sys
import time
from pathlib import Path

import pytest

COST = os.environ.get("AAM_HOSTED_COST") == "1"
HONEST = os.environ.get("AAM_HOSTED_COST_CASE")
CASE = Path(__file__).with_name("hosted_cost_case.py")
SETUP_S = 300.0  # building a case may take this long; its merge then gets its budget

cost = pytest.mark.skipif(not COST, reason="set AAM_HOSTED_COST=1 (apps/aam/scripts/hosted-cost.sh)")


def _run(which: str, budget_s: float) -> dict:
    """One case's result, from the first of three attempts to end within `budget_s`."""
    for attempt in range(3):
        try:
            return _attempt([which, HONEST or ""], budget_s)
        except pytest.fail.Exception:
            if attempt == 2:
                raise
    raise AssertionError("unreachable")


def _attempt(args: list[str], budget_s: float) -> dict:
    """The case runner's result with `args`, or a failure when it isn't ready within `SETUP_S` or its merges pass
    `budget_s` (the process is killed)."""
    what = " ".join(args)
    proc = subprocess.Popen([sys.executable, str(CASE), *args], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    fd, out = proc.stdout.fileno(), b""

    def read_until(marker: bytes, deadline: float, why: str) -> None:
        nonlocal out
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while marker not in out:
                if not sel.select(max(0.0, deadline - time.monotonic())):
                    pytest.fail(f"{what}: {why}")
                chunk = os.read(fd, 65536)
                if not chunk:
                    pytest.fail(f"{what}: exit {proc.wait()}: {out!r}")
                out += chunk

    try:
        read_until(b"ready\n", time.monotonic() + SETUP_S, f"not ready within {SETUP_S} s")
        read_until(b"}\n", time.monotonic() + budget_s, f"over its budget of {budget_s} s")
        assert proc.wait(timeout=SETUP_S) == 0
        result: dict = json.loads(out.split(b"ready\n", 1)[1])
        return result
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def _scaling(small: str, large: str) -> None:
    """The ratio of the best of five merges at `large` (4N) and at `small` (N), by CPU time, in a process of its own
    stopped by a watchdog; at most 8 (linear about 4, quadratic about 16)."""
    times = _attempt(["scale", small, large], 600.0)
    best_small, best_large = min(times["small"]), min(times["large"])
    ratio = best_large / max(best_small, 1e-6)
    print(f"{small} {best_small:.4f} s, {large} {best_large:.4f} s (CPU): ratio {ratio:.1f}")
    assert ratio <= 8, f"{large} took {ratio:.1f} times as long as {small} (linear is about 4): {times}"


def test_coverage_is_linear_in_the_spans():
    """The coverage of each cut is computed once, from the merged spans."""
    _scaling("coverage:8000", "coverage:32000")


def test_renumbering_is_linear_in_the_keys():
    """The next number per category is kept, never recomputed over the map."""
    _scaling("renumbering:8:250", "renumbering:16:500")


def test_member_categories_are_linear_in_the_keys_and_signals():
    """The hosted keys' member categories, one signal per key: never every key compared with every signal."""
    _scaling("members:1000", "members:4000")


def test_the_censoring_alignment_over_a_run_of_literal_markers_is_linear_in_the_run():
    """An output position is opened once per covered run, so an honest censor span over a long run of markers, local
    placeholders and names costs one pass."""
    _scaling("markers:1000", "markers:4000")


def test_the_marker_run_case_is_merged():
    """So its scaling times the whole check: the names' placeholders between the markers, the run's local placeholders
    censored with it."""
    r = _attempt(["markers:1000", ""], 60.0)
    assert (r["output"], r["keys"]) == ("obfuscate", 334 + 333)


@cost
def test_fifty_thousand_unit_spans_merge_within_five_seconds():
    """The coverage of each cut is computed once, from the merged spans."""
    r = _run("coverage:50000", 5.0)
    print(f"50,000 unit spans: {r['s']:.3f} s")
    assert r["output"] == "censor"


@cost
def test_sixty_four_pieces_of_four_thousand_new_keys_merge_within_fifteen_seconds():
    """The next number per category is kept, never recomputed over the map (quadratic took 599 s for 8 pieces)."""
    r = _run("renumbering:64:4000", 15.0)
    print(f"64 pieces x 4,000 new keys: {r['s']:.3f} s")
    assert (r["output"], r["keys"]) == ("obfuscate", 256_000)


@cost
def test_eight_pieces_holding_every_alignment_open_merge_within_twenty_seconds():
    """The shape that held every alignment the old bound allowed open (with 64 states per part, 4 pieces took 5.5 s,
    and the response cap about 40 s)."""
    r = _run("alignments:8:50000", 20.0)
    print(f"8 pieces x 50,000 unit spans, every alignment open: {r['s']:.3f} s")
    assert r["output"] == "censor"


@cost
def test_eight_pieces_at_the_alignment_work_bound_merge_within_twenty_seconds():
    """The censoring search at its work bound, ALIGNMENT_WORK × (2 × the piece's characters + 1) steps: nested parts
    read as deep as the longest at every position."""
    r = _run("work:8:50000", 20.0)
    print(f"8 pieces x 50,000 bytes of nested parts, at the work bound: {r['s']:.3f} s")
    assert r["output"] == "censor"


@cost
def test_sixty_three_probes_each_read_at_the_work_bound_merge_within_twenty_seconds():
    """Every probe under an obfuscating verdict with a span across its cut is read by a search over its sensitive spans,
    bounded as a piece's: 63 probes of 4,000 bytes each at the bound, none flagging, and 64 pieces."""
    r = _run("probes:63", 20.0)
    print(f"63 probes of 4,000 bytes, each read at the work bound, and 64 pieces: {r['s']:.3f} s")
    assert r["output"] == "allow"


@cost
def test_sixty_three_astral_probes_each_with_every_sensitive_span_it_may_carry_merge_within_twenty_seconds():
    """The same with parts of `𝒜` (probes of 15,664 bytes), each verdict carrying as many sensitive spans as it may
    carry signals."""
    r = _run("probes-astral:63", 20.0)
    print(f"63 probes of 15,664 bytes of 𝒜, each with 15,662 sensitive spans and read at the work bound: {r['s']:.3f} s")
    assert r["output"] == "allow"


@cost
def test_eight_pieces_with_every_output_marker_read_deep_merge_within_twenty_seconds():
    """One-character parts, then every prefix of a stream of markers, each censored to a marker: the search reads each
    output marker's position as deep as the longest prefix, as long as the work bound allows."""
    r = _run("prefixes:8:50000", 20.0)
    print(f"8 pieces x 50,000 bytes of unit parts and marker prefixes, each marker read deep: {r['s']:.3f} s")
    assert r["output"] == "censor"


@cost
def test_originals_looked_for_far_into_the_piece_are_refused_within_twenty_seconds():
    """Every original is looked for in the piece before the censoring check (after its length is bounded): a key for
    each 10-character stretch of a 50,000-byte piece's second half."""
    r = _run("originals:50000", 20.0)
    print(f"25,000 originals of a 50,000-byte piece, each found only in its second half: {r['s']:.3f} s")
    assert r["output"] == "invalid"


@cost
def test_originals_read_past_every_false_start_are_refused_within_twenty_seconds():
    """Every original is looked for in the piece before the censoring check: 21,550 stretches of two to six characters
    of a 50,000-character piece's second half, each starting with an `a`, after a first half of `a`s."""
    r = _run("originals-false-starts:50000", 20.0)
    print(f"21,550 originals of two to six characters past 25,000 false starts each: {r['s']:.3f} s")
    assert r["output"] == "invalid"


@cost
def test_eight_pieces_of_originals_each_past_every_false_start_merge_within_twenty_seconds():
    """The same false starts under an honest answer: 5,000 four-character originals a piece, past 25,000 `a`s."""
    r = _run("originals-accepted:8:50000", 20.0)
    print(f"8 pieces x 5,000 four-character originals past 25,000 false starts each: {r['s']:.3f} s")
    assert (r["output"], r["keys"]) == ("obfuscate", 5_000)


@cost
@pytest.mark.skipif(not HONEST, reason="set AAM_HOSTED_COST_CASE to the case aam-core's cost test wrote")
def test_the_honest_names_document_merges_within_a_quarter_of_a_second():
    """An honest names document (59 s when renumbering was quadratic, 0.49 s when every key was compared with every
    signal)."""
    r = _run("honest", 0.25)
    print(f"an honest names document, {r['keys']} keys: {r['s']:.3f} s")
    assert r["output"] == "obfuscate" and r["keys"] > 5_000
