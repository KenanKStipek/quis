"""What the scan costs with a long periodic key: a session original such as a 20 KB email whose local part is `abab...`,
forward-mapped over 40 KB of `abab...` (an attacker's document needs only to repeat the original's prefix). Comparing
the key at every position where it could start is quadratic; the scan must stay linear in the text. Each case of
`scan_cost_case.py` runs in a process of its own, killed at its budget.

- Scaling (always on): each case at N and 4N, by the process's CPU clock; the ratio of the best of five must stay at most 8
  (linear about 4, quadratic about 16).
- Absolute budget (only with `AAM_HOSTED_COST=1`, `apps/aam/scripts/hosted-cost.sh`): 250 ms at 40 KB, a case passing
  when one of three attempts ends within it; also with 5,000 keys sharing a 60-letter prefix over 40 KB of it."""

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
CASE = Path(__file__).with_name("scan_cost_case.py")
SETUP_S = 300.0

cost = pytest.mark.skipif(not COST, reason="set AAM_HOSTED_COST=1 (apps/aam/scripts/hosted-cost.sh)")


def _attempt(args: list[str], budget_s: float) -> dict:
    """The case runner's result with `args`, or a failure when it isn't ready within `SETUP_S` or passes `budget_s`
    (the process is killed)."""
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


def _scaling(kind: str, small: int) -> None:
    s, l = f"{kind}:{small}", f"{kind}:{4 * small}"
    times = _attempt(["scale", s, l], 600.0)
    best_small, best_large = min(times["small"]), min(times["large"])
    ratio = best_large / max(best_small, 1e-6)
    print(f"{s} {best_small:.4f} s, {l} {best_large:.4f} s (CPU): ratio {ratio:.1f}")
    assert ratio <= 8, f"{l} took {ratio:.1f} times as long as {s} (linear is about 4): {times}"


def test_forward_with_a_long_periodic_email_is_linear_in_the_text():
    _scaling("email", 20_000)


def test_forward_with_a_long_periodic_word_is_linear_in_the_text():
    _scaling("run", 20_000)


@cost
@pytest.mark.parametrize("kind", ["email", "run"])
def test_forward_with_a_long_periodic_original_over_40_kb_within_250_ms(kind: str):
    for attempt in range(3):
        try:
            r = _attempt([f"{kind}:20000"], 0.25)
            break
        except pytest.fail.Exception:
            if attempt == 2:
                raise
    print(f"{kind}:20000: {r['s'] * 1e3:.1f} ms")
    assert r["unchanged"]


@cost
def test_forward_with_five_thousand_keys_sharing_a_prefix_over_40_kb_within_250_ms():
    for attempt in range(3):
        try:
            r = _attempt(["prefix:40000"], 0.25)
            break
        except pytest.fail.Exception:
            if attempt == 2:
                raise
    print(f"prefix:40000: {r['s'] * 1e3:.1f} ms")
    assert r["unchanged"]
