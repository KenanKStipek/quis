"""One case of `test_scan_cost.py`, in a process of its own so the test can stop it at its budget: builds a session
that knows one long periodic original, prints `ready`, forward-maps the text with it, then prints `{"s", "unchanged"}`.
With `scale <small> <large>`: builds both, prints `ready`, forwards each once to warm up, then five times each,
interleaved, by the process's CPU clock, then prints `{"small": [s...], "large": [s...]}`.

    python scan_cost_case.py <case>
    python scan_cost_case.py scale <case> <case>

A case, as aam-core's `scan_cost.rs`: `email:<n>`, a `"ab"` x n/2 email over `"ab"` x n (the key fails only at its
`@`), `run:<n>`, a `"ab"` x n/2 key over `"ab"` x n (it occurs at every other position, always inside a longer
word, so it is never replaced), or `prefix:<n>`, 5,000 keys of 64 scalar values sharing a 60-letter prefix (`a` x 60,
then four letters from `b` to `z`) over `a` x n (comparing every key that starts with `a` at every position costs
seconds; none occurs).
"""

from __future__ import annotations

import json
import sys
import time

from archangel_aam.session import Session


def _prefix_keys() -> list[str]:
    """5,000 keys of `a` x 60 and four letters from `b` to `z`."""
    return ["a" * 60 + "".join(chr(98 + i // 25**d % 25) for d in range(4)) for i in range(5_000)]


def build(spec: str) -> tuple[Session, str]:
    kind, size = spec.split(":")
    n = int(size)
    keys = {"email": ["ab" * (n // 2) + "@example.com"], "run": ["ab" * (n // 2)]}.get(kind) or _prefix_keys()
    assert kind in ("email", "run", "prefix"), spec
    mapping = {f"EMAIL_{i}": k for i, k in enumerate(keys, 1)}
    session = Session()
    session.absorb(" ".join(mapping), mapping)
    return session, "a" * n if kind == "prefix" else "ab" * n


def cpu_timed(case: tuple[Session, str]) -> float:
    session, text = case
    started = time.process_time()
    session.forward(text)
    return time.process_time() - started


def main() -> None:
    if sys.argv[1] == "scale":
        small, large = build(sys.argv[2]), build(sys.argv[3])
        print("ready", flush=True)
        cpu_timed(small)
        cpu_timed(large)
        times: dict[str, list[float]] = {"small": [], "large": []}
        for _ in range(5):
            times["small"].append(cpu_timed(small))
            times["large"].append(cpu_timed(large))
        print(json.dumps(times), flush=True)
    else:
        session, text = build(sys.argv[1])
        print("ready", flush=True)
        started = time.perf_counter()
        out = session.forward(text)
        print(json.dumps({"s": time.perf_counter() - started, "unchanged": out == text}), flush=True)


if __name__ == "__main__":
    main()
