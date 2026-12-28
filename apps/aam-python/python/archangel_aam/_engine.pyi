"""Types for the PyO3 extension built from src/lib.rs (gate-core embedded)."""

from collections.abc import Sequence
from typing import Any

ABI_VERSION: int
"""`judge`'s arguments and the verdict dict's shape: 5 from `page` on (engine.py refuses any other)."""

def judge(
    text: str,
    policy_id: str,
    custom_terms: Sequence[tuple[str, ...]] | None = None,
    names: bool = False,
    page: bool = False,
) -> dict[str, Any]:
    """Judge `text` with the built-in policy `policy_id`; the verdict as a dict (engine.py reads it).
    `custom_terms` are (value, category) tuples; PyO3 rejects any other length. `names` turns on personal
    names (`signals.names: on`), the experimental opt-in; `page` censors every HTML comment."""

def policy_version(policy_id: str) -> str | None:
    """The version of the built-in policy `policy_id`, or None if there is no such policy."""

def word_char_ranges() -> list[tuple[int, int]]:
    """The boundary rule's word characters (gate-core's is_word_char) as inclusive ranges of scalar values."""

def _panic_for_tests(caught: bool, payload: str = ...) -> None:
    """Test-only: panic inside the engine boundary (caught: through the guard, else bare)."""
